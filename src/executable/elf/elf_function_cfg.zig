//! Intraprocedural control-flow graph builder and liveness queries for ELF64 functions.

const std = @import("std");
const executable_layout = @import("../common/executable_layout.zig");
const decoder = @import("../x86/x86_decoder.zig");
const registers = @import("../x86/x86_registers.zig");
const elf = @import("elf.zig");

const Gpr = registers.Gpr;
const MAX_FUNCTION_SPAN: u64 = 256 * 1024;
const MAX_BLOCKS: usize = 16384;
const MAX_CALLEE_DEPTH: u8 = 3;
const DEAD_GPRS_AT_RETURN = Gpr.maskOf(&.{ .rcx, .rsi, .rdi, .r8, .r9, .r10, .r11 });
const CALLER_SAVED_GPRS = Gpr.maskOf(&.{ .rax, .rcx, .rdx, .rsi, .rdi, .r8, .r9, .r10, .r11 });

/// One contiguous basic block inside an ELF64 function.
pub const BasicBlock = struct {
    start: u64,
    end: u64,
    file_offset: usize,
    succs: [2]?u32 = .{ null, null },
    term_flow: decoder.Flow = .next,
    branch_target: ?u64 = null,
    gpr_read_before_write: u16 = 0,
    gpr_fully_written: u16 = 0,
    xmm_read_before_write: u32 = 0,
    xmm_written: u32 = 0,
};

/// Cache of built `FunctionCfg` instances and `.rela.plt` dead-register masks for a single ELF64 image.
pub const CfgCache = struct {
    const Key = struct {
        begin: u64,
        root: u64,
    };

    entries: std.AutoHashMapUnmanaged(Key, ?FunctionCfg) = .empty,
    plt_got_masks: std.AutoHashMapUnmanaged(u64, PltDeadMasks) = .empty,
    plt_initialized: bool = false,

    pub const empty: CfgCache = .{};

    /// Frees all cached CFGs and lookup maps.
    pub fn deinit(self: *CfgCache, allocator: std.mem.Allocator) void {
        var it = self.entries.valueIterator();
        while (it.next()) |val| {
            if (val.*) |*cfg| cfg.deinit(allocator);
        }
        self.entries.deinit(allocator);
        self.plt_got_masks.deinit(allocator);
        self.* = .{};
    }

    /// Returns a cached `FunctionCfg` covering `address`, building and storing it on a miss.
    /// The returned `FunctionCfg` borrows its `blocks` slice from the cache.
    pub fn getOrBuild(
        self: *CfgCache,
        allocator: std.mem.Allocator,
        executable: []const u8,
        address: u64,
    ) !?FunctionCfg {
        const bounds = (try elf.functionBoundsAt(executable, address, true)) orelse return null;
        if (bounds.end <= bounds.begin or address < bounds.begin or address >= bounds.end) return null;
        const base_root = if (bounds.end - bounds.begin > MAX_FUNCTION_SPAN) address else bounds.begin;
        const base_key: Key = .{ .begin = bounds.begin, .root = base_root };
        if (self.entries.get(base_key)) |entry| {
            if (entry) |cfg| {
                if (cfg.blockAt(address) != null) return cfg;
            } else {
                return null;
            }
        }
        const addr_key: Key = .{ .begin = bounds.begin, .root = address };
        if (addr_key.root != base_key.root) {
            if (self.entries.get(addr_key)) |entry| return entry;
        }
        var built = try buildWithBounds(allocator, executable, address, bounds);
        errdefer if (built) |*cfg| cfg.deinit(allocator);
        const store_key = if (self.entries.contains(base_key)) addr_key else base_key;
        try self.entries.put(allocator, store_key, built);
        return built;
    }

    fn pltDeadMasksCached(
        self: *CfgCache,
        allocator: std.mem.Allocator,
        executable: []const u8,
        target: u64,
    ) !?PltDeadMasks {
        if (!self.plt_initialized) {
            self.plt_initialized = true;
            try populatePltGotMasks(allocator, executable, &self.plt_got_masks);
        }
        const got_addr = pltGotAddress(executable, target) orelse return null;
        return self.plt_got_masks.get(got_addr);
    }
};

/// Basic-block CFG for a single ELF64 function `[begin, end)`.
pub const FunctionCfg = struct {
    begin: u64,
    end: u64,
    blocks: []BasicBlock,

    /// Releases the CFG block slice.
    pub fn deinit(self: *FunctionCfg, allocator: std.mem.Allocator) void {
        allocator.free(self.blocks);
        self.blocks = &.{};
    }

    /// Returns the index of the basic block containing `address`, or `null` if unmapped.
    pub fn blockAt(self: *const FunctionCfg, address: u64) ?u32 {
        var low: usize = 0;
        var high: usize = self.blocks.len;
        while (low < high) {
            const mid = low + (high - low) / 2;
            const block = self.blocks[mid];
            if (address < block.start) {
                high = mid;
            } else if (address >= block.end) {
                low = mid + 1;
            } else {
                return @intCast(mid);
            }
        }
        return null;
    }

    /// Returns true if `gpr_mask` and `xmm_mask` are never read on any intra-function path from `start_addr`
    /// before being overwritten, checking direct callees up to `MAX_CALLEE_DEPTH` when caller-saved
    /// registers reach a `call`.
    pub fn areDeadFrom(
        self: *const FunctionCfg,
        allocator: std.mem.Allocator,
        cache: ?*CfgCache,
        executable: []const u8,
        start_addr: u64,
        gpr_mask: u16,
        xmm_mask: u32,
        dead_at_call_gprs: u16,
    ) bool {
        return self.areDeadFromImpl(
            allocator,
            cache,
            executable,
            start_addr,
            gpr_mask,
            xmm_mask,
            dead_at_call_gprs,
            MAX_CALLEE_DEPTH,
            false,
        );
    }

    const LivenessState = struct { block_idx: u32, gprs: u16, xmms: u32 };

    /// Checks register liveness inside the entry block starting at `start_addr`.
    fn checkEntryBlockLiveness(
        allocator: std.mem.Allocator,
        cache: ?*CfgCache,
        executable: []const u8,
        first: BasicBlock,
        start_addr: u64,
        dead_at_call_gprs: u16,
        callee_depth: u8,
        live_gpr: *u16,
        live_xmm: *u32,
    ) enum { dead, alive, continue_cfg } {
        if (start_addr > first.start) {
            const offset = start_addr - first.start;
            const code = executable[first.file_offset + offset ..][0 .. first.end - start_addr];
            var cursor: usize = 0;
            while (cursor < code.len and (live_gpr.* != 0 or live_xmm.* != 0)) {
                const step = decoder.decode(code[cursor..], start_addr + cursor) catch return .alive;
                const effective_read = if (step.effects.zero_source)
                    step.effects.registers_read & ~step.effects.registers_fully_written
                else
                    step.effects.registers_read;
                if ((effective_read & live_gpr.*) != 0) return .alive;
                if ((step.vector.read & live_xmm.*) != 0) return .alive;
                live_gpr.* &= ~step.effects.registers_fully_written;
                live_xmm.* &= ~step.vector.written;
                if (step.flow == .call) {
                    const res = callPreservesDead(
                        allocator,
                        cache,
                        executable,
                        step.branch_target,
                        live_gpr.*,
                        live_xmm.*,
                        dead_at_call_gprs,
                        callee_depth,
                        false,
                    );
                    switch (res) {
                        .blocked => return .alive,
                        .noreturn => return .dead,
                        .continues => {},
                    }
                }
                cursor += step.length;
            }
            return if (live_gpr.* == 0 and live_xmm.* == 0) .dead else .continue_cfg;
        }

        if ((first.gpr_read_before_write & live_gpr.*) != 0) return .alive;
        if ((first.xmm_read_before_write & live_xmm.*) != 0) return .alive;
        live_gpr.* &= ~first.gpr_fully_written;
        live_xmm.* &= ~first.xmm_written;
        if (live_gpr.* == 0 and live_xmm.* == 0) return .dead;
        if (first.term_flow == .call) {
            const res = callPreservesDead(
                allocator,
                cache,
                executable,
                first.branch_target,
                live_gpr.*,
                live_xmm.*,
                dead_at_call_gprs,
                callee_depth,
                false,
            );
            switch (res) {
                .blocked => return .alive,
                .noreturn => return .dead,
                .continues => {},
            }
        }
        return .continue_cfg;
    }

    /// Validates block termination or enqueues successor blocks into the liveness worklist.
    fn pushExitOrSucc(
        alloc: std.mem.Allocator,
        cfg_cache: ?*CfgCache,
        exe: []const u8,
        blk: BasicBlock,
        gprs: u16,
        xmms: u32,
        work_buf: *std.ArrayList(LivenessState),
        depth: u8,
        callee_mode: bool,
    ) bool {
        if (gprs == 0 and xmms == 0) return true;
        switch (blk.term_flow) {
            .ret => {
                if (callee_mode) return (gprs & ~CALLER_SAVED_GPRS) == 0;
                return (gprs & ~DEAD_GPRS_AT_RETURN) == 0 and xmms == 0;
            },
            .jump => {
                if (blk.succs[0]) |succ| {
                    work_buf.append(alloc, .{ .block_idx = succ, .gprs = gprs, .xmms = xmms }) catch return false;
                    return true;
                }
                if (callee_mode) return false;
                // External tail-call jump: verify the target directly; never assume return semantics.
                return callPreservesDead(
                    alloc,
                    cfg_cache,
                    exe,
                    blk.branch_target,
                    gprs,
                    xmms,
                    0,
                    depth,
                    true,
                ) != .blocked;
            },
            .conditional => {
                for (blk.succs) |succ_opt| {
                    const succ = succ_opt orelse return false;
                    work_buf.append(alloc, .{ .block_idx = succ, .gprs = gprs, .xmms = xmms }) catch return false;
                }
                return true;
            },
            .next, .call => {
                const succ = blk.succs[0] orelse return false;
                work_buf.append(alloc, .{ .block_idx = succ, .gprs = gprs, .xmms = xmms }) catch return false;
                return true;
            },
            .stop => return false,
        }
    }

    /// Traverses the CFG from `start_addr` to verify `gpr_mask` and `xmm_mask` are dead before any read.
    fn areDeadFromImpl(
        self: *const FunctionCfg,
        allocator: std.mem.Allocator,
        cache: ?*CfgCache,
        executable: []const u8,
        start_addr: u64,
        gpr_mask: u16,
        xmm_mask: u32,
        dead_at_call_gprs: u16,
        callee_depth: u8,
        is_callee: bool,
    ) bool {
        if (gpr_mask == 0 and xmm_mask == 0) return true;
        const start_idx = self.blockAt(start_addr) orelse return false;
        const first = self.blocks[start_idx];

        var live_gpr = gpr_mask;
        var live_xmm = xmm_mask;
        switch (checkEntryBlockLiveness(
            allocator,
            cache,
            executable,
            first,
            start_addr,
            dead_at_call_gprs,
            callee_depth,
            &live_gpr,
            &live_xmm,
        )) {
            .dead => return true,
            .alive => return false,
            .continue_cfg => {},
        }

        var worklist: std.ArrayList(LivenessState) = .empty;
        defer worklist.deinit(allocator);
        const seen_gpr = allocator.alloc(u16, self.blocks.len) catch return false;
        defer allocator.free(seen_gpr);
        @memset(seen_gpr, 0);
        const seen_xmm = allocator.alloc(u32, self.blocks.len) catch return false;
        defer allocator.free(seen_xmm);
        @memset(seen_xmm, 0);

        if (!pushExitOrSucc(
            allocator,
            cache,
            executable,
            first,
            live_gpr,
            live_xmm,
            &worklist,
            callee_depth,
            is_callee,
        )) {
            return false;
        }

        while (worklist.items.len > 0) {
            const st = worklist.pop().?;
            const rem_gpr = st.gprs & ~seen_gpr[st.block_idx];
            const rem_xmm = st.xmms & ~seen_xmm[st.block_idx];
            if (rem_gpr == 0 and rem_xmm == 0) continue;
            seen_gpr[st.block_idx] |= rem_gpr;
            seen_xmm[st.block_idx] |= rem_xmm;

            const blk = self.blocks[st.block_idx];
            if ((blk.gpr_read_before_write & rem_gpr) != 0) return false;
            if ((blk.xmm_read_before_write & rem_xmm) != 0) return false;
            const out_gpr = rem_gpr & ~blk.gpr_fully_written;
            const out_xmm = rem_xmm & ~blk.xmm_written;
            if (out_gpr == 0 and out_xmm == 0) continue;
            if (blk.term_flow == .call) {
                const res = callPreservesDead(
                    allocator,
                    cache,
                    executable,
                    blk.branch_target,
                    out_gpr,
                    out_xmm,
                    dead_at_call_gprs,
                    callee_depth,
                    false,
                );
                switch (res) {
                    .blocked => return false,
                    .noreturn => continue,
                    .continues => {},
                }
            }
            if (!pushExitOrSucc(
                allocator,
                cache,
                executable,
                blk,
                out_gpr,
                out_xmm,
                &worklist,
                callee_depth,
                is_callee,
            )) {
                return false;
            }
        }
        return true;
    }
};

const CallLiveness = enum { blocked, continues, noreturn };

fn callPreservesDead(
    allocator: std.mem.Allocator,
    cache: ?*CfgCache,
    executable: []const u8,
    target_opt: ?u64,
    live_gpr: u16,
    live_xmm: u32,
    dead_at_call_gprs: u16,
    callee_depth: u8,
    is_tail_call: bool,
) CallLiveness {
    const rem_gpr = live_gpr & ~dead_at_call_gprs;
    if (rem_gpr == 0 and live_xmm == 0) return if (is_tail_call) .noreturn else .continues;
    if (callee_depth == 0 or (rem_gpr & ~CALLER_SAVED_GPRS) != 0) return .blocked;
    const target = target_opt orelse return .blocked;
    if (cache) |c| {
        if (c.pltDeadMasksCached(allocator, executable, target) catch return .blocked) |plt| {
            if ((rem_gpr & ~plt.gpr) == 0 and (live_xmm & ~plt.xmm) == 0) {
                return if (plt.noreturn or is_tail_call) .noreturn else .continues;
            }
            return .blocked;
        }
        const callee_cfg = (c.getOrBuild(allocator, executable, target) catch return .blocked) orelse return .blocked;
        const ok = callee_cfg.areDeadFromImpl(
            allocator,
            cache,
            executable,
            target,
            rem_gpr,
            live_xmm,
            dead_at_call_gprs,
            callee_depth - 1,
            !is_tail_call,
        );
        if (!ok) return .blocked;
        return if (is_tail_call) .noreturn else .continues;
    }
    if (pltDeadMasks(executable, target)) |plt| {
        if ((rem_gpr & ~plt.gpr) == 0 and (live_xmm & ~plt.xmm) == 0) {
            return if (plt.noreturn or is_tail_call) .noreturn else .continues;
        }
        return .blocked;
    }
    var callee_cfg = (build(allocator, executable, target) catch return .blocked) orelse return .blocked;
    defer callee_cfg.deinit(allocator);
    const ok = callee_cfg.areDeadFromImpl(
        allocator,
        null,
        executable,
        target,
        rem_gpr,
        live_xmm,
        dead_at_call_gprs,
        callee_depth - 1,
        !is_tail_call,
    );
    if (!ok) return .blocked;
    return if (is_tail_call) .noreturn else .continues;
}

const PltDeadMasks = struct {
    gpr: u16,
    xmm: u32,
    noreturn: bool = false,
};

fn pltDeadMasksForName(name: []const u8) ?PltDeadMasks {
    if (std.mem.eql(u8, name, "__stack_chk_fail") or std.mem.eql(u8, name, "_ZSt17__throw_bad_allocv") or std.mem.eql(u8, name, "_ZSt28__throw_bad_array_new_lengthv") or std.mem.eql(u8, name, "abort")) {
        return .{ .gpr = CALLER_SAVED_GPRS, .xmm = 0xffff_ffff, .noreturn = true };
    }
    if (std.mem.eql(u8, name, "_ZSt20__throw_length_errorPKc") or std.mem.eql(u8, name, "_ZSt19__throw_logic_errorPKc") or std.mem.eql(u8, name, "_ZSt20__throw_out_of_rangePKc")) {
        return .{ .gpr = CALLER_SAVED_GPRS & ~Gpr.rdi.mask(), .xmm = 0xffff_ffff, .noreturn = true };
    }
    if (std.mem.eql(u8, name, "strlen") or std.mem.eql(u8, name, "_Znwm") or std.mem.eql(u8, name, "_Znam") or std.mem.eql(u8, name, "malloc") or std.mem.eql(u8, name, "free") or std.mem.eql(u8, name, "_ZdlPv") or std.mem.eql(u8, name, "_ZdaPv")) {
        return .{ .gpr = CALLER_SAVED_GPRS & ~Gpr.rdi.mask(), .xmm = 0xffff_ffff };
    }
    if (std.mem.eql(u8, name, "_ZdlPvm") or std.mem.eql(u8, name, "_ZdaPvm") or std.mem.eql(u8, name, "strcmp") or std.mem.eql(u8, name, "strcpy") or std.mem.eql(u8, name, "calloc")) {
        return .{ .gpr = CALLER_SAVED_GPRS & ~(Gpr.rdi.mask() | Gpr.rsi.mask()), .xmm = 0xffff_ffff };
    }
    if (std.mem.eql(u8, name, "memcpy") or std.mem.eql(u8, name, "memmove") or std.mem.eql(u8, name, "memset") or std.mem.eql(u8, name, "memcmp") or std.mem.eql(u8, name, "strncmp") or std.mem.eql(u8, name, "strncpy")) {
        return .{ .gpr = Gpr.maskOf(&.{ .rcx, .r8, .r9, .r10, .r11 }), .xmm = 0xffff_ffff };
    }
    return null;
}

fn pltDeadMasks(executable: []const u8, target: u64) ?PltDeadMasks {
    const name = pltSymbolName(executable, target) orelse return null;
    return pltDeadMasksForName(name);
}

fn pltGotAddress(executable: []const u8, target: u64) ?u64 {
    const stub = (elf.codeAt(executable, target) catch return null) orelse return null;
    var pos: usize = 0;
    if (stub.len >= 4 and std.mem.eql(u8, stub[0..4], "\xf3\x0f\x1e\xfa")) pos += 4; // endbr64
    if (pos < stub.len and stub[pos] == 0xf2) pos += 1; // bnd prefix
    if (pos + 6 > stub.len or stub[pos] != 0xff or stub[pos + 1] != 0x25) return null;
    const disp = std.mem.readInt(i32, stub[pos + 2 ..][0..4], .little);
    const got_addr_i = @as(i128, @intCast(target + pos + 6)) + disp;
    if (got_addr_i < 0) return null;
    return @intCast(got_addr_i);
}

fn populatePltGotMasks(
    allocator: std.mem.Allocator,
    executable: []const u8,
    map: *std.AutoHashMapUnmanaged(u64, PltDeadMasks),
) !void {
    const Ehdr = std.elf.Elf64.Ehdr;
    const Shdr = std.elf.Elf64.Shdr;
    const Rela = std.elf.Elf64.Rela;
    const Sym = std.elf.Elf64.Sym;
    if (executable.len < @sizeOf(Ehdr)) return;
    const ehdr = executable_layout.read(Ehdr, executable, 0) catch return;
    if (!std.mem.eql(u8, &ehdr.ident.magic, std.elf.MAGIC) or ehdr.shentsize != @sizeOf(Shdr) or ehdr.shnum == 0 or ehdr.shstrndx >= ehdr.shnum) return;
    const sh_total = @as(u64, ehdr.shnum) * @sizeOf(Shdr);
    if (ehdr.shoff + sh_total > executable.len) return;
    const shstr_sh = executable_layout.read(
        Shdr,
        executable,
        ehdr.shoff + @as(u64, ehdr.shstrndx) * @sizeOf(Shdr),
    ) catch return;
    if (shstr_sh.offset + shstr_sh.size > executable.len) return;
    const shstr = executable[shstr_sh.offset..][0..shstr_sh.size];

    for (0..ehdr.shnum) |sh_idx| {
        const sh = executable_layout.read(
            Shdr,
            executable,
            ehdr.shoff + @as(u64, sh_idx) * @sizeOf(Shdr),
        ) catch return;
        if (sh.type != .RELA or sh.name >= shstr.len) continue;
        if (!std.mem.eql(u8, std.mem.sliceTo(shstr[sh.name..], 0), ".rela.plt")) continue;
        if (sh.link >= ehdr.shnum or sh.offset + sh.size > executable.len) return;
        const dynsym_sh = executable_layout.read(
            Shdr,
            executable,
            ehdr.shoff + @as(u64, sh.link) * @sizeOf(Shdr),
        ) catch return;
        if (dynsym_sh.link >= ehdr.shnum or dynsym_sh.offset + dynsym_sh.size > executable.len) return;
        const dynstr_sh = executable_layout.read(
            Shdr,
            executable,
            ehdr.shoff + @as(u64, dynsym_sh.link) * @sizeOf(Shdr),
        ) catch return;
        if (dynstr_sh.offset + dynstr_sh.size > executable.len) return;
        const dynstr = executable[dynstr_sh.offset..][0..dynstr_sh.size];
        const rela_count = sh.size / @sizeOf(Rela);
        const sym_count = dynsym_sh.size / @sizeOf(Sym);
        for (0..rela_count) |ri| {
            const rela = executable_layout.read(
                Rela,
                executable,
                sh.offset + @as(u64, ri) * @sizeOf(Rela),
            ) catch return;
            const sym_idx = rela.info.sym;
            if (sym_idx >= sym_count) continue;
            const sym = executable_layout.read(
                Sym,
                executable,
                dynsym_sh.offset + @as(u64, sym_idx) * @sizeOf(Sym),
            ) catch return;
            if (sym.name >= dynstr.len) continue;
            const name = std.mem.sliceTo(dynstr[sym.name..], 0);
            if (pltDeadMasksForName(name)) |masks| {
                try map.put(allocator, rela.offset, masks);
            }
        }
        return;
    }
}

fn pltSymbolName(executable: []const u8, target: u64) ?[]const u8 {
    const got_addr = pltGotAddress(executable, target) orelse return null;

    const Ehdr = std.elf.Elf64.Ehdr;
    const Shdr = std.elf.Elf64.Shdr;
    const Rela = std.elf.Elf64.Rela;
    const Sym = std.elf.Elf64.Sym;
    if (executable.len < @sizeOf(Ehdr)) return null;
    const ehdr = executable_layout.read(Ehdr, executable, 0) catch return null;
    if (!std.mem.eql(u8, &ehdr.ident.magic, std.elf.MAGIC) or ehdr.shentsize != @sizeOf(Shdr) or ehdr.shnum == 0 or ehdr.shstrndx >= ehdr.shnum) return null;
    const sh_total = @as(u64, ehdr.shnum) * @sizeOf(Shdr);
    if (ehdr.shoff + sh_total > executable.len) return null;
    const shstr_sh = executable_layout.read(
        Shdr,
        executable,
        ehdr.shoff + @as(u64, ehdr.shstrndx) * @sizeOf(Shdr),
    ) catch return null;
    if (shstr_sh.offset + shstr_sh.size > executable.len) return null;
    const shstr = executable[shstr_sh.offset..][0..shstr_sh.size];

    for (0..ehdr.shnum) |sh_idx| {
        const sh = executable_layout.read(
            Shdr,
            executable,
            ehdr.shoff + @as(u64, sh_idx) * @sizeOf(Shdr),
        ) catch return null;
        if (sh.type != .RELA or sh.name >= shstr.len) continue;
        if (!std.mem.eql(u8, std.mem.sliceTo(shstr[sh.name..], 0), ".rela.plt")) continue;
        if (sh.link >= ehdr.shnum or sh.offset + sh.size > executable.len) return null;
        const dynsym_sh = executable_layout.read(
            Shdr,
            executable,
            ehdr.shoff + @as(u64, sh.link) * @sizeOf(Shdr),
        ) catch return null;
        if (dynsym_sh.link >= ehdr.shnum or dynsym_sh.offset + dynsym_sh.size > executable.len) return null;
        const dynstr_sh = executable_layout.read(
            Shdr,
            executable,
            ehdr.shoff + @as(u64, dynsym_sh.link) * @sizeOf(Shdr),
        ) catch return null;
        if (dynstr_sh.offset + dynstr_sh.size > executable.len) return null;
        const dynstr = executable[dynstr_sh.offset..][0..dynstr_sh.size];
        const rela_count = sh.size / @sizeOf(Rela);
        const sym_count = dynsym_sh.size / @sizeOf(Sym);
        for (0..rela_count) |ri| {
            const rela = executable_layout.read(
                Rela,
                executable,
                sh.offset + @as(u64, ri) * @sizeOf(Rela),
            ) catch return null;
            if (rela.offset != got_addr) continue;
            const sym_idx = rela.info.sym;
            if (sym_idx >= sym_count) return null;
            const sym = executable_layout.read(
                Sym,
                executable,
                dynsym_sh.offset + @as(u64, sym_idx) * @sizeOf(Sym),
            ) catch return null;
            if (sym.name >= dynstr.len) return null;
            return std.mem.sliceTo(dynstr[sym.name..], 0);
        }
        return null;
    }
    return null;
}

/// Builds the intra-function basic-block CFG for the ELF64 function containing `address`.
pub fn build(
    allocator: std.mem.Allocator,
    executable: []const u8,
    address: u64,
) !?FunctionCfg {
    const bounds = (try elf.functionBoundsAt(executable, address, true)) orelse return null;
    return buildWithBounds(allocator, executable, address, bounds);
}

/// Per-address leader/visited/decoded flags used during CFG discovery.
const DiscoveryFlags = struct {
    const Self = @This();
    const FLAG_LEADER: u8 = 1;
    const FLAG_VISITED: u8 = 2;
    const FLAG_DECODED: u8 = 4;

    dense: ?[]u8 = null,
    heap_dense: ?[]u8 = null,
    sparse: std.AutoHashMapUnmanaged(u64, u8) = .empty,
    begin: u64,

    /// Releases heap-backed dense or sparse flag storage.
    fn deinit(self: *Self, alloc: std.mem.Allocator) void {
        if (self.heap_dense) |buf| alloc.free(buf);
        self.sparse.deinit(alloc);
    }

    /// Reads the bitmask recorded for `pc`.
    fn get(self: *const Self, pc: u64) u8 {
        if (self.dense) |buf| return buf[@intCast(pc - self.begin)];
        return self.sparse.get(pc) orelse 0;
    }

    /// Sets `flag` in the bitmask for `pc`.
    fn addFlag(self: *Self, alloc: std.mem.Allocator, pc: u64, flag: u8) !void {
        if (self.dense) |buf| {
            buf[@intCast(pc - self.begin)] |= flag;
            return;
        }
        const gop = try self.sparse.getOrPut(alloc, pc);
        if (!gop.found_existing) gop.value_ptr.* = 0;
        gop.value_ptr.* |= flag;
    }

    /// Marks `pc` as a basic-block leader and appends it to `starts_out` if not already seen.
    fn markLeader(
        self: *Self,
        alloc: std.mem.Allocator,
        starts_out: *std.ArrayList(u64),
        pc: u64,
    ) !void {
        if ((self.get(pc) & FLAG_LEADER) == 0) {
            try self.addFlag(alloc, pc, FLAG_LEADER);
            try starts_out.append(alloc, pc);
        }
    }
};

/// Cached instruction summary produced during Pass 1 of CFG construction.
const DecodedInsn = struct {
    rel: usize,
    length: u8,
    flow: decoder.Flow,
    zero_source: bool,
    gpr_read: u16,
    gpr_written: u16,
    xmm_read: u32,
    xmm_written: u32,
    branch_target: ?u64,

    /// Orders decoded instructions by relative offset within the function.
    fn lessThan(_: void, a: DecodedInsn, b: DecodedInsn) bool {
        return a.rel < b.rel;
    }
};

/// Pass 1: discovers reachable basic-block leaders and decodes instructions within `bounds`.
fn discoverBasicBlockLeaders(
    allocator: std.mem.Allocator,
    func_code: []const u8,
    bounds: elf.FunctionBounds,
    flags: *DiscoveryFlags,
    starts_list: *std.ArrayList(u64),
    work: *std.ArrayList(u64),
    decoded_insns: *std.ArrayList(DecodedInsn),
) !bool {
    while (work.pop()) |blk_start| {
        if ((flags.get(blk_start) & DiscoveryFlags.FLAG_VISITED) != 0) continue;
        try flags.addFlag(allocator, blk_start, DiscoveryFlags.FLAG_VISITED);
        if (starts_list.items.len > MAX_BLOCKS) return false;

        var pc = blk_start;
        while (pc < bounds.end) {
            if ((flags.get(pc) & DiscoveryFlags.FLAG_DECODED) != 0) {
                try flags.markLeader(allocator, starts_list, pc);
                break;
            }
            try flags.addFlag(allocator, pc, DiscoveryFlags.FLAG_DECODED);
            const rel: usize = @intCast(pc - bounds.begin);
            const step = decoder.decode(func_code[rel..], pc) catch break;
            try decoded_insns.append(allocator, .{
                .rel = rel,
                .length = step.length,
                .flow = step.flow,
                .zero_source = step.effects.zero_source,
                .gpr_read = step.effects.registers_read,
                .gpr_written = step.effects.registers_fully_written,
                .xmm_read = step.vector.read,
                .xmm_written = step.vector.written,
                .branch_target = step.branch_target,
            });
            const next_pc = pc + step.length;
            switch (step.flow) {
                .next => pc = next_pc,
                .call => {
                    if (next_pc < bounds.end) {
                        try flags.markLeader(allocator, starts_list, next_pc);
                        try work.append(allocator, next_pc);
                    }
                    break;
                },
                .jump => {
                    if (step.branch_target) |target| {
                        if (target >= bounds.begin and target < bounds.end) {
                            try flags.markLeader(allocator, starts_list, target);
                            try work.append(allocator, target);
                        }
                    }
                    break;
                },
                .conditional => {
                    if (step.branch_target) |target| {
                        if (target >= bounds.begin and target < bounds.end) {
                            try flags.markLeader(allocator, starts_list, target);
                            try work.append(allocator, target);
                        }
                    }
                    if (next_pc < bounds.end) {
                        try flags.markLeader(allocator, starts_list, next_pc);
                        try work.append(allocator, next_pc);
                    }
                    break;
                },
                .ret, .stop => break,
            }
        }
    }
    return true;
}

/// Pass 2: aggregates decoded instructions into per-block read/write summaries.
fn buildBasicBlocks(
    allocator: std.mem.Allocator,
    bounds: elf.FunctionBounds,
    base_file_offset: usize,
    starts: []const u64,
    insns: []const DecodedInsn,
) ![]BasicBlock {
    const blocks = try allocator.alloc(BasicBlock, starts.len);
    errdefer allocator.free(blocks);

    var insn_idx: usize = 0;
    for (starts, 0..) |start_pc, idx| {
        const limit_pc = if (idx + 1 < starts.len) starts[idx + 1] else bounds.end;
        var pc = start_pc;
        var blk: BasicBlock = .{
            .start = start_pc,
            .end = start_pc,
            .file_offset = base_file_offset + @as(usize, @intCast(start_pc - bounds.begin)),
        };
        while (pc < limit_pc) {
            const rel: usize = @intCast(pc - bounds.begin);
            while (insn_idx < insns.len and insns[insn_idx].rel < rel) insn_idx += 1;
            if (insn_idx >= insns.len or insns[insn_idx].rel != rel) {
                blk.term_flow = .stop;
                break;
            }
            const step = insns[insn_idx];
            if (pc + step.length > limit_pc) {
                blk.term_flow = .stop;
                break;
            }
            const effective_read = if (step.zero_source)
                step.gpr_read & ~step.gpr_written
            else
                step.gpr_read;
            blk.gpr_read_before_write |= effective_read & ~blk.gpr_fully_written;
            blk.gpr_fully_written |= step.gpr_written;
            blk.xmm_read_before_write |= step.xmm_read & ~blk.xmm_written;
            blk.xmm_written |= step.xmm_written;
            pc += step.length;
            blk.term_flow = step.flow;
            blk.branch_target = step.branch_target;
            insn_idx += 1;
            if (step.flow != .next) break;
        }
        blk.end = pc;
        blocks[idx] = blk;
    }
    return blocks;
}

/// Populates successor block indices for each basic block in `cfg`.
fn linkCfgEdges(cfg: *FunctionCfg, bounds: elf.FunctionBounds) void {
    for (cfg.blocks) |*blk| {
        switch (blk.term_flow) {
            .next, .call => {
                if (blk.end < bounds.end) blk.succs[0] = cfg.blockAt(blk.end);
            },
            .jump => {
                if (blk.branch_target) |target| {
                    if (target >= bounds.begin and target < bounds.end) blk.succs[0] = cfg.blockAt(target);
                }
            },
            .conditional => {
                if (blk.end < bounds.end) blk.succs[0] = cfg.blockAt(blk.end);
                if (blk.branch_target) |target| {
                    if (target >= bounds.begin and target < bounds.end) blk.succs[1] = cfg.blockAt(target);
                }
            },
            .ret, .stop => {},
        }
    }
}

/// Builds a `FunctionCfg` for `address` within `bounds`.
fn buildWithBounds(
    allocator: std.mem.Allocator,
    executable: []const u8,
    address: u64,
    bounds: elf.FunctionBounds,
) !?FunctionCfg {
    if (bounds.end <= bounds.begin) return null;
    if (address < bounds.begin or address >= bounds.end) return null;
    const base_code = (try elf.codeAt(executable, bounds.begin)) orelse return null;
    const func_len: usize = @intCast(bounds.end - bounds.begin);
    if (base_code.len < func_len) return null;
    const func_code = base_code[0..func_len];
    const base_file_offset = @intFromPtr(base_code.ptr) - @intFromPtr(executable.ptr);

    var stack_flags: [4096]u8 = undefined;
    var flags: DiscoveryFlags = .{ .begin = bounds.begin };
    defer flags.deinit(allocator);
    if (func_len <= MAX_FUNCTION_SPAN) {
        const dense = if (func_len <= stack_flags.len)
            stack_flags[0..func_len]
        else blk: {
            const buf = try allocator.alloc(u8, func_len);
            flags.heap_dense = buf;
            break :blk buf;
        };
        @memset(dense, 0);
        flags.dense = dense;
    }

    var starts_list: std.ArrayList(u64) = .empty;
    defer starts_list.deinit(allocator);
    var work: std.ArrayList(u64) = .empty;
    defer work.deinit(allocator);
    var decoded_insns: std.ArrayList(DecodedInsn) = .empty;
    defer decoded_insns.deinit(allocator);

    // For huge functions (>256 KiB), build only the subgraph reachable from `address`.
    if (bounds.end - bounds.begin <= MAX_FUNCTION_SPAN) {
        try flags.markLeader(allocator, &starts_list, bounds.begin);
        try work.append(allocator, bounds.begin);
    }
    if (address != bounds.begin or bounds.end - bounds.begin > MAX_FUNCTION_SPAN) {
        try flags.markLeader(allocator, &starts_list, address);
        try work.append(allocator, address);
    }

    if (!try discoverBasicBlockLeaders(
        allocator,
        func_code,
        bounds,
        &flags,
        &starts_list,
        &work,
        &decoded_insns,
    )) return null;

    std.mem.sort(u64, starts_list.items, {}, std.sort.asc(u64));
    std.mem.sort(DecodedInsn, decoded_insns.items, {}, DecodedInsn.lessThan);

    const blocks = try buildBasicBlocks(
        allocator,
        bounds,
        base_file_offset,
        starts_list.items,
        decoded_insns.items,
    );
    var cfg: FunctionCfg = .{ .begin = bounds.begin, .end = bounds.end, .blocks = blocks };
    linkCfgEdges(&cfg, bounds);
    return cfg;
}

test "elf_function_cfg: builds blocks, edges, and liveness across branches" {
    const elf_fixture = @import("elf_fixture.zig");
    var bytes: [768]u8 = undefined;
    const fn_code =
        "\x48\x83\xf8\x05" ++ // cmp rax, 5 (4) -> 0x1014
        "\x77\x06" ++ // ja 0x1020 (2) -> 0x1018
        "\x31\xc9" ++ // xor ecx, ecx (2) -> 0x101a
        "\xeb\x05" ++ // jmp 0x1023 (2) -> 0x101c
        "\x90\x90" ++ // nop; nop (2) -> 0x101e
        "\xeb\x01" ++ // jmp 0x1023 (2) -> 0x1020
        "\x90" ++ // nop (1) -> 0x1022
        "\xc3"; // ret (1) -> 0x1023
    try elf_fixture.buildCStringCandidate(&bytes, fn_code, false, false);

    var cfg = (try build(std.testing.allocator, &bytes, 0x1014)).?;
    defer cfg.deinit(std.testing.allocator);

    try std.testing.expect(cfg.blockAt(0x1014) != null);
    try std.testing.expect(cfg.blockAt(0x101a) != null);
    try std.testing.expect(cfg.blockAt(0x1020) != null);
    try std.testing.expect(cfg.blockAt(0x1023) != null);

    // At 0x101a (`xor ecx, ecx; jmp 0x1023; ret`), rcx is overwritten before ret, so rcx is dead.
    try std.testing.expect(cfg.areDeadFrom(
        std.testing.allocator,
        null,
        &bytes,
        0x101a,
        Gpr.rcx.mask(),
        0,
        0,
    ));
    // At 0x1020 (`jmp 0x1023; ret`), rbx is callee-saved so it is still live at ret.
    try std.testing.expect(!cfg.areDeadFrom(
        std.testing.allocator,
        null,
        &bytes,
        0x1020,
        Gpr.rbx.mask(),
        0,
        0,
    ));
}

test "elf_function_cfg: checks direct callee reads on call" {
    const elf_fixture = @import("elf_fixture.zig");
    var bytes: [768]u8 = undefined;
    // Caller at 0x1014:
    //   0x1014: call 0x101e (5)
    //   0x1019: ret (1)
    //   0x101a: nop; nop; nop; nop (4)
    // Callee 1 at 0x101e (reads rdi only):
    //   0x101e: mov eax, edi (2)
    //   0x1020: ret (1)
    // Callee 2 at 0x1021 (reads rcx):
    //   0x1021: mov eax, ecx (2)
    //   0x1023: ret (1)
    // Caller 2 at 0x1024:
    //   0x1024: call 0x1021 (5)
    //   0x1029: ret (1)
    const fn_code =
        "\xe8\x05\x00\x00\x00" ++ // call 0x101e
        "\xc3" ++ // ret
        "\x90\x90\x90\x90" ++ // pad
        "\x89\xf8" ++ // mov eax, edi
        "\xc3" ++ // ret
        "\x89\xc8" ++ // mov eax, ecx
        "\xc3" ++ // ret
        "\xe8\xf8\xff\xff\xff" ++ // call 0x1021
        "\xc3"; // ret
    try elf_fixture.buildCStringCandidate(&bytes, fn_code, false, false);

    var cache: CfgCache = .{};
    defer cache.deinit(std.testing.allocator);

    const cfg1 = (try cache.getOrBuild(std.testing.allocator, &bytes, 0x1014)).?;
    const cfg1_again = (try cache.getOrBuild(std.testing.allocator, &bytes, 0x1014)).?;
    try std.testing.expectEqual(cfg1.blocks.ptr, cfg1_again.blocks.ptr);
    try std.testing.expect(cfg1.areDeadFrom(
        std.testing.allocator,
        &cache,
        &bytes,
        0x1014,
        Gpr.rcx.mask(),
        0,
        0,
    ));
    try std.testing.expect(!cfg1.areDeadFrom(
        std.testing.allocator,
        &cache,
        &bytes,
        0x1014,
        0,
        registers.Xmm.xmm0.mask(),
        0,
    ));

    const cfg2 = (try cache.getOrBuild(std.testing.allocator, &bytes, 0x1024)).?;
    try std.testing.expect(!cfg2.areDeadFrom(
        std.testing.allocator,
        &cache,
        &bytes,
        0x1024,
        Gpr.rcx.mask(),
        0,
        0,
    ));
}

test "elf_function_cfg: continues liveness after returning call and rejects unverified tail jump" {
    const elf_fixture = @import("elf_fixture.zig");
    var bytes: [768]u8 = undefined;
    // Caller at 0x1014:
    //   0x1014: call 0x101c (5)
    //   0x1019: mov rax, rcx (3) -- reads rcx after helper returns!
    //   0x101c: ret (1) -> helper at 0x101c is just `ret`
    // Tail jump at 0x101d:
    //   0x101d: jmp 0x1200 (5) -- outside function bounds
    const fn_code =
        "\xe8\x03\x00\x00\x00" ++ // call 0x101c
        "\x48\x89\xc8" ++ // mov rax, rcx
        "\xc3" ++ // ret (also helper at 0x101c)
        "\xe9\xde\x01\x00\x00"; // jmp 0x1200
    try elf_fixture.buildCStringCandidate(&bytes, fn_code, false, false);

    var cfg = (try build(std.testing.allocator, &bytes, 0x1014)).?;
    defer cfg.deinit(std.testing.allocator);
    try std.testing.expect(!cfg.areDeadFrom(
        std.testing.allocator,
        null,
        &bytes,
        0x1014,
        Gpr.rcx.mask(),
        0,
        0,
    ));

    var tail_cfg = (try build(std.testing.allocator, &bytes, 0x101d)).?;
    defer tail_cfg.deinit(std.testing.allocator);
    try std.testing.expect(!tail_cfg.areDeadFrom(
        std.testing.allocator,
        null,
        &bytes,
        0x101d,
        Gpr.rcx.mask(),
        0,
        0,
    ));
}
