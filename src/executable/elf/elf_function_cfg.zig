//! Intraprocedural control-flow graph builder and liveness queries for ELF64 functions.

const std = @import("std");
const decoder = @import("../x86/x86_decoder.zig");
const registers = @import("../x86/x86_registers.zig");
const elf = @import("elf.zig");

const Gpr = registers.Gpr;
const MAX_FUNCTION_SPAN: u64 = 256 * 1024;
const MAX_BLOCKS: usize = 4096;
const DEAD_GPRS_AT_RETURN = Gpr.maskOf(&.{ .rcx, .rsi, .rdi, .r8, .r9, .r10, .r11 });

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
    /// before being overwritten, and do not escape live to a `.call` or `.ret` (where `rax`/`xmm0` may be read).
    pub fn areDeadFrom(
        self: *const FunctionCfg,
        executable: []const u8,
        start_addr: u64,
        gpr_mask: u16,
        xmm_mask: u32,
        dead_at_call_gprs: u16,
    ) bool {
        if (gpr_mask == 0 and xmm_mask == 0) return true;
        const start_idx = self.blockAt(start_addr) orelse return false;
        const first = self.blocks[start_idx];

        var live_gpr = gpr_mask;
        var live_xmm = xmm_mask;
        if (start_addr > first.start) {
            const offset = start_addr - first.start;
            const code = executable[first.file_offset + offset ..][0 .. first.end - start_addr];
            var cursor: usize = 0;
            while (cursor < code.len and (live_gpr != 0 or live_xmm != 0)) {
                const step = decoder.decode(code[cursor..], start_addr + cursor) catch return false;
                const effective_read = if (step.effects.zero_source)
                    step.effects.registers_read & ~step.effects.registers_fully_written
                else
                    step.effects.registers_read;
                if ((effective_read & live_gpr) != 0) return false;
                if ((step.vector.read & live_xmm) != 0) return false;
                live_gpr &= ~step.effects.registers_fully_written;
                live_xmm &= ~step.vector.written;
                if (step.flow == .call) {
                    live_gpr &= ~dead_at_call_gprs;
                    if (live_gpr != 0 or live_xmm != 0) return false;
                    return true;
                }
                cursor += step.length;
            }
            if (live_gpr == 0 and live_xmm == 0) return true;
        } else {
            if ((first.gpr_read_before_write & live_gpr) != 0) return false;
            if ((first.xmm_read_before_write & live_xmm) != 0) return false;
            live_gpr &= ~first.gpr_fully_written;
            live_xmm &= ~first.xmm_written;
            if (live_gpr == 0 and live_xmm == 0) return true;
            if (first.term_flow == .call) {
                live_gpr &= ~dead_at_call_gprs;
                if (live_gpr != 0 or live_xmm != 0) return false;
                return true;
            }
        }

        const State = struct { block_idx: u32, gprs: u16, xmms: u32 };
        var work: [MAX_BLOCKS]State = undefined;
        var work_len: usize = 0;
        var seen_gpr: [MAX_BLOCKS]u16 = @splat(0);
        var seen_xmm: [MAX_BLOCKS]u32 = @splat(0);

        const pushExitOrSucc = struct {
            fn push(
                blk: BasicBlock,
                gprs: u16,
                xmms: u32,
                worklist: *[MAX_BLOCKS]State,
                len: *usize,
            ) bool {
                if (gprs == 0 and xmms == 0) return true;
                switch (blk.term_flow) {
                    .ret => {
                        return (gprs & ~DEAD_GPRS_AT_RETURN) == 0 and xmms == 0;
                    },
                    .jump => {
                        if (blk.succs[0]) |succ| {
                            if (len.* >= MAX_BLOCKS) return false;
                            worklist[len.*] = .{ .block_idx = succ, .gprs = gprs, .xmms = xmms };
                            len.* += 1;
                            return true;
                        }
                        // External tail-call jump: return registers and callee-saved registers must be dead.
                        return (gprs & ~DEAD_GPRS_AT_RETURN) == 0 and xmms == 0;
                    },
                    .conditional => {
                        for (blk.succs) |succ_opt| {
                            const succ = succ_opt orelse return false;
                            if (len.* >= MAX_BLOCKS) return false;
                            worklist[len.*] = .{ .block_idx = succ, .gprs = gprs, .xmms = xmms };
                            len.* += 1;
                        }
                        return true;
                    },
                    .next => {
                        const succ = blk.succs[0] orelse return false;
                        if (len.* >= MAX_BLOCKS) return false;
                        worklist[len.*] = .{ .block_idx = succ, .gprs = gprs, .xmms = xmms };
                        len.* += 1;
                        return true;
                    },
                    .call, .stop => return false,
                }
            }
        }.push;

        if (!pushExitOrSucc(first, live_gpr, live_xmm, &work, &work_len)) return false;

        while (work_len > 0) {
            work_len -= 1;
            const st = work[work_len];
            const rem_gpr = st.gprs & ~seen_gpr[st.block_idx];
            const rem_xmm = st.xmms & ~seen_xmm[st.block_idx];
            if (rem_gpr == 0 and rem_xmm == 0) continue;
            seen_gpr[st.block_idx] |= rem_gpr;
            seen_xmm[st.block_idx] |= rem_xmm;

            const blk = self.blocks[st.block_idx];
            if ((blk.gpr_read_before_write & rem_gpr) != 0) return false;
            if ((blk.xmm_read_before_write & rem_xmm) != 0) return false;
            var out_gpr = rem_gpr & ~blk.gpr_fully_written;
            const out_xmm = rem_xmm & ~blk.xmm_written;
            if (out_gpr == 0 and out_xmm == 0) continue;
            if (blk.term_flow == .call) {
                out_gpr &= ~dead_at_call_gprs;
                if (out_gpr != 0 or out_xmm != 0) return false;
                continue;
            }
            if (!pushExitOrSucc(blk, out_gpr, out_xmm, &work, &work_len)) return false;
        }
        return true;
    }
};

/// Builds the intra-function basic-block CFG for the ELF64 function containing `address`.
pub fn build(
    allocator: std.mem.Allocator,
    executable: []const u8,
    address: u64,
) !?FunctionCfg {
    const bounds = (try elf.functionBoundsAt(executable, address, true)) orelse return null;
    if (bounds.end <= bounds.begin) return null;
    if (address < bounds.begin or address >= bounds.end) return null;
    const base_code = (try elf.codeAt(executable, bounds.begin)) orelse return null;
    const func_len: usize = @intCast(bounds.end - bounds.begin);
    if (base_code.len < func_len) return null;
    const func_code = base_code[0..func_len];
    const base_file_offset = @intFromPtr(base_code.ptr) - @intFromPtr(executable.ptr);

    var leaders: std.AutoHashMapUnmanaged(u64, void) = .empty;
    defer leaders.deinit(allocator);
    var work: std.ArrayList(u64) = .empty;
    defer work.deinit(allocator);

    // For huge functions (>256 KiB), build only the subgraph reachable from `address`.
    if (bounds.end - bounds.begin <= MAX_FUNCTION_SPAN) {
        try leaders.put(allocator, bounds.begin, {});
        try work.append(allocator, bounds.begin);
    }
    if (address != bounds.begin or bounds.end - bounds.begin > MAX_FUNCTION_SPAN) {
        try leaders.put(allocator, address, {});
        try work.append(allocator, address);
    }

    // Pass 1: discover all reachable basic-block leaders within `[bounds.begin, bounds.end)`.
    var visited: std.AutoHashMapUnmanaged(u64, void) = .empty;
    defer visited.deinit(allocator);
    while (work.pop()) |blk_start| {
        if (visited.contains(blk_start)) continue;
        try visited.put(allocator, blk_start, {});
        if (leaders.count() > MAX_BLOCKS) return null;

        var pc = blk_start;
        while (pc < bounds.end) {
            const rel: usize = @intCast(pc - bounds.begin);
            const step = decoder.decode(func_code[rel..], pc) catch break;
            const next_pc = pc + step.length;
            switch (step.flow) {
                .next => pc = next_pc,
                .call => {
                    pc = next_pc;
                    break;
                },
                .jump => {
                    if (step.branch_target) |target| {
                        if (target >= bounds.begin and target < bounds.end) {
                            try leaders.put(allocator, target, {});
                            try work.append(allocator, target);
                        }
                    }
                    break;
                },
                .conditional => {
                    if (step.branch_target) |target| {
                        if (target >= bounds.begin and target < bounds.end) {
                            try leaders.put(allocator, target, {});
                            try work.append(allocator, target);
                        }
                    }
                    if (next_pc < bounds.end) {
                        try leaders.put(allocator, next_pc, {});
                        try work.append(allocator, next_pc);
                    }
                    break;
                },
                .ret, .stop => break,
            }
        }
    }

    // Sort unique block start addresses.
    var starts = try allocator.alloc(u64, leaders.count());
    defer allocator.free(starts);
    var lit = leaders.keyIterator();
    var si: usize = 0;
    while (lit.next()) |k| : (si += 1) starts[si] = k.*;
    std.mem.sort(u64, starts, {}, std.sort.asc(u64));

    var blocks = try allocator.alloc(BasicBlock, starts.len);
    errdefer allocator.free(blocks);

    // Pass 2: decode each block up to the next leader or terminator and compute read/write summaries.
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
            const step = decoder.decode(func_code[rel..], pc) catch {
                blk.term_flow = .stop;
                break;
            };
            if (pc + step.length > limit_pc) {
                blk.term_flow = .stop;
                break;
            }
            const effective_read = if (step.effects.zero_source)
                step.effects.registers_read & ~step.effects.registers_fully_written
            else
                step.effects.registers_read;
            blk.gpr_read_before_write |= effective_read & ~blk.gpr_fully_written;
            blk.gpr_fully_written |= step.effects.registers_fully_written;
            blk.xmm_read_before_write |= step.vector.read & ~blk.xmm_written;
            blk.xmm_written |= step.vector.written;
            pc += step.length;
            blk.term_flow = step.flow;
            blk.branch_target = step.branch_target;
            if (step.flow != .next) break;
        }
        blk.end = pc;
        blocks[idx] = blk;
    }

    var cfg: FunctionCfg = .{ .begin = bounds.begin, .end = bounds.end, .blocks = blocks };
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
    try std.testing.expect(cfg.areDeadFrom(&bytes, 0x101a, Gpr.rcx.mask(), 0, 0));
    // At 0x1020 (`jmp 0x1023; ret`), rbx is callee-saved so it is still live at ret.
    try std.testing.expect(!cfg.areDeadFrom(&bytes, 0x1020, Gpr.rbx.mask(), 0, 0));
}
