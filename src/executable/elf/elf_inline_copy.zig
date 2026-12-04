//! Recognizes bounded copies into the shared ELF menu-label buffer.

const elf_constants = @import("elf_constants.zig");
const x86 = @import("../x86/x86_constants.zig");
const BranchIndex = @import("../common/branch_index.zig").BranchIndex;
const std = @import("std");
const elf = @import("elf.zig");
const decoder = @import("../x86/x86_decoder.zig");
const registers = @import("../x86/x86_registers.zig");
const encoder = @import("../x86/x86_encoder.zig");
const Gpr = registers.Gpr;
const executable_layout = @import("../common/executable_layout.zig");

const BUFFER_LOAD_PREFIX = x86.MOV_RSI_RBP_DISP32_PREFIX;
const BUFFER_LOAD_SIZE = BUFFER_LOAD_PREFIX.len + @sizeOf(i32);
const BUFFER_ADD_PREFIX = x86.ADD_RAX_IMM32_PREFIX;

const DRAW_ARGUMENTS =
    "\x31\xc9" ++ // xor ecx, ecx
    "\xba\x01\x00\x00\x00" ++ // mov edx, 0x1
    "\x4c\x89\xf6" ++ // mov rsi, r14
    "\x4c\x89\xff" ++ // mov rdi, r15
    x86.CALL_REL32_PREFIX; // call rel32
const WINDOW = 64;
const FAMILY_RADIUS = 1024;
const ORIGIN_LOOKBACK = 2048;
const BUFFER_ORIGIN_SIZE = x86.MOV_RAX_RBP_DISP32_PREFIX.len + @sizeOf(i32) +
    BUFFER_ADD_PREFIX.len + @sizeOf(i32) + x86.MOV_RBP_DISP32_RAX_PREFIX.len + @sizeOf(i32);
const BUFFER_CHECK_WINDOW = ORIGIN_LOOKBACK + FAMILY_RADIUS + BUFFER_LOAD_SIZE;
const MAX_TEXT = 32;

const Op = enum {
    eax,
    r14,
    xmm7,
    rdi,
    sub,
    imm4,
    imm8,
    simd,
    simd_store,
    simd_store_tail,
    tail4,
    end4,
    end8,
    end16,
    end20,
    end32,
};
const Shape = struct { prefix: []const Op, body: []const Op, length: usize };
const shapes = [_]Shape{
    .{ .prefix = &.{ .eax, .r14, .xmm7 }, .body = &.{ .imm4, .sub, .end4 }, .length = 4 },
    .{ .prefix = &.{ .eax, .r14 }, .body = &.{ .imm4, .sub, .end4 }, .length = 4 },
    .{ .prefix = &.{.r14}, .body = &.{ .imm8, .eax, .rdi, .end8, .sub }, .length = 8 },
    .{ .prefix = &.{.eax}, .body = &.{ .simd, .r14, .tail4, .sub, .end20, .rdi, .simd_store }, .length = 20 },
    .{ .prefix = &.{.eax}, .body = &.{ .simd, .r14, .end16, .sub, .simd_store, .rdi }, .length = 16 },
    .{
        .prefix = &.{},
        .body = &.{ .simd, .eax, .r14, .simd_store, .simd, .end32, .sub, .rdi, .simd_store_tail },
        .length = 32,
    },
};

pub const Candidate = struct {
    block: u64,
    address: u64,
    file_offset: usize,
    span: u8,
    constructor: u64,
    original: [MAX_TEXT]u8,
    original_len: usize,
    kept: [WINDOW]u8,
    kept_len: usize,
    blocked: bool = false,
    destination: enum { rsi, rbp } = .rsi,
    center_operand: ?usize = null,
    source_center_operand: ?usize = null,
    menu_call: ?usize = null,

    /// Uses the translated width in the original center-minus-half-span formula.
    pub fn centerOnTranslation(self: *Candidate, length: usize) void {
        if (self.center_operand) |offset| self.kept[offset] = @intCast((length - 1) / 2);
    }
};

const Parse = struct {
    code: []const u8,
    address: u64,
    cursor: usize = 0,
    string: [MAX_TEXT]u8 = @splat(0),
    vector: [16]u8 = @splat(0),
    keep: [WINDOW]u8 = @splat(0),
    keep_len: usize = 0,
    center_operand: ?usize = null,
    original_center: ?usize = null,

    /// Advances over a fixed sequence with an optional trailing operand.
    fn take(self: *Parse, prefix: []const u8, extra: usize) error{Mismatch}![]const u8 {
        const tail = self.code[self.cursor..];
        if (tail.len < prefix.len + extra or !std.mem.startsWith(u8, tail, prefix)) return error.Mismatch;
        self.cursor += prefix.len + extra;
        return tail[0 .. prefix.len + extra];
    }

    /// Saves an instruction that must be emitted unchanged after the copy.
    fn preserve(self: *Parse, instruction: []const u8) void {
        @memcpy(self.keep[self.keep_len..][0..instruction.len], instruction);
        self.keep_len += instruction.len;
    }

    /// Recovers one known store or collects its register-only bookkeeping.
    fn step(
        self: *Parse,
        op: Op,
        data: []const u8,
        data_address: u64,
        keep_instruction: bool,
    ) error{Mismatch}!void {
        const kept = switch (op) {
            .eax => try self.take("\x8b\x85\xf0\xfc\xff\xff", 0),
            .r14 => try self.take("\x4c\x8b\xb5\x00\xfd\xff\xff", 0),
            .xmm7 => try self.take("\x66\x0f\x6e\xbd\x08\xfd\xff\xff", 0),
            .rdi => try self.take("\x4c\x89\xf7", 0),
            .sub => blk: {
                const instruction = try self.take(x86.SUB_EAX_IMM8_PREFIX, 1);
                if (keep_instruction) {
                    self.center_operand = self.keep_len + x86.SUB_EAX_IMM8_PREFIX.len;
                    self.original_center = self.cursor - 1;
                }
                break :blk instruction;
            },
            else => {
                switch (op) {
                    .imm4 => @memcpy(self.string[0..4], (try self.take(x86.MOV_DWORD_AT_RSI_IMM32_PREFIX, 4))[2..]),
                    .imm8 => {
                        @memcpy(self.string[0..8], (try self.take(x86.MOV_RAX_IMM64_PREFIX, 8))[2..]);
                        _ = try self.take("\x48\x89\x06", 0);
                    },
                    .simd => {
                        const instruction = try self.take(x86.MOVDQA_XMM0_RIP_PREFIX, 4);
                        const target = @as(i128, self.address) + self.cursor +
                            std.mem.readInt(i32, instruction[4..][0..4], .little);
                        if (target < data_address or target - data_address +
                            self.vector.len > data.len) return error.Mismatch;
                        const offset: usize = @intCast(target - data_address);
                        @memcpy(&self.vector, data[offset..][0..self.vector.len]);
                    },
                    .simd_store => {
                        _ = try self.take("\x0f\x11\x06", 0);
                        @memcpy(self.string[0..16], &self.vector);
                    },
                    .simd_store_tail => {
                        _ = try self.take("\x0f\x11\x46\x10", 0);
                        @memcpy(self.string[16..32], &self.vector);
                    },
                    .tail4 => {
                        const instruction = try self.take(x86.MOV_DWORD_RSI_PLUS_16_IMM32_PREFIX, 4);
                        @memcpy(self.string[16..20], instruction[x86.MOV_DWORD_RSI_PLUS_16_IMM32_PREFIX.len..]);
                    },
                    .end4 => _ = try self.take("\xc6\x46\x04\x00", 0),
                    .end8 => _ = try self.take("\xc6\x46\x08\x00", 0),
                    .end16 => _ = try self.take("\xc6\x46\x10\x00", 0),
                    .end20 => _ = try self.take("\xc6\x46\x14\x00", 0),
                    .end32 => _ = try self.take("\xc6\x46\x20\x00", 0),
                    else => unreachable,
                }
                return;
            },
        };
        if (keep_instruction) self.preserve(kept);
    }
};

const Constructor = struct { target: u64, offset: usize };

/// Confirms the next call constructs a C string and is followed by the menu draw call.
fn findConstructor(executable: []const u8, code: []const u8, source: u64) !?Constructor {
    const argument_mask: u16 = Gpr.maskOf(&.{ .rdx, .rsi });
    var cursor: usize = 0;
    for (0..8) |_| {
        if (cursor >= code.len) return null;
        const instruction = decoder.decode(code[cursor..], source + cursor) catch return null;
        const offset = cursor;
        cursor += instruction.length;
        if (instruction.flow == .call) {
            if (instruction.length != JUMP_SIZE or
                !std.mem.startsWith(u8, code[offset..], x86.CALL_REL32_PREFIX)) return null;
            if (!std.mem.startsWith(u8, code[cursor..], DRAW_ARGUMENTS)) return null;
            const target = instruction.branch_target orelse return null;
            const body = (try elf.codeAt(executable, target)) orelse return null;
            if (!std.mem.startsWith(u8, body, elf_constants.C_STRING_CONSTRUCTOR_PREFIX)) return null;
            return .{ .target = target, .offset = offset };
        }
        if (instruction.flow != .next or instruction.effects.registers_accessed & argument_mask != 0) return null;
    }
    return null;
}

/// Matches one complete buffering sequence and preserves unrelated instructions.
fn parseCandidate(
    code: []const u8,
    address: u64,
    file_offset: usize,
    data: []const u8,
    data_address: u64,
    shape: Shape,
) error{Mismatch}!Candidate {
    if (code.len < BUFFER_LOAD_SIZE or !std.mem.startsWith(u8, code, BUFFER_LOAD_PREFIX)) return error.Mismatch;
    var parser: Parse = .{ .code = code, .address = address, .cursor = BUFFER_LOAD_SIZE };
    for (shape.prefix) |op| try parser.step(op, data, data_address, false);
    const start = parser.cursor;
    for (shape.body) |op| try parser.step(op, data, data_address, true);
    if (std.mem.indexOfScalar(u8, parser.string[0..shape.length], 0) != null) return error.Mismatch;
    const center_operand = if (parser.center_operand) |offset|
        if (parser.keep[offset] == (shape.length - 1) / 2) offset else null
    else
        null;
    return .{
        .block = address,
        .address = address + start,
        .file_offset = file_offset + start,
        .span = @intCast(parser.cursor - start),
        .constructor = 0,
        .original = parser.string,
        .original_len = shape.length,
        .kept = parser.keep,
        .kept_len = parser.keep_len,
        .center_operand = center_operand,
        .source_center_operand = if (center_operand != null) parser.original_center.? - start else null,
    };
}

/// Matches a saved buffer pointer derived from a frame object plus a displacement.
fn bufferOrigin(code: []const u8, slot: i32) ?usize {
    const load = x86.MOV_RAX_RBP_DISP32_PREFIX;
    const store = x86.MOV_RBP_DISP32_RAX_PREFIX;
    const add_offset = load.len + @sizeOf(i32);
    const store_offset = add_offset + BUFFER_ADD_PREFIX.len + @sizeOf(i32);
    const end = store_offset + store.len + @sizeOf(i32);
    var origin: ?usize = null;
    var cursor: usize = 0;
    while (std.mem.indexOfPos(u8, code, cursor, load)) |offset| {
        cursor = offset + load.len;
        const body = code[offset..];
        if (body.len >= end and std.mem.startsWith(u8, body[add_offset..], BUFFER_ADD_PREFIX) and
            std.mem.startsWith(u8, body[store_offset..], store) and
            std.mem.readInt(i32, body[store_offset + store.len ..][0..4], .little) == slot) origin = offset;
    }
    return origin;
}

const BufferOffsets = std.StaticBitSet(BUFFER_CHECK_WINDOW);

/// Proves that both loads are reachable and retain the saved buffer on every local path.
fn stableBufferSlot(
    code: []const u8,
    base: u64,
    first: usize,
    second: usize,
    slot: i32,
) bool {
    if (BUFFER_ORIGIN_SIZE > first or first > second or second >= code.len or second >= BUFFER_CHECK_WINDOW)
        return false;

    var boundaries: BufferOffsets = .empty;
    var offset = BUFFER_ORIGIN_SIZE;
    while (offset < second) {
        boundaries.set(offset);
        const step = decoder.decode(code[offset..], base + offset) catch return false;
        offset += step.length;
    }
    if (offset != second) return false;
    boundaries.set(second);
    if (!boundaries.isSet(first)) return false;

    var pending = [2]BufferOffsets{ .empty, .empty };
    var visited = [2]BufferOffsets{ .empty, .empty };
    pending[0].set(BUFFER_ORIGIN_SIZE);
    while (true) {
        const state: usize = if (pending[0].count() != 0) 0 else 1;
        const current = pending[state].findFirstSet() orelse break;
        pending[state].unset(current);
        if (visited[state].isSet(current)) continue;
        visited[state].set(current);
        if (state != 0 and (current == first or current == second)) return false;
        if (current == second) continue;

        const step = decoder.decode(code[current..], base + current) catch return false;
        const dirty = state != 0 or step.flow == .call or
            step.effects.registers_written & Gpr.rbp.mask() != 0 or writesBufferSlot(step, slot);
        const next = &pending[@intFromBool(dirty)];
        if (step.flow == .jump or step.flow == .conditional) {
            const target = step.branch_target orelse return false;
            if (target >= base and target - base <= second) {
                const destination: usize = @intCast(target - base);
                if (!boundaries.isSet(destination)) return false;
                next.set(destination);
            }
        }
        switch (step.flow) {
            .next, .conditional, .call => next.set(current + step.length),
            .jump, .ret, .stop => {},
        }
    }
    return visited[0].isSet(first) and visited[0].isSet(second);
}

/// Checks whether an instruction can overwrite the saved frame slot.
fn writesBufferSlot(step: decoder.Instruction, slot: i32) bool {
    const effects = step.effects;
    if (!effects.writes_memory) return false;
    if (effects.memory_base != Gpr.rbp.slot()) {
        // An arbitrary register (or an indexed address) may point back into the frame.
        return step.rip_relative_address == null or effects.memory_width == 0;
    }
    const location = effects.displacement;
    return location < @as(i64, slot) + @sizeOf(u64) and location + effects.memory_width > slot;
}

// GCC dispatch guarded by an unsigned case-index bound.
const MENU_CASE_BOUND =
    "\x42\x83\x3c\x2a"; // cmp dword ptr [rdx+r13], imm8
const MENU_CASE_LOAD =
    "\x42\x8b\x04\x2a"; // mov eax, [rdx+r13]
const MENU_CASE_JUMP =
    "\x48\x63\x04\x87" ++ // movsxd rax, dword ptr [rdi+rax*4]
    "\x48\x01\xf8" ++ // add rax, rdi
    "\x3e\xff\xe0"; // notrack jmp rax

const MenuTable = struct {
    guard: usize,
    jump: usize,
    address: u64,
    entries: []const u8,
};

/// Resolves a bounded relative table from a read-only data section.
fn menuTable(code: []const u8, base: u64, data: []const u8, data_address: u64) ?MenuTable {
    const bound_size = MENU_CASE_BOUND.len + 1;
    const skip_size = x86.JA_REL32_PREFIX.len + @sizeOf(i32);
    const lea_size = x86.LEA_RDI_RIP_PREFIX.len + @sizeOf(i32);
    var cursor: usize = BUFFER_ORIGIN_SIZE;
    while (std.mem.indexOfPos(u8, code, cursor, MENU_CASE_BOUND)) |guard| {
        cursor = guard + MENU_CASE_BOUND.len;
        const load = guard + bound_size + skip_size;
        const lea = load + MENU_CASE_LOAD.len;
        const jump = lea + lea_size + MENU_CASE_JUMP.len - 3;
        if (jump + 3 > code.len or
            !std.mem.startsWith(u8, code[guard + bound_size ..], x86.JA_REL32_PREFIX) or
            !std.mem.startsWith(u8, code[load..], MENU_CASE_LOAD ++ x86.LEA_RDI_RIP_PREFIX) or
            !std.mem.startsWith(u8, code[lea + lea_size ..], MENU_CASE_JUMP)) continue;
        const count = @as(usize, code[guard + MENU_CASE_BOUND.len]) + 1;
        if (count > MAX_TEXT) continue;
        const instruction = decoder.decode(code[lea..], base + lea) catch continue;
        const address = instruction.rip_relative_address orelse continue;
        if (address < data_address or address - data_address >= data.len) continue;
        const start: usize = @intCast(address - data_address);
        const length = count * @sizeOf(i32);
        if (length > data.len - start) continue;
        return .{ .guard = guard, .jump = jump, .address = address, .entries = data[start..][0..length] };
    }
    return null;
}

const MenuFlow = struct {
    code: []const u8,
    base: u64,
    table: MenuTable,
    slot: i32,
    first: usize,
    second: usize,

    /// Adds an edge inside the inspection window and treats other direct targets as exits.
    fn follow(self: MenuFlow, next: *BufferOffsets, target: u64) void {
        if (target >= self.base and target - self.base < self.code.len) {
            next.set(@intCast(target - self.base));
        }
    }

    /// Checks all switch arms, including paths that return to the dispatch on later iterations.
    fn verify(self: MenuFlow, region: *std.AutoHashMap(u64, bool)) !bool {
        var pending = [2]BufferOffsets{ .empty, .empty };
        var visited = [2]BufferOffsets{ .empty, .empty };
        pending[0].set(BUFFER_ORIGIN_SIZE);
        // Entry at the start of the definition is valid; entry into its middle is not.
        for (1..BUFFER_ORIGIN_SIZE) |byte| try region.put(self.base + byte, false);
        while (true) {
            const state: usize = if (pending[0].findFirstSet() != null) 0 else 1;
            const offset = pending[state].findFirstSet() orelse break;
            pending[state].unset(offset);
            if (visited[state].isSet(offset)) continue;
            if (offset < BUFFER_ORIGIN_SIZE) return false;
            visited[state].set(offset);

            const address = self.base + offset;
            const step = decoder.decode(self.code[offset..], address) catch return false;
            if (offset + step.length > self.code.len) return false;
            const entry = try region.getOrPut(address);
            if (entry.found_existing and !entry.value_ptr.*) return false;
            entry.value_ptr.* = true;
            for (1..step.length) |byte| {
                const interior = try region.getOrPut(address + byte);
                if (interior.found_existing and interior.value_ptr.*) return false;
                interior.value_ptr.* = false;
            }

            // Reject visible frame escapes and unrelated stores while identifying the menu family.
            // Translation supplies its own input to the constructor, so a call need not preserve buffer capacity.
            const effects = step.effects;
            const frames = Gpr.rbp.mask() | Gpr.rsp.mask();
            if (effects.registers_written & Gpr.rbp.mask() != 0 or
                effects.registers_used_as_values & frames != 0) return false;
            const buffer_write = state != 0 and effects.memory_base == Gpr.rsi.slot() and
                effects.displacement >= 0 and effects.displacement + effects.memory_width <= MAX_TEXT + 1;
            if (writesBufferSlot(step, self.slot) and !buffer_write and step.flow != .call and step.flow != .ret)
                return false;

            const load = std.mem.startsWith(u8, self.code[offset..], BUFFER_LOAD_PREFIX) and
                step.length == BUFFER_LOAD_SIZE and
                std.mem.readInt(i32, self.code[offset + BUFFER_LOAD_PREFIX.len ..][0..4], .little) == self.slot;
            const buffer_live = load or (state != 0 and step.flow != .call and
                effects.registers_written & Gpr.rsi.mask() == 0);
            const next = &pending[@intFromBool(buffer_live)];
            switch (step.flow) {
                .jump, .conditional => {
                    if (step.branch_target) |target| {
                        self.follow(next, target);
                    } else if (offset == self.table.jump) {
                        var entries = self.table.entries;
                        while (entries.len != 0) : (entries = entries[@sizeOf(i32)..]) {
                            const displacement = std.mem.readInt(i32, entries[0..@sizeOf(i32)], .little);
                            const target = @as(i128, self.table.address) + displacement;
                            if (target < self.base or target - self.base <= self.table.jump or
                                target - self.base >= self.code.len) return false;
                            const case_offset: usize = @intCast(target - self.base);
                            const body = self.code[case_offset..];
                            if (body.len < BUFFER_LOAD_SIZE or !std.mem.startsWith(u8, body, BUFFER_LOAD_PREFIX) or
                                std.mem.readInt(i32, body[BUFFER_LOAD_PREFIX.len..][0..4], .little) != self.slot)
                                return false;
                            self.follow(next, @intCast(target));
                        }
                    } else return false;
                },
                else => {},
            }
            switch (step.flow) {
                .next, .conditional, .call => self.follow(next, address + step.length),
                .jump, .ret, .stop => {},
            }
        }

        // Direct entries into the bounds check's interior could dispatch with an unchecked index.
        for (self.table.guard + 1..self.table.jump + 1) |byte| {
            if (region.getPtr(self.base + byte)) |member| member.* = false;
        }
        const jump_seen = visited[0].isSet(self.table.jump) or visited[1].isSet(self.table.jump);
        return jump_seen and (visited[0].isSet(self.first) or visited[1].isSet(self.first)) and
            (visited[0].isSet(self.second) or visited[1].isSet(self.second));
    }
};

/// Finds menu labels sharing the verified buffer and blocks direct entries into the edits.
pub fn find(
    allocator: std.mem.Allocator,
    branches: *BranchIndex,
    executable: []const u8,
    strings: executable_layout.Section,
) ![]Candidate {
    const text = (try elf.namedCodeSection(executable, ".text")) orelse return allocator.alloc(Candidate, 0);
    const code = executable[text.offset..][0..text.size];
    const data = executable[strings.offset..][0..strings.size];
    var candidates: std.ArrayList(Candidate) = .empty;
    defer candidates.deinit(allocator);
    var cursor: usize = 0;
    while (std.mem.indexOfPos(u8, code, cursor, BUFFER_LOAD_PREFIX)) |offset| {
        cursor = offset + BUFFER_LOAD_PREFIX.len;
        const address = text.address + offset;
        for (shapes) |shape| {
            var candidate = parseCandidate(
                code[offset..],
                address,
                text.offset +
                    offset,
                data,
                strings.address,
                shape,
            ) catch continue;
            const end = candidate.file_offset - text.offset + candidate.span;
            const constructor = (try findConstructor(executable, code[end..], text.address + end)) orelse continue;
            candidate.constructor = constructor.target;
            const call_offset = candidate.span + constructor.offset;
            candidate.menu_call = call_offset;
            candidate.span = @intCast(call_offset + JUMP_SIZE);
            try candidates.append(allocator, candidate);
            break;
        }
    }

    var verified: std.ArrayList(Candidate) = .empty;
    errdefer verified.deinit(allocator);
    for (candidates.items) |candidate| {
        for (candidates.items) |anchor| {
            const delta = @max(anchor.block, candidate.block) - @min(anchor.block, candidate.block);
            if (anchor.original_len != MAX_TEXT or anchor.constructor != candidate.constructor or
                delta > FAMILY_RADIUS) continue;
            const start: usize = @intCast(@min(anchor.block, candidate.block) - text.address);
            const left: usize = @intCast(candidate.block - text.address);
            const right: usize = @intCast(anchor.block - text.address);
            const slot = std.mem.readInt(i32, code[left + BUFFER_LOAD_PREFIX.len ..][0..4], .little);
            if (std.mem.readInt(i32, code[right + BUFFER_LOAD_PREFIX.len ..][0..4], .little) != slot) continue;
            const end = @max(left, right);
            const search_start = start -| ORIGIN_LOOKBACK;
            const origin = search_start + (bufferOrigin(code[search_start..start], slot) orelse continue);
            const base = text.address + origin;
            const direct = stableBufferSlot(code[origin..], base, start - origin, end - origin, slot);
            if (direct) {
                if (try branches.hasOutsideEntry(allocator, executable, base, base + BUFFER_ORIGIN_SIZE) or
                    try branches.hasOutsideEntry(allocator, executable, base, text.address + end + BUFFER_LOAD_SIZE))
                    continue;
            } else {
                const window = code[origin..][0..@min(code.len - origin, BUFFER_CHECK_WINDOW)];
                const table = menuTable(window, base, data, strings.address) orelse continue;
                const flow: MenuFlow = .{
                    .code = window,
                    .base = base,
                    .table = table,
                    .slot = slot,
                    .first = start - origin,
                    .second = end - origin,
                };
                if (flow.second >= window.len) continue;
                var region = std.AutoHashMap(u64, bool).init(allocator);
                defer region.deinit();
                if (!try flow.verify(&region) or
                    try branches.hasExternalBranchEntry(allocator, executable, &region)) continue;
            }
            try verified.append(allocator, candidate);
            break;
        }
    }
    if (verified.items.len != 0) try branches.markInlineBranchEntries(allocator, executable, Candidate, verified.items);
    return verified.toOwnedSlice(allocator);
}

const JUMP_SIZE = 5;
const RIP_LOAD_SIZE = x86.LEA_RSI_RIP_PREFIX.len + @sizeOf(i32);

/// Returns the padded payload width supported by the verified menu buffer.
pub fn payloadWidth(candidate: Candidate, size: usize) ?usize {
    if (candidate.blocked or size == 0 or size >= MAX_TEXT) return null;
    return if (size < 8) 8 else if (size < 16) 16 else 32;
}

/// Returns the size of the copy and retained instructions.
pub fn instructionSize(candidate: Candidate, width: usize) usize {
    return candidate.kept_len + (if (candidate.destination == .rbp) @as(usize, 1) else 0) +
        (if (width == 32) @as(usize, 21) else 10);
}

/// Returns the padded payload width when the copy and bookkeeping fit in the site.
pub fn copyWidth(candidate: Candidate, size: usize) ?usize {
    if (candidate.menu_call != null) return null;
    const width = payloadWidth(candidate, size) orelse return null;
    return if (instructionSize(candidate, width) <= candidate.span) width else null;
}

/// Returns the executable space needed by a copy stub and its return jump.
pub fn stubSize(candidate: Candidate, width: usize) usize {
    if (candidate.menu_call != null) return RIP_LOAD_SIZE + JUMP_SIZE;
    return instructionSize(candidate, width) + JUMP_SIZE;
}

/// Emits an inline copy and restores the original non-string instructions.
pub fn write(executable: []u8, candidate: Candidate, target: u64, width: usize) !void {
    const code = executable[candidate.file_offset..][0..candidate.span];
    @memset(code, x86.NOP_OPCODE);
    try writeCopy(
        code,
        candidate.address,
        candidate,
        target,
        width,
    );
}

/// Emits a copy stub and links it to the original instruction range.
pub fn writeStub(
    executable: []u8,
    candidate: Candidate,
    target: u64,
    width: usize,
    stub: executable_layout.Section,
) !void {
    if (candidate.menu_call) |call| return writeMenuCall(
        executable,
        candidate,
        call,
        target,
        stub,
    );
    const instruction_size = instructionSize(candidate, width);
    const code = executable[stub.offset..][0..stub.size];
    try writeCopy(
        code,
        stub.address,
        candidate,
        target,
        width,
    );
    try writeJump(code[instruction_size..], stub.address + instruction_size, candidate.address + candidate.span);
    const original = executable[candidate.file_offset..][0..candidate.span];
    @memset(original, x86.NOP_OPCODE);
    try writeJump(original, candidate.address, stub.address);
}

/// Supplies the translation as the constructor's input while leaving original buffer writes intact.
fn writeMenuCall(
    executable: []u8,
    candidate: Candidate,
    call_offset: usize,
    target: u64,
    stub: executable_layout.Section,
) !void {
    const code = executable[stub.offset..][0..stub.size];
    try writeLoad(code, x86.LEA_RSI_RIP_PREFIX, stub.address, target);
    try writeJump(code[RIP_LOAD_SIZE..], stub.address + RIP_LOAD_SIZE, candidate.constructor);
    const call_address = candidate.address + call_offset;
    const displacement = std.math.cast(i32, @as(i128, stub.address) - call_address - JUMP_SIZE) orelse
        return error.StringReferenceOutOfRange;
    const bytes = executable[candidate.file_offset..];
    std.mem.writeInt(i32, bytes[call_offset + x86.CALL_REL32_PREFIX.len ..][0..4], displacement, .little);
    if (candidate.source_center_operand) |offset| bytes[offset] = candidate.kept[candidate.center_operand.?];
}

/// Emits the fixed-width copy and the non-string instructions at the chosen address.
fn writeCopy(
    code: []u8,
    source: u64,
    candidate: Candidate,
    target: u64,
    width: usize,
) !void {
    const load = if (width == 8) "\x48\x8b\x15" else x86.MOVUPS_XMM0_RIP_PREFIX;
    try writeLoad(code, load, source, target);
    const store = switch (candidate.destination) {
        .rsi => if (width == 8) "\x48\x89\x16" else "\x0f\x11\x06",
        .rbp => if (width == 8) "\x48\x89\x55\x00" else "\x0f\x11\x45\x00",
    };
    @memcpy(code[7..][0..store.len], store);
    var end: usize = 7 + store.len;
    if (width == 32) {
        try writeLoad(code[end..], load, source + end, target + 16);
        const tail = if (candidate.destination == .rsi) "\x0f\x11\x46\x10" else "\x0f\x11\x45\x10";
        @memcpy(code[end + 7 ..][0..tail.len], tail);
        end += 7 + tail.len;
    }
    @memcpy(code[end..][0..candidate.kept_len], candidate.kept[0..candidate.kept_len]);
}

/// Writes a direct near jump after verifying the signed displacement.
fn writeJump(code: []u8, source: u64, target: u64) !void {
    const displacement = std.math.cast(i32, @as(i128, target) - @as(i128, source) - JUMP_SIZE) orelse
        return error.StringReferenceOutOfRange;
    code[0] = x86.JMP_REL32_OPCODE;
    std.mem.writeInt(i32, code[1..5], displacement, .little);
}

/// Emits a seven-byte load with a checked RIP-relative displacement.
fn writeLoad(code: []u8, opcode: []const u8, source: u64, target: u64) !void {
    const displacement = encoder.ripLeaDisplacement(source, target) orelse return error.StringReferenceOutOfRange;
    @memcpy(code[0..3], opcode);
    std.mem.writeInt(i32, code[3..7], displacement, .little);
}

test "elf_inline_copy: centers the translated label and fits only complete inline copies" {
    const original =
        BUFFER_LOAD_PREFIX ++ "\xe8\xfc\xff\xff" ++ // mov rsi, [rbp-0x318]
        "\x8b\x85\xf0\xfc\xff\xff" ++ // mov eax, [rbp-0x310]
        "\x4c\x8b\xb5\x00\xfd\xff\xff" ++ // mov r14, [rbp-0x300]
        x86.MOV_DWORD_AT_RSI_IMM32_PREFIX ++ "Quit" ++ "\x83\xe8\x01\xc6\x46\x04\x00";
    var candidate = try parseCandidate(
        original,
        0x1000,
        0,
        "",
        0,
        shapes[1],
    );
    try std.testing.expectEqualSlices(u8, "Quit", candidate.original[0..candidate.original_len]);
    try std.testing.expectEqual(@as(?usize, 8), copyWidth(candidate, 5));
    try std.testing.expectEqual(@as(?usize, null), copyWidth(candidate, 16));
    var patched = original.*;
    candidate.centerOnTranslation(7);
    try write(&patched, candidate, 0x2000, 8);
    const load = try decoder.decode(patched[candidate.file_offset..], candidate.address);
    try std.testing.expectEqual(@as(?u64, 0x2000), load.rip_relative_address);
    try std.testing.expectEqualSlices(u8, "\x48\x89\x16\x83\xe8\x03", patched[candidate.file_offset + 7 ..]);
}

test "elf_inline_copy: a copy stub returns past the original instructions" {
    const original =
        BUFFER_LOAD_PREFIX ++ "\xe8\xfc\xff\xff" ++ // mov rsi, [rbp-0x318]
        "\x8b\x85\xf0\xfc\xff\xff" ++ // mov eax, [rbp-0x310]
        "\x4c\x8b\xb5\x00\xfd\xff\xff" ++ // mov r14, [rbp-0x300]
        x86.MOV_DWORD_AT_RSI_IMM32_PREFIX ++ "Quit" ++ "\x83\xe8\x01\xc6\x46\x04\x00";
    var candidate = try parseCandidate(
        original,
        0x1000,
        0,
        "",
        0,
        shapes[1],
    );
    const width = payloadWidth(candidate, 17).?;
    const stub_len = stubSize(candidate, width);
    var output: [128]u8 = @splat(0);
    @memcpy(output[0..original.len], original);
    candidate.centerOnTranslation(17);
    try writeStub(
        &output,
        candidate,
        0x2000,
        width,
        .{ .address = 0x3000, .offset = 64, .size = stub_len },
    );
    const jump = try decoder.decode(output[candidate.file_offset..], candidate.address);
    try std.testing.expectEqual(@as(?u64, 0x3000), jump.branch_target);
    const load = try decoder.decode(output[64..], 0x3000);
    try std.testing.expectEqual(@as(?u64, 0x2000), load.rip_relative_address);
    const return_offset = instructionSize(candidate, width);
    try std.testing.expectEqual(@as(u8, 8), output[64 + return_offset - 1]);
    const return_jump = try decoder.decode(output[64 + return_offset ..], 0x3000 + return_offset);
    try std.testing.expectEqual(@as(?u64, candidate.address + candidate.span), return_jump.branch_target);
}

test "elf_inline_copy: matches a relocated saved buffer slot" {
    const code =
        x86.MOV_RAX_RBP_DISP32_PREFIX ++ "\xc0\xfd\xff\xff" ++ // mov rax, [rbp-0x240]
        BUFFER_ADD_PREFIX ++ "\x50\x01\x00\x00" ++ // add rax, 0x150
        x86.MOV_RBP_DISP32_RAX_PREFIX ++ "\xe0\xfd\xff\xff"; // mov [rbp-0x220], rax
    try std.testing.expectEqual(@as(?usize, 0), bufferOrigin(code, -0x220));
    try std.testing.expect(bufferOrigin(code, -0x318) == null);
    const load = BUFFER_LOAD_PREFIX ++ "\xe0\xfd\xff\xff"; // mov rsi, [rbp-0x220]
    const redirect = x86.MOV_RBP_DISP32_RAX_PREFIX ++ "\xe0\xfd\xff\xff"; // mov [rbp-0x220], rax
    try std.testing.expect(stableBufferSlot(
        code ++ load ++ load,
        0,
        code.len,
        code.len + load.len,
        -0x220,
    ));
    const overwritten = code ++ load ++ redirect ++ load;
    try std.testing.expect(!stableBufferSlot(
        overwritten,
        0,
        code.len,
        overwritten.len - load.len,
        -0x220,
    ));
}

test "elf_inline_copy: ignores a call on a path that exits before the other load" {
    const origin: [BUFFER_ORIGIN_SIZE]u8 = @splat(x86.NOP_OPCODE);
    const load = BUFFER_LOAD_PREFIX ++ "\xe0\xfd\xff\xff"; // mov rsi, [rbp-0x220]
    const choose = [_]u8{ x86.JE_REL8_OPCODE, load.len + 6 }; // je second_load
    const arm = load ++
        x86.CALL_REL32_PREFIX ++ "\x40\x00\x00\x00" ++ // call constructor
        [_]u8{x86.RET_NEAR_OPCODE}; // ret
    const first = origin.len + choose.len;
    const second = first + arm.len;
    try std.testing.expect(stableBufferSlot(origin ++ choose ++ arm ++ load, 0, first, second, -0x220));
    const falling_through = arm[0 .. arm.len - 1] ++ [_]u8{x86.NOP_OPCODE}; // nop
    try std.testing.expect(!stableBufferSlot(origin ++ choose ++ falling_through ++ load, 0, first, second, -0x220));
}

test "elf_inline_copy: rejects an indirect write through a frame slot alias" {
    const origin: [BUFFER_ORIGIN_SIZE]u8 = @splat(x86.NOP_OPCODE);
    const load = BUFFER_LOAD_PREFIX ++ "\xe0\xfd\xff\xff"; // mov rsi, [rbp-0x220]
    const overwrite =
        "\x48\x8d\x8d\xe0\xfd\xff\xff" ++ // lea rcx, [rbp-0x220]
        "\x48\x89\x01"; // mov [rcx], rax
    const code = origin ++ load ++ overwrite ++ load;
    try std.testing.expect(!stableBufferSlot(
        code,
        0,
        origin.len,
        code.len - load.len,
        -0x220,
    ));
}

test "elf_inline_copy: follows bounded menu cases and rejects a frame address escape" {
    const frame_slot = -0x220;
    const origin: [BUFFER_ORIGIN_SIZE]u8 = @splat(x86.NOP_OPCODE);
    const load = BUFFER_LOAD_PREFIX ++ "\xe0\xfd\xff\xff"; // mov rsi, [rbp-0x220]
    const ret = [_]u8{x86.RET_NEAR_OPCODE}; // ret
    const dispatch =
        MENU_CASE_BOUND ++ "\x01" ++ // cmp dword ptr [rdx+r13], 1
        x86.JA_REL32_PREFIX ++ "\x00\x00\x00\x00" ++ // ja default
        MENU_CASE_LOAD ++
        x86.LEA_RDI_RIP_PREFIX ++ "\x00\x00\x00\x00" ++ // lea rdi, [rip+table]
        MENU_CASE_JUMP;
    const frame_escape = "\x48\x8d\x8d\xe0\xfd\xff\xff"; // lea rcx, [rbp-0x220]
    const first_case = origin.len + dispatch.len;
    const second_case = first_case + load.len + frame_escape.len + ret.len;
    const default_case = second_case + load.len + ret.len;
    const lea_end = first_case - MENU_CASE_JUMP.len;
    const ja_end = origin.len + MENU_CASE_BOUND.len + 1 + x86.JA_REL32_PREFIX.len + @sizeOf(i32);
    const base = 0x1000;
    const table_address = 0x2000;

    const instructions = origin ++ dispatch ++ load ++ frame_escape ++ ret ++ load ++ ret ++ ret;
    var code = instructions.*;
    std.mem.writeInt(i32, code[lea_end - @sizeOf(i32) ..][0..4], table_address - (base + lea_end), .little);
    std.mem.writeInt(i32, code[ja_end - @sizeOf(i32) ..][0..4], default_case - ja_end, .little);
    var entries: [2 * @sizeOf(i32)]u8 = undefined;
    std.mem.writeInt(i32, entries[0..4], base + @as(i32, first_case) - table_address, .little);
    std.mem.writeInt(i32, entries[4..8], base + @as(i32, second_case) - table_address, .little);

    var region = std.AutoHashMap(u64, bool).init(std.testing.allocator);
    defer region.deinit();
    const flow: MenuFlow = .{
        .code = &code,
        .base = base,
        .table = menuTable(&code, base, &entries, table_address).?,
        .slot = frame_slot,
        .first = first_case,
        .second = second_case,
    };
    try std.testing.expect(!try flow.verify(&region));

    @memset(code[first_case + load.len ..][0..frame_escape.len], x86.NOP_OPCODE);
    region.clearRetainingCapacity();
    try std.testing.expect(try flow.verify(&region));

    std.mem.writeInt(i32, entries[4..8], base + @as(i32, second_case) + 1 - table_address, .little);
    region.clearRetainingCapacity();
    try std.testing.expect(!try flow.verify(&region));
}

test "elf_inline_copy: redirects the menu constructor without replacing its buffer stores" {
    const original =
        BUFFER_LOAD_PREFIX ++ "\xe8\xfc\xff\xff" ++ // mov rsi, [rbp-0x318]
        "\x8b\x85\xf0\xfc\xff\xff" ++ // mov eax, [rbp-0x310]
        "\x4c\x8b\xb5\x00\xfd\xff\xff" ++ // mov r14, [rbp-0x300]
        x86.MOV_DWORD_AT_RSI_IMM32_PREFIX ++ "Quit" ++ // mov dword ptr [rsi], 'Quit'
        x86.SUB_EAX_IMM8_PREFIX ++ "\x01" ++ // sub eax, 1
        "\xc6\x46\x04\x00" ++ // mov byte ptr [rsi+4], 0
        x86.CALL_REL32_PREFIX ++ "\x00\x00\x00\x00"; // call constructor
    var candidate = try parseCandidate(
        original,
        0x1000,
        0,
        "",
        0,
        shapes[1],
    );
    candidate.constructor = 0x1800;
    candidate.menu_call = candidate.span;
    candidate.centerOnTranslation(9);
    try std.testing.expectEqual(@as(?usize, null), copyWidth(candidate, 9));

    var output: [128]u8 = @splat(0);
    @memcpy(output[0..original.len], original);
    try writeStub(
        &output,
        candidate,
        0x2000,
        16,
        .{ .address = 0x3000, .offset = 64, .size = stubSize(candidate, 16) },
    );

    const center = candidate.file_offset + candidate.source_center_operand.?;
    const call = candidate.file_offset + candidate.menu_call.?;
    try std.testing.expectEqualSlices(u8, original[0..center], output[0..center]);
    try std.testing.expectEqual(@as(u8, 4), output[center]);
    try std.testing.expectEqualSlices(u8, original[center + 1 .. call], output[center + 1 .. call]);
    const entry = try decoder.decode(output[call..], candidate.address + candidate.span);
    try std.testing.expectEqual(decoder.Flow.call, entry.flow);
    try std.testing.expectEqual(@as(?u64, 0x3000), entry.branch_target);
    const lea = try decoder.decode(output[64..], 0x3000);
    try std.testing.expectEqual(Gpr.rsi.slot(), lea.effects.destination_register);
    try std.testing.expectEqual(@as(?u64, 0x2000), lea.rip_relative_address);
    const jump = try decoder.decode(output[64 + lea.length ..], @as(u64, 0x3000) + lea.length);
    try std.testing.expectEqual(@as(?u64, 0x1800), jump.branch_target);
}
