//! Replaces split C-string copies into a verified shared PE menu buffer.

const std = @import("std");
const BranchIndex = @import("../common/branch_index.zig").BranchIndex;
const executable_layout = @import("../common/executable_layout.zig");
const x86 = @import("../x86/x86_constants.zig");
const decoder = @import("../x86/x86_decoder.zig");
const encoder = @import("../x86/x86_encoder.zig");
const Gpr = @import("../x86/x86_registers.zig").Gpr;
const pe = @import("pe.zig");
const inline_copy = @import("pe_inline_copy.zig");

const DISPATCH =
    "\x4a\x63\x0c\x28" ++ // movsxd rcx, DWORD PTR [rax+r13*1]
    "\x83\xf9"; // cmp ecx, imm8 (operand follows)
const TABLE_JUMP =
    "\x49\x03\xc9" ++ // add rcx, r9
    "\xff\xe1"; // jmp rcx
const BUFFER_LEA = encoder.leaBasePrefix(.rbx, .r8, i32);
const BUFFER_LEA_SIZE = BUFFER_LEA.len + @sizeOf(i32);
const DISPATCH_LIMIT = 16;
const ARM_WINDOW = 2048;
const MAX_ORIGINAL = 33;
const CALL_SIZE = 5;
const NUL_SCAN = "\x48\xc7\xc0\xff\xff\xff\xff";
const NUL_SCAN_LOOP =
    "\x48\xff\xc0" ++ // inc rax
    "\x80\x3c\x03\x00" ++ // cmp BYTE PTR [rbx+rax*1], 0x0
    "\x75\xf7"; // jne rel8 -0x9
const CENTER_LABEL_CODE =
    "\xff\xc8" ++ // dec eax
    "\xd1\xf8" ++ // sar eax, 1
    "\x46\x8d\x04\x36" ++ // lea r8d, [rsi+r14*1]
    "\x41\xd1\xf8" ++ // sar r8d, 1
    "\x44\x2b\xc0" ++ // sub r8d, eax
    "\x41\x8b\xd7"; // mov edx, r15d
const CONSTRUCT = "\x48\x8b\xd3"; // mov rdx, rbx
const DRAW =
    x86.NOP_1_BYTE ++ // nop
    "\x45\x33\xc9" ++ // xor r9d, r9d
    "\x41\xb0\x01"; // mov r8b, 0x1

const Chunk = struct { load: []const u8, store: []const u8, width: usize, offset: usize };
const chunks = [_]Chunk{
    .{ .load = encoder.movXmmRipPrefix(.xmm0, false), .store = "\x0f\x11\x03", .width = 16, .offset = 0 },
    .{ .load = encoder.movXmmRipPrefix(.xmm1, false), .store = "\x0f\x11\x4b\x10", .width = 16, .offset = 16 },
    .{ .load = x86.MOVSD_XMM0_RIP_PREFIX, .store = "\xf2\x0f\x11\x03", .width = 8, .offset = 0 },
    .{ .load = x86.MOV_EAX_RIP_PREFIX, .store = "\x89\x03", .width = 4, .offset = 0 },
    .{ .load = x86.MOV_EAX_RIP_PREFIX, .store = "\x89\x43\x10", .width = 4, .offset = 16 },
    .{ .load = encoder.movzxRipPrefix(.rax, 1), .store = "\x88\x43\x04", .width = 1, .offset = 4 },
    .{ .load = encoder.movzxRipPrefix(.rax, 1), .store = "\x88\x43\x08", .width = 1, .offset = 8 },
    .{ .load = encoder.movzxRipPrefix(.rax, 1), .store = "\x88\x43\x10", .width = 1, .offset = 16 },
    .{ .load = encoder.movzxRipPrefix(.rax, 1), .store = "\x88\x43\x14", .width = 1, .offset = 20 },
    .{ .load = encoder.movzxRipPrefix(.rax, 1), .store = "\x88\x43\x20", .width = 1, .offset = 32 },
};

/// Recognized PE menu-text stack buffer copy candidate.
pub const Candidate = struct {
    address: u64,
    file_offset: usize,
    span: usize,
    original: [MAX_ORIGINAL]u8,
    original_len: usize,
    capacity: usize = 0,
    blocked: bool = false,

    /// Returns the half-open `[start, end)` target range checked by `blocksBranch`.
    pub fn branchTargetRange(self: Candidate) struct { start: u64, end: u64 } {
        return .{ .start = self.address - BUFFER_LEA_SIZE, .end = self.address + self.span };
    }

    /// Rejects entries that bypass the verified dispatch to this scratch buffer.
    pub fn blocksBranch(self: Candidate, _: u64, target: u64) bool {
        return target >= self.address - BUFFER_LEA_SIZE and target < self.address + self.span;
    }
};

/// Locates bounded RVA tables selecting sibling copies into the same scratch field.
pub fn find(
    allocator: std.mem.Allocator,
    branches: *BranchIndex,
    executable: []const u8,
    section: executable_layout.Section,
) ![]Candidate {
    const text = (try pe.namedCodeSection(executable, ".text")) orelse return allocator.alloc(Candidate, 0);
    const code = executable[text.offset..][0..text.size];
    const data = executable[section.offset..][0..section.size];
    var candidates: std.ArrayList(Candidate) = .empty;
    defer candidates.deinit(allocator);
    var cursor: usize = 0;
    var sites: std.AutoHashMapUnmanaged(usize, void) = .empty;
    defer sites.deinit(allocator);
    while (std.mem.indexOfPos(u8, code, cursor, DISPATCH)) |offset| {
        cursor = offset + DISPATCH.len;
        const address = text.address + offset;
        const table = try findTable(executable, code[offset..], address) orelse continue;
        var family: [DISPATCH_LIMIT]Candidate = undefined;
        var count: usize = 0;
        var field: ?i32 = null;
        var capacity: usize = 0;
        for (0..table.len / @sizeOf(u32)) |i| {
            const target = std.mem.readInt(u32, table[i * 4 ..][0..4], .little);
            if (target <= address or target - address > ARM_WINDOW) break;
            const case = (try pe.codeAt(executable, target)) orelse break;
            if (case.len < BUFFER_LEA_SIZE or !std.mem.startsWith(u8, case, BUFFER_LEA)) break;
            const displacement = std.mem.readInt(i32, case[BUFFER_LEA.len..][0..4], .little);
            if (field != null and field != displacement) break;
            field = displacement;
            const start = case[BUFFER_LEA_SIZE..];
            const copy_address = @as(u64, target) + BUFFER_LEA_SIZE;
            const candidate = recover(
                start,
                copy_address,
                @intFromPtr(start.ptr) - @intFromPtr(
                    executable.ptr,
                ),
                data,
                section.address,
            ) orelse break;
            if (!try verifyTail(executable, start[candidate.span..], candidate.address + candidate.span)) break;
            capacity = @max(capacity, candidate.original_len + 1);
            family[count] = candidate;
            count += 1;
        }
        if (count != table.len / @sizeOf(u32)) continue;
        for (family[0..count]) |*candidate| {
            const site = try sites.getOrPut(allocator, candidate.file_offset);
            if (site.found_existing) continue;
            candidate.capacity = capacity;
            try candidates.append(allocator, candidate.*);
        }
    }
    if (candidates.items.len != 0)
        try branches.markInlineBranchEntries(allocator, executable, Candidate, candidates.items);
    return candidates.toOwnedSlice(allocator);
}

/// Resolves the image-base-relative jump table following the unsigned bounds check.
fn findTable(executable: []const u8, code: []const u8, address: u64) !?[]const u8 {
    const limit_offset = DISPATCH.len;
    const branch_offset = limit_offset + 1;
    const base_offset = branch_offset + 6;
    const table_offset = base_offset + x86.RIP_LEA_SIZE;
    const jump_offset = table_offset + x86.MOV_ECX_R9_RCX_SCALE4_DISP32_PREFIX.len + @sizeOf(u32);
    if (code.len < jump_offset + TABLE_JUMP.len or code[limit_offset] >= DISPATCH_LIMIT or
        !std.mem.startsWith(u8, code[branch_offset..], x86.JA_REL32_PREFIX) or
        !std.mem.startsWith(u8, code[base_offset..], encoder.leaRipPrefix(.r9)) or
        !std.mem.startsWith(u8, code[table_offset..], x86.MOV_ECX_R9_RCX_SCALE4_DISP32_PREFIX) or
        !std.mem.startsWith(u8, code[jump_offset..], TABLE_JUMP)) return null;
    const base = decoder.decode(code[base_offset..], address + base_offset) catch return null;
    if (base.rip_relative_address != 0) return null;
    const table_operand = table_offset + x86.MOV_ECX_R9_RCX_SCALE4_DISP32_PREFIX.len;
    const table_rva = std.mem.readInt(u32, code[table_operand..][0..4], .little);
    const table = (try pe.codeAt(executable, table_rva)) orelse return null;
    const size = (@as(usize, code[limit_offset]) + 1) * @sizeOf(u32);
    return if (table.len >= size) table[0..size] else null;
}

/// Reassembles consecutive loads and stores and requires an explicit copied NUL.
fn recover(
    code: []const u8,
    address: u64,
    file_offset: usize,
    data: []const u8,
    data_rva: u64,
) ?Candidate {
    var original: [MAX_ORIGINAL]u8 = @splat(0);
    var cursor: usize = 0;
    var length: usize = 0;
    while (length < original.len) {
        const chunk = matchChunk(code[cursor..], length) orelse break;
        const instruction = decoder.decode(code[cursor..], address + cursor) catch return null;
        const target = instruction.rip_relative_address orelse return null;
        if (target < data_rva or target - data_rva > data.len or chunk.width > data.len - (target - data_rva) or
            chunk.width > original.len - length) return null;
        @memcpy(original[length..][0..chunk.width], data[@intCast(target - data_rva)..][0..chunk.width]);
        length += chunk.width;
        cursor += instruction.length + chunk.store.len;
    }
    if (length < 2 or original[length - 1] != 0 or std.mem.indexOfScalar(u8, original[0 .. length - 1], 0) != null)
        return null;
    return .{
        .address = address,
        .file_offset = file_offset,
        .span = cursor,
        .original = original,
        .original_len = length - 1,
    };
}

/// Checks a load and adjacent store to the next byte of the common buffer.
fn matchChunk(code: []const u8, offset: usize) ?Chunk {
    for (chunks) |chunk| {
        const load_size = chunk.load.len + @sizeOf(i32);
        if (chunk.offset == offset and code.len >= load_size + chunk.store.len and
            std.mem.startsWith(u8, code, chunk.load) and
            std.mem.startsWith(u8, code[load_size..], chunk.store)) return chunk;
    }
    return null;
}

/// Confirms centering by length and construction and drawing of the same label.
fn verifyTail(executable: []const u8, code: []const u8, address: u64) !bool {
    if (!std.mem.startsWith(u8, code, NUL_SCAN)) return false;
    var cursor: usize = NUL_SCAN.len;
    const padding = decoder.decode(code[cursor..], address + cursor) catch return false;
    const instruction = code[cursor..][0..padding.length];
    if (std.mem.eql(u8, instruction, x86.NOP_1_BYTE) or
        std.mem.eql(u8, instruction, x86.NOP_2_BYTES) or
        std.mem.startsWith(u8, instruction, x86.MULTIBYTE_NOP_PREFIX) or
        std.mem.startsWith(u8, instruction, x86.NOP_6_BYTES[0..3]))
        cursor += padding.length;
    if (!std.mem.startsWith(u8, code[cursor..], NUL_SCAN_LOOP ++ CENTER_LABEL_CODE ++
        encoder.leaRipPrefix(.rcx))) return false;
    cursor += NUL_SCAN_LOOP.len + CENTER_LABEL_CODE.len + x86.RIP_LEA_SIZE + CALL_SIZE;
    if (cursor >= code.len or code.len - cursor <= CONSTRUCT.len or
        !std.mem.startsWith(u8, code[cursor..], CONSTRUCT)) return false;
    cursor += CONSTRUCT.len;
    const slot = readFrameSlot(code, &cursor, .rcx) orelse return false;
    const constructor_address = callTarget(code, address, cursor) orelse return false;
    const constructor = (try pe.codeAt(executable, constructor_address)) orelse return false;
    if (!try pe.isCStringConstructor(executable, constructor_address, constructor)) return false;
    cursor += CALL_SIZE;
    if (!std.mem.startsWith(u8, code[cursor..], DRAW)) return false;
    cursor += DRAW.len;
    const draw_slot = readFrameSlot(code, &cursor, .rdx) orelse return false;
    if (slot != draw_slot) return false;
    if (!std.mem.startsWith(u8, code[cursor..], encoder.leaRipPrefix(.rcx))) return false;
    cursor += x86.RIP_LEA_SIZE;
    const consumer_address = callTarget(code, address, cursor) orelse return false;
    const consumer = (try pe.codeAt(executable, consumer_address)) orelse return false;
    return inline_copy.isTextConsumer(consumer);
}

/// Returns the displacement of an RBP-relative address used for the menu string.
fn readFrameSlot(code: []const u8, cursor: *usize, comptime register: Gpr) ?i32 {
    const rest = code[cursor.*..];
    inline for (.{ i8, i32 }) |T| {
        const prefix = encoder.leaBasePrefix(register, .rbp, T);
        if (rest.len >= prefix.len + @sizeOf(T) and std.mem.startsWith(u8, rest, prefix)) {
            cursor.* += prefix.len + @sizeOf(T);
            return std.mem.readInt(T, rest[prefix.len..][0..@sizeOf(T)], .little);
        }
    }
    return null;
}

test "pe_menu_copy: reads short and wide frame slots and rejects truncated operands" {
    const code = comptime encoder.leaBasePrefix(.rcx, .rbp, i8) ++ "\xf0" ++ // lea rcx, [rbp-16]
        encoder.leaBasePrefix(.rdx, .rbp, i32) ++ "\xf0\xff\xff\xff"; // lea rdx, [rbp-16]
    var cursor: usize = 0;
    try std.testing.expectEqual(@as(?i32, -16), readFrameSlot(code, &cursor, .rcx));
    try std.testing.expectEqual(@as(?i32, null), readFrameSlot(code[0 .. code.len - 1], &cursor, .rdx));
    try std.testing.expectEqual(@as(?i32, -16), readFrameSlot(code, &cursor, .rdx));
    try std.testing.expectEqual(code.len, cursor);
}

/// Resolves the target address of a direct call in the menu rendering sequence.
fn callTarget(code: []const u8, address: u64, offset: usize) ?u64 {
    if (offset >= code.len or code[offset] != x86.CALL_REL32_OPCODE) return null;
    const call = decoder.decode(code[offset..], address + offset) catch return null;
    return call.branch_target;
}

/// Chooses a copy that fits the instruction span and the proven scratch capacity.
pub fn payloadWidth(candidate: Candidate, length: usize) ?usize {
    if (length == 0 or length >= candidate.capacity or length >= 32) return null;
    const width: usize = if (length < 16) 16 else if (length < 20) 20 else 32;
    const code_size: usize = switch (width) {
        16 => 10,
        20 => 19,
        32 => 21,
        else => return null,
    };
    return if (width <= candidate.capacity and code_size <= candidate.span) width else null;
}

/// Emits straight-line loads from the translation and preserves the original NUL scan.
pub fn write(executable: []u8, candidate: Candidate, target: u64, width: usize) !void {
    const code = executable[candidate.file_offset..][0..candidate.span];
    @memset(code, x86.NOP_OPCODE);
    try writeLoad(
        code,
        candidate.address,
        target,
        encoder.movXmmRipPrefix(.xmm0, false),
        "\x0f\x11\x03",
    );
    switch (width) {
        16 => {},
        20 => try writeLoad(
            code[10..],
            candidate.address + 10,
            target + 16,
            x86.MOV_EAX_RIP_PREFIX,
            "\x89\x43\x10",
        ),
        32 => try writeLoad(
            code[10..],
            candidate.address + 10,
            target + 16,
            encoder.movXmmRipPrefix(.xmm0, false),
            "\x0f\x11\x43\x10",
        ),
        else => return error.InvalidStringReference,
    }
}

/// Writes a RIP-relative load with its adjacent buffer store.
fn writeLoad(
    code: []u8,
    address: u64,
    target: u64,
    load: []const u8,
    store: []const u8,
) !void {
    const load_size = load.len + @sizeOf(i32);
    const displacement = std.math.cast(i32, @as(i128, target) - address - load_size) orelse
        return error.InvalidStringReference;
    @memcpy(code[0..load.len], load);
    std.mem.writeInt(i32, code[load.len..][0..4], displacement, .little);
    @memcpy(code[load_size..][0..store.len], store);
}

test "pe_menu_copy: grows a sixteen-byte label using the proven shared capacity" {
    const code =
        "\x0f\x10\x05\xf9\x0f\x00\x00" ++ // movups xmm0,XMMWORD PTR [rip+0xff9]
        "\x0f\x11\x03" ++ // movups XMMWORD PTR [rbx],xmm0
        "\x0f\xb6\x05\xff\x0f\x00\x00" ++ // movzx  eax,BYTE PTR [rip+0xfff]
        "\x88C\x10"; // mov    BYTE PTR [rbx+0x10],al
    const original = "ABCDEFGHIJKLMNOP\x00";
    var candidate = recover(
        code,
        0x1000,
        0,
        original,
        0x2000,
    ).?;
    try std.testing.expectEqualStrings(original[0..16], candidate.original[0..candidate.original_len]);
    candidate.capacity = 17;
    try std.testing.expect(payloadWidth(candidate, 17) == null);
    candidate.capacity = 33;
    const width = payloadWidth(candidate, 17).?;
    try std.testing.expectEqual(@as(usize, 20), width);
    try std.testing.expect(payloadWidth(candidate, 20) == null);
    var patched = code.*;
    try write(&patched, candidate, 0x3000, width);
    const head = try decoder.decode(&patched, candidate.address);
    const tail = try decoder.decode(patched[10..], candidate.address + 10);
    try std.testing.expectEqual(@as(?u64, 0x3000), head.rip_relative_address);
    try std.testing.expectEqual(@as(?u64, 0x3010), tail.rip_relative_address);
    try std.testing.expectEqualSlices(u8, "\x89\x43\x10\x90", patched[16..]);
}
