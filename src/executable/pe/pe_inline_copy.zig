//! Copies verified short Win64 string objects from the PE translation section.

const x86_constants = @import("../x86/x86_constants.zig");
const BranchIndex = @import("../common/branch_index.zig").BranchIndex;
const std = @import("std");
const decoder = @import("../x86/x86_decoder.zig");
const encoder = @import("../x86/x86_encoder.zig");
const pe = @import("pe.zig");

pub const PAYLOAD_SIZE = 16;
const CONSUMER_PROLOGUE =
    "\x40\x53" ++ // rex push rbx
    "\x56" ++ // push rsi
    "\x57" ++ // push rdi
    "\x48\x83\xec\x50" ++ // sub rsp, 0x50
    "\x48\x8b\x05"; // mov rax, QWORD PTR [rip + disp32] (operand follows)
const CONSUMER_STRING_USE =
    "\x48\x33\xc4" ++ // xor rax, rsp
    "\x48\x89\x44\x24\x40" ++ // mov QWORD PTR [rsp+0x40], rax
    "\x49\x63\xd9" ++ // movsxd rbx, r9d
    "\x48\x8b\xf9" ++ // mov rdi, rcx
    "\x48\x83\x7a\x10\x00"; // cmp QWORD PTR [rdx+0x10], 0x0

pub const Candidate = struct {
    address: u64,
    file_offset: usize,
    span: usize,
    original: [8]u8,
    original_len: u8,
    store: [7]u8,
    store_len: usize,
    size_field: [11]u8,
    size_field_len: usize,
    capacity_field: [11]u8,
    capacity_field_len: usize,
    blocked: bool = false,
};

const Memory = struct { displacement: i64, end: usize };

/// Decodes an RBP-relative operand with an eight- or 32-bit displacement.
fn memory(code: []const u8, prefix: []const u8, register: u8) ?Memory {
    if (code.len <= prefix.len or !std.mem.startsWith(u8, code, prefix)) return null;
    const modrm = code[prefix.len];
    if (modrm & 0x3f != (register << 3) | 5) return null;
    const displacement = code[prefix.len + 1 ..];
    return switch (modrm >> 6) {
        1 => if (displacement.len >= 1) .{ .displacement = @as(i8, @bitCast(displacement[0])), .end = prefix.len +
            2 } else null,
        2 => if (displacement.len >= 4) .{
            .displacement = std.mem.readInt(i32, displacement[0..4], .little),
            .end = prefix.len + 5,
        } else null,
        else => null,
    };
}

/// Matches the inline MSVC string object and recovers its four- or eight-byte contents.
fn match(code: []const u8, address: u64, file_offset: usize) ?Candidate {
    if (!std.mem.startsWith(u8, code, x86_constants.XORPS_XMM0_XMM0)) return null;
    var cursor = x86_constants.XORPS_XMM0_XMM0.len;
    const storage = memory(code[cursor..], x86_constants.MOVUPS_STORE_PREFIX, 0) orelse return null;
    var candidate: Candidate = .{
        .address = address,
        .file_offset = file_offset,
        .span = 0,
        .original = @splat(0),
        .original_len = 0,
        .store = @splat(0),
        .store_len = storage.end,
        .size_field = @splat(0),
        .size_field_len = 0,
        .capacity_field = @splat(0),
        .capacity_field_len = 0,
    };
    @memcpy(candidate.store[0..storage.end], code[cursor..][0..storage.end]);
    cursor += storage.end;
    for (0..2) |_| {
        const field = memory(code[cursor..], x86_constants.MOV_RM64_IMM32_PREFIX, 0) orelse return null;
        const end = field.end + @sizeOf(u32);
        if (code.len - cursor < end) return null;
        const value = std.mem.readInt(u32, code[cursor + field.end ..][0..4], .little);
        if (field.displacement == storage.displacement + PAYLOAD_SIZE and (value == 4 or
            value == 8) and candidate.size_field_len == 0)
        {
            candidate.original_len = @intCast(value);
            candidate.size_field_len = end;
            @memcpy(candidate.size_field[0..end], code[cursor..][0..end]);
        } else if (field.displacement == storage.displacement + PAYLOAD_SIZE + @sizeOf(u64) and
            value == PAYLOAD_SIZE - 1 and candidate.capacity_field_len == 0)
        {
            candidate.capacity_field_len = end;
            @memcpy(candidate.capacity_field[0..end], code[cursor..][0..end]);
        } else return null;
        cursor += end;
    }
    if (candidate.original_len == 4) {
        const store = memory(code[cursor..], x86_constants.MOV_IMM_TO_RM_PREFIX, 0) orelse return null;
        if (store.displacement != storage.displacement or code.len - cursor < store.end + 4) return null;
        @memcpy(candidate.original[0..4], code[cursor + store.end ..][0..4]);
        cursor += store.end + 4;
    } else {
        if (code.len - cursor < 10 or !std.mem.startsWith(u8, code[cursor..], x86_constants.MOV_RAX_IMM64_PREFIX))
            return null;
        @memcpy(&candidate.original, code[cursor + x86_constants.MOV_RAX_IMM64_PREFIX.len ..][0..8]);
        cursor += 10;
        const store = memory(code[cursor..], "\x48\x89", 0) orelse return null;
        if (store.displacement != storage.displacement) return null;
        cursor += store.end;
    }
    const nul = memory(code[cursor..], x86_constants.MOV_BYTE_IMM_TO_RM_PREFIX, 0) orelse return null;
    if (nul.displacement != storage.displacement + candidate.original_len or
        code.len - cursor <= nul.end or code[cursor + nul.end] != 0) return null;
    candidate.span = cursor + nul.end + 1;
    if (7 + candidate.store_len + candidate.size_field_len + candidate.capacity_field_len +
        x86_constants.XORPS_XMM0_XMM0.len > candidate.span) return null;
    if (std.mem.indexOfScalar(u8, candidate.original[0..candidate.original_len], 0) != null) return null;
    return candidate;
}

/// Confirms the same stack object is passed to the recognized Win64 text consumer.
pub fn verifyConsumer(executable: []const u8, tail: []const u8, address: u64, slot: i64) !bool {
    const zero_r9 = "\x45\x33\xc9";
    if (!std.mem.startsWith(u8, tail, zero_r9)) return false;
    var cursor: usize = zero_r9.len;
    const object = memory(tail[cursor..], x86_constants.LEA_QWORD_PREFIX, 2) orelse return false;
    if (object.displacement != slot) return false;
    cursor += object.end;
    if (tail.len - cursor < 12 or !std.mem.startsWith(u8, tail[cursor..], x86_constants.LEA_RCX_RIP_PREFIX))
        return false;
    cursor += 7;
    const call = decoder.decode(tail[cursor..], address + cursor) catch return false;
    if (call.flow != .call) return false;
    const code = (try pe.codeAt(executable, call.branch_target orelse return false)) orelse return false;
    return isTextConsumer(code);
}

const STRING_DESTRUCTOR_PREFIX =
    "\x40\x53" ++ // rex push rbx
    "\x48\x83\xec\x20" ++ // sub rsp, 0x20
    "\x48\x8b\x51\x18" ++ // mov rdx, [rcx+0x18]
    "\x48\x8b\xd9" ++ // mov rbx, rcx
    "\x48\x83\xfa\x0f" ++ // cmp rdx, 15
    "\x76\x2c" ++ // jbe inline_cleanup
    "\x48\x8b\x09" ++ // mov rcx, [rcx]
    "\x48\xff\xc2" ++ // inc rdx
    "\x48\x81\xfa\x00\x10\x00\x00" ++ // cmp rdx, 0x1000
    "\x72\x18"; // jb ordinary_delete
const RENDER_CALL_SETUP_SIZE = 3;
const DESTRUCTOR_CALL_OFFSET = STRING_DESTRUCTOR_PREFIX.len + 24;

/// Checks the immediate renderer cleanup against the object's capacity-based destructor.
pub fn verifiesHeapCleanup(executable: []const u8, code: []const u8, address: u64, slot: i64) !bool {
    if (code.len < RENDER_CALL_SETUP_SIZE) return false;
    const argument = memory(code[RENDER_CALL_SETUP_SIZE..], x86_constants.LEA_QWORD_PREFIX, 2) orelse return false;
    const call_end = RENDER_CALL_SETUP_SIZE + argument.end + 7 + 5;
    if (code.len <= call_end) return false;
    const cleanup = call_end + @as(usize, @intFromBool(code[call_end] == x86_constants.NOP_OPCODE));
    const object = memory(code[cleanup..], x86_constants.LEA_QWORD_PREFIX, 1) orelse return false;
    if (object.displacement != slot) return false;
    const call = decoder.decode(code[cleanup + object.end ..], address + cleanup + object.end) catch return false;
    if (call.flow != .call) return false;
    const destructor = (try pe.codeAt(executable, call.branch_target orelse return false)) orelse return false;
    return destructor.len > DESTRUCTOR_CALL_OFFSET and
        std.mem.startsWith(u8, destructor, STRING_DESTRUCTOR_PREFIX) and
        destructor[DESTRUCTOR_CALL_OFFSET] == x86_constants.CALL_REL32_OPCODE;
}

/// Recognizes the shared Win64 text rendering consumer.
pub fn isTextConsumer(code: []const u8) bool {
    const check_offset = CONSUMER_PROLOGUE.len + @sizeOf(i32);
    return std.mem.startsWith(u8, code, CONSUMER_PROLOGUE) and code.len >= check_offset and
        std.mem.startsWith(u8, code[check_offset..], CONSUMER_STRING_USE);
}

/// Checks the candidate against decoded boundaries starting at a known function entry.
fn startsAtInstruction(code: []const u8, address: u64, target: u64) bool {
    const distance = target - address;
    var offset: usize = 0;
    while (offset < distance) {
        if (offset >= code.len) return false;
        const instruction = decoder.decode(code[offset..], address + offset) catch return false;
        offset += instruction.length;
    }
    return offset == distance;
}

/// Finds recognized complete SSO initializers and checks their control-flow entries.
pub fn find(allocator: std.mem.Allocator, branches: *BranchIndex, executable: []const u8) ![]Candidate {
    const text = (try pe.namedCodeSection(executable, ".text")) orelse return allocator.alloc(Candidate, 0);
    const code = executable[text.offset..][0..text.size];
    var candidates: std.ArrayList(Candidate) = .empty;
    errdefer candidates.deinit(allocator);
    var cursor: usize = 0;
    while (std.mem.indexOfPos(u8, code, cursor, x86_constants.XORPS_XMM0_XMM0)) |offset| {
        cursor = offset + x86_constants.XORPS_XMM0_XMM0.len;
        const candidate = match(code[offset..], text.address + offset, text.offset + offset) orelse continue;
        const storage = memory(candidate.store[0..candidate.store_len], x86_constants.MOVUPS_STORE_PREFIX, 0).?;
        if (!try verifyConsumer(
            executable,
            code[offset + candidate.span ..],
            candidate.address + candidate.span,
            storage.displacement,
        )) continue;
        const entry = (try pe.functionStart(executable, candidate.address)) orelse continue;
        const function = (try pe.codeAt(executable, entry)) orelse continue;
        if (!startsAtInstruction(function, entry, candidate.address)) continue;
        try candidates.append(allocator, candidate);
        cursor = offset + candidate.span;
    }
    if (candidates.items.len != 0)
        try branches.markInlineBranchEntries(allocator, executable, Candidate, candidates.items);
    return candidates.toOwnedSlice(allocator);
}

/// Replaces the original stores with a full-width load and an updated SSO length field.
pub fn write(executable: []u8, candidate: Candidate, target: u64, length: u32) !void {
    const displacement = encoder.ripLeaDisplacement(candidate.address, target) orelse
        return error.StringReferenceOutOfRange;
    const code = executable[candidate.file_offset..][0..candidate.span];
    @memset(code, x86_constants.NOP_OPCODE);
    @memcpy(code[0..3], x86_constants.MOVUPS_XMM0_RIP_PREFIX);
    std.mem.writeInt(i32, code[3..7], displacement, .little);
    var cursor: usize = 7;
    @memcpy(code[cursor..][0..candidate.store_len], candidate.store[0..candidate.store_len]);
    cursor += candidate.store_len;
    @memcpy(code[cursor..][0..candidate.size_field_len], candidate.size_field[0..candidate.size_field_len]);
    cursor += candidate.size_field_len;
    std.mem.writeInt(u32, code[cursor - 4 ..][0..4], length, .little);
    @memcpy(code[cursor..][0..candidate.capacity_field_len], candidate.capacity_field[0..candidate.capacity_field_len]);
    cursor += candidate.capacity_field_len;
    @memcpy(code[cursor..][0..x86_constants.XORPS_XMM0_XMM0.len], x86_constants.XORPS_XMM0_XMM0);
}

test "pe_inline_copy: matches an inline object and checks its size and capacity fields" {
    const sample = x86_constants.XORPS_XMM0_XMM0 ++ "\x0f\x11\x45\xd8" ++
        "\x48\xc7\x45\xe8\x04\x00\x00\x00\x48\xc7\x45\xf0\x0f\x00\x00\x00" ++
        "\xc7\x45\xd8Test\xc6\x45\xdc\x00";
    const candidate = match(sample, 0x1000, 0).?;
    try std.testing.expectEqualSlices(u8, "Test", candidate.original[0..candidate.original_len]);
    var output = sample.*;
    try write(&output, candidate, 0x2000, 7);
    const load = try decoder.decode(&output, 0x1000);
    try std.testing.expectEqual(@as(?u64, 0x2000), load.rip_relative_address);
    try std.testing.expectEqual(@as(u32, 7), std.mem.readInt(u32, output[15..19], .little));
    try std.testing.expectEqual(@as(u32, 15), std.mem.readInt(u32, output[23..27], .little));
}

test "pe_inline_copy: rejects an initializer inside an instruction operand" {
    const code =
        "\xb8\x0f\x57\xc0\x00" ++ // mov eax, 0xc0570f
        x86_constants.XORPS_XMM0_XMM0; // xorps xmm0, xmm0
    try std.testing.expect(!startsAtInstruction(code, 0x1000, 0x1001));
    try std.testing.expect(startsAtInstruction(code, 0x1000, 0x1005));
}
