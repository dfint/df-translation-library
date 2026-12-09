//! Copies verified short Win64 string objects from the PE translation section.

const x86_constants = @import("../x86/x86_constants.zig");
const BranchIndex = @import("../common/branch_index.zig").BranchIndex;
const std = @import("std");
const decoder = @import("../x86/x86_decoder.zig");
const encoder = @import("../x86/x86_encoder.zig");
const pe = @import("pe.zig");
const assembled = @import("../common/assembled_strings.zig");
const layout = @import("../common/executable_layout.zig");
const Dictionary = @import("../../dictionary/Dictionary.zig");
const registers = @import("../x86/x86_registers.zig");
const Gpr = registers.Gpr;
const Xmm = registers.Xmm;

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
    original: [PAYLOAD_SIZE - 1]u8,
    original_len: u8,
    store: [7]u8,
    store_len: usize,
    size_field: [11]u8,
    size_field_len: usize,
    capacity_field: [11]u8,
    capacity_field_len: usize,
    heap_constructor: ?u64 = null,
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
fn matchHeader(code: []const u8, address: u64, file_offset: usize) ?Candidate {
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
        if (field.displacement == storage.displacement + PAYLOAD_SIZE and
            value > 0 and value < PAYLOAD_SIZE and candidate.size_field_len == 0)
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
    if (candidate.original_len == 0 or candidate.capacity_field_len == 0) return null;
    candidate.span = cursor;
    return candidate;
}

/// Decodes the original immediate-only string forms.
fn match(code: []const u8, address: u64, file_offset: usize) ?Candidate {
    var candidate = matchHeader(code, address, file_offset) orelse return null;
    const storage = memory(candidate.store[0..candidate.store_len], x86_constants.MOVUPS_STORE_PREFIX, 0).?;
    var cursor = candidate.span;
    if (candidate.original_len == 4) {
        const store = memory(code[cursor..], x86_constants.MOV_IMM_TO_RM_PREFIX, 0) orelse return null;
        if (store.displacement != storage.displacement or code.len - cursor < store.end + 4) return null;
        @memcpy(candidate.original[0..4], code[cursor + store.end ..][0..4]);
        cursor += store.end + 4;
    } else if (candidate.original_len == 8) {
        if (code.len - cursor < 10 or !std.mem.startsWith(u8, code[cursor..], x86_constants.MOV_RAX_IMM64_PREFIX))
            return null;
        @memcpy(candidate.original[0..8], code[cursor + x86_constants.MOV_RAX_IMM64_PREFIX.len ..][0..8]);
        cursor += 10;
        const store = memory(code[cursor..], "\x48\x89", 0) orelse return null;
        if (store.displacement != storage.displacement) return null;
        cursor += store.end;
    } else return null;
    const nul = memory(code[cursor..], x86_constants.MOV_BYTE_IMM_TO_RM_PREFIX, 0) orelse return null;
    if (nul.displacement != storage.displacement + candidate.original_len or
        code.len - cursor <= nul.end or code[cursor + nul.end] != 0) return null;
    candidate.span = cursor + nul.end + 1;
    if (7 + candidate.store_len + candidate.size_field_len + candidate.capacity_field_len +
        x86_constants.XORPS_XMM0_XMM0.len > candidate.span) return null;
    if (std.mem.indexOfScalar(u8, candidate.original[0..candidate.original_len], 0) != null) return null;
    return candidate;
}

const FragmentScan = struct {
    allocator: std.mem.Allocator,
    data: []const u8,
    data_address: u64,
    dictionary: ?*const Dictionary,
    matches: *std.ArrayList(assembled.Match),
};

/// Finds a verified NUL store after writes confined to the in-place MSVC buffer.
fn fragmentEnd(code: []const u8, address: u64, candidate: Candidate, slot: i64) ?usize {
    var cursor = candidate.span;
    for (0..16) |_| {
        if (cursor >= code.len) return null;
        const instruction = decoder.decode(code[cursor..], address + cursor) catch return null;
        const effects = instruction.effects;
        cursor += instruction.length;
        if (instruction.flow != .next) return null;
        if (effects.writes_memory) {
            if (effects.memory_base != Gpr.rbp.slot() or effects.displacement < slot or
                effects.displacement + effects.memory_width > slot + PAYLOAD_SIZE or effects.registers_written != 0 or
                !(effects.immediate_source or effects.source_register == Gpr.rax.slot() or
                    instruction.vector.store_register == Xmm.xmm0.slot())) return null;
            if (effects.memory_width == 1 and effects.displacement == slot + candidate.original_len and
                effects.immediate_source and instruction.immediates[0].?.value == 0) return cursor;
        } else {
            if (effects.registers_written & ~Gpr.rax.mask() != 0 or
                instruction.vector.written & ~Xmm.xmm0.mask() != 0) return null;
            const scalar = effects.destination_register == Gpr.rax.slot();
            const rip_load = instruction.rip_relative_address != null and
                (scalar or instruction.vector.load_register == Xmm.xmm0.slot());
            if (!rip_load and !(scalar and effects.immediate_source)) return null;
        }
    }
    return null;
}

/// Reconstructs scalar and SIMD fragments using the same byte tracker as ELF.
fn matchFragments(code: []const u8, address: u64, file_offset: usize, scan: FragmentScan) !?Candidate {
    var candidate = matchHeader(code, address, file_offset) orelse return null;
    const storage = memory(candidate.store[0..candidate.store_len], x86_constants.MOVUPS_STORE_PREFIX, 0).?;
    const end = fragmentEnd(code, address, candidate, storage.displacement) orelse return null;
    if (end < 7 + candidate.store_len + candidate.size_field_len + candidate.capacity_field_len +
        x86_constants.XORPS_XMM0_XMM0.len) return null;
    scan.matches.clearRetainingCapacity();
    try assembled.scanCode(
        scan.allocator,
        code[candidate.span..end],
        address + candidate.span,
        scan.data,
        scan.data_address,
        scan.dictionary,
        scan.matches,
    );
    var matched = false;
    for (scan.matches.items) |entry| {
        if (entry.base_register_slot != Gpr.rbp.slot() or entry.displacement != storage.displacement or
            entry.text.len != candidate.original_len or !entry.terminated) continue;
        if (matched and !std.mem.eql(u8, candidate.original[0..candidate.original_len], entry.text)) return null;
        @memcpy(candidate.original[0..entry.text.len], entry.text);
        matched = true;
    }
    if (!matched) return null;
    candidate.span = end;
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

/// Confirms the call target matches the MSVC std::string capacity-based destructor.
pub fn isStringDestructor(executable: []const u8, target: u64) !bool {
    const destructor = (try pe.codeAt(executable, target)) orelse return false;
    return destructor.len > DESTRUCTOR_CALL_OFFSET and
        std.mem.startsWith(u8, destructor, STRING_DESTRUCTOR_PREFIX) and
        destructor[DESTRUCTOR_CALL_OFFSET] == x86_constants.CALL_REL32_OPCODE;
}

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
    return isStringDestructor(executable, call.branch_target orelse return false);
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
/// Supply an arena allocator when scanning without a dictionary.
pub fn find(
    allocator: std.mem.Allocator,
    branches: *BranchIndex,
    executable: []const u8,
    strings: layout.Section,
    dictionary: ?*const Dictionary,
) ![]Candidate {
    const text = (try pe.namedCodeSection(executable, ".text")) orelse return allocator.alloc(Candidate, 0);
    const code = executable[text.offset..][0..text.size];
    var candidates: std.ArrayList(Candidate) = .empty;
    errdefer candidates.deinit(allocator);
    var matches: std.ArrayList(assembled.Match) = .empty;
    defer matches.deinit(allocator);
    const scan: FragmentScan = .{
        .allocator = allocator,
        .data = executable[strings.offset..][0..strings.size],
        .data_address = strings.address,
        .dictionary = dictionary,
        .matches = &matches,
    };
    var constructor: ?u64 = null;
    var searched_constructor = false;
    var cursor: usize = 0;
    while (std.mem.indexOfPos(u8, code, cursor, x86_constants.XORPS_XMM0_XMM0)) |offset| {
        cursor = offset + x86_constants.XORPS_XMM0_XMM0.len;
        const address = text.address + offset;
        const file_offset = text.offset + offset;
        var candidate = match(code[offset..], address, file_offset) orelse
            (try matchFragments(code[offset..], address, file_offset, scan)) orelse continue;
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
        const original = candidate.original[0..candidate.original_len];
        const translation_value = if (dictionary) |keys| try keys.get(.{ .original_string = original }) else null;
        if (translation_value) |translation| {
            if (translation.len >= PAYLOAD_SIZE and candidate.span >= HEAP_SETUP_SIZE and
                try pe.supportsStubFrame(executable, candidate.address, null) and
                try verifiesHeapCleanup(
                    executable,
                    code[offset + candidate.span ..],
                    candidate.address + candidate.span,
                    storage.displacement,
                ))
            {
                if (!searched_constructor) {
                    constructor = try pe.findLengthConstructor(executable, text);
                    searched_constructor = true;
                }
                candidate.heap_constructor = constructor;
            }
        }
        try candidates.append(allocator, candidate);
        cursor = offset + candidate.span;
    }
    if (candidates.items.len != 0)
        try branches.markInlineBranchEntries(allocator, executable, Candidate, candidates.items);
    return candidates.toOwnedSlice(allocator);
}

const SAVE_RENDER_R8 = "\x4c\x89\x04\x24"; // mov [rsp], r8
const RESTORE_RENDER_R8 = "\x4c\x8b\x04\x24"; // mov r8, [rsp]
const HEAP_OBJECT_LEA_SIZE = encoder.leaBase(.rcx, .rbp, @as(i32, 0)).len;
const HEAP_SETUP_SIZE = SAVE_RENDER_R8.len + HEAP_OBJECT_LEA_SIZE + 7 +
    x86_constants.MOV_R8D_IMM32_PREFIX.len + 4 + 5 + RESTORE_RENDER_R8.len;

/// Constructs an owned heap string inside the original function and preserves the renderer's incoming R8 argument.
fn writeHeap(executable: []u8, candidate: Candidate, target: u64, length: u32) !void {
    const constructor = candidate.heap_constructor orelse return error.InvalidStringReference;
    const storage = memory(candidate.store[0..candidate.store_len], x86_constants.MOVUPS_STORE_PREFIX, 0).?;
    const object = SAVE_RENDER_R8.len;
    const payload = object + HEAP_OBJECT_LEA_SIZE;
    const size = payload + 7;
    const operand = size + x86_constants.MOV_R8D_IMM32_PREFIX.len;
    const call = operand + 4;
    const displacement = encoder.ripLeaDisplacement(candidate.address + payload, target) orelse
        return error.StringReferenceOutOfRange;
    var call_bytes: [5]u8 = undefined;
    try encoder.writeNearCall(&call_bytes, candidate.address + call, constructor);

    const code = executable[candidate.file_offset..][0..candidate.span];
    @memset(code, x86_constants.NOP_OPCODE);
    // The verified constructor uses the other three home slots and keeps this spill intact.
    @memcpy(code[0..SAVE_RENDER_R8.len], SAVE_RENDER_R8);
    const object_lea = encoder.leaBase(.rcx, .rbp, @as(i32, @intCast(storage.displacement)));
    @memcpy(code[object..][0..object_lea.len], &object_lea);
    const payload_lea = encoder.ripLea(.rdx, displacement);
    @memcpy(code[payload..][0..payload_lea.len], &payload_lea);
    @memcpy(code[size..][0..x86_constants.MOV_R8D_IMM32_PREFIX.len], x86_constants.MOV_R8D_IMM32_PREFIX);
    std.mem.writeInt(u32, code[operand..][0..4], length, .little);
    @memcpy(code[call..][0..call_bytes.len], &call_bytes);
    @memcpy(code[call + call_bytes.len ..][0..RESTORE_RENDER_R8.len], RESTORE_RENDER_R8);
}

/// Emits the verified heap constructor or replaces the original inline stores.
pub fn write(executable: []u8, candidate: Candidate, target: u64, length: u32) !void {
    if (length >= PAYLOAD_SIZE) return writeHeap(executable, candidate, target, length);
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

test "pe_inline_copy: reconstructs split RIP-relative inline text" {
    const load_csv = @import("../../dictionary/load_csv_dictionary.zig");
    const sample =
        x86_constants.XORPS_XMM0_XMM0 ++ // xorps xmm0, xmm0
        "\x0f\x11\x45\xd8" ++ // movups [rbp-0x28], xmm0
        "\x48\xc7\x45\xe8\x05\x00\x00\x00" ++ // mov qword ptr [rbp-0x18], 5
        "\x48\xc7\x45\xf0\x0f\x00\x00\x00" ++ // mov qword ptr [rbp-0x10], 15
        x86_constants.MOV_EAX_RIP_PREFIX ++ "\x00\x00\x00\x00" ++ // mov eax, [rip]
        "\x89\x45\xd8" ++ // mov [rbp-0x28], eax
        "\xc6\x45\xdc!" ++ // mov byte ptr [rbp-0x24], '!'
        "\xc6\x45\xdd\x00"; // mov byte ptr [rbp-0x23], 0
    var dictionary = try load_csv.loadFromBytes(std.testing.allocator, "Test!,Replacement\n", .context_free);
    defer dictionary.deinit();
    var matches: std.ArrayList(assembled.Match) = .empty;
    defer matches.deinit(std.testing.allocator);
    const candidate = (try matchFragments(sample, 0x1000, 0, .{
        .allocator = std.testing.allocator,
        .data = "Test",
        .data_address = 0x1000 + sample.len - 11,
        .dictionary = &dictionary,
        .matches = &matches,
    })).?;
    try std.testing.expectEqualStrings("Test!", candidate.original[0..candidate.original_len]);
}

test "pe_inline_copy: constructs a grown string with a native call and restores R8" {
    const sample = x86_constants.XORPS_XMM0_XMM0 ++ "\x0f\x11\x45\xd8" ++
        "\x48\xc7\x45\xe8\x04\x00\x00\x00\x48\xc7\x45\xf0\x0f\x00\x00\x00" ++
        "\xc7\x45\xd8Test\xc6\x45\xdc\x00";
    var candidate = match(sample, 0x1000, 0).?;
    var output = sample.*;
    try std.testing.expectError(error.InvalidStringReference, write(&output, candidate, 0x2000, 28));
    try std.testing.expectEqualSlices(u8, sample, &output);
    candidate.heap_constructor = 0x100000000;
    try std.testing.expectError(error.InvalidStringReference, write(&output, candidate, 0x2000, 28));
    try std.testing.expectEqualSlices(u8, sample, &output);
    candidate.heap_constructor = 0x3000;
    try std.testing.expectError(error.StringReferenceOutOfRange, write(&output, candidate, 0x100000000, 28));
    try std.testing.expectEqualSlices(u8, sample, &output);
    try write(&output, candidate, 0x2000, 28);
    try std.testing.expectEqualSlices(u8, SAVE_RENDER_R8, output[0..SAVE_RENDER_R8.len]);
    const call_offset = HEAP_SETUP_SIZE - RESTORE_RENDER_R8.len - 5;
    const call = try decoder.decode(output[call_offset..], 0x1000 + call_offset);
    try std.testing.expectEqual(decoder.Flow.call, call.flow);
    try std.testing.expectEqual(@as(?u64, 0x3000), call.branch_target);
    try std.testing.expectEqualSlices(u8, RESTORE_RENDER_R8, output[call_offset + 5 ..][0..RESTORE_RENDER_R8.len]);
}
