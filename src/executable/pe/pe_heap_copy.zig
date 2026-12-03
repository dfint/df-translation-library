//! Relocates verified Win64 heap strings assembled from constant fragments.

const std = @import("std");
const branches = @import("../common/branch_index.zig");
const layout = @import("../common/executable_layout.zig");
const padding = @import("../common/padding_patch.zig");
const decoder = @import("../x86/x86_decoder.zig");
const x86 = @import("../x86/x86_constants.zig");
const pe = @import("pe.zig");
const Dictionary = @import("../../Dictionary.zig");

const ALLOCATION = "\xb9";
const CALL_SIZE = 5;
const SAVE_ALLOCATED_POINTER = "\x48\x8b\xc8";
const MAX_LENGTH = 512;
const COPY_SETUP = "\x4c\x8b\xd6\x4c\x8b\xdf\x48\x8b\xf8";
const COPY_COUNT = "\xb9";
const COPY_AND_RESTORE = "\xf3\xa4\x49\x8b\xf2\x49\x8b\xfb\x48\x8b\xc8";
const JMP_REL32_SIZE = 5;
pub const STUB_SIZE = COPY_SETUP.len + decoder.RIP_LEA_SIZE + COPY_COUNT.len + @sizeOf(u32) +
    COPY_AND_RESTORE.len + JMP_REL32_SIZE;

const Register = enum(u8) { rax = 1, rcx = 2, rbp = 6, r13 = 14 };
const loads = .{
    .{ "\x0f\x28\x05", 16, 1 },
    .{ "\x0f\x28\x0d", 16, 2 },
    .{ "\xf2\x0f\x10\x05", 8, 1 },
    .{ "\x8b\x05", 4, 0 },
    .{ "\x0f\xb7\x05", 2, 0 },
    .{ "\x0f\xb6\x05", 1, 0 },
};

pub const Candidate = struct {
    block: u64,
    address: u64,
    span: usize,
    file_offset: usize,
    allocation: usize,
    size: usize,
    capacity: usize,
    original_capacity: u32,
    original: []const u8,
    blocked: bool = false,
};

const Object = struct {
    slot: i64,
    length: u32,
    capacity: u32,
    size_operand: usize,
    capacity_operand: usize,
    copy: usize,
};

/// Verifies that the allocator request and MSVC string fields describe the same heap buffer.
fn readObject(executable: []const u8, code: []const u8, address: u64) !?Object {
    const call_offset = ALLOCATION.len + @sizeOf(u32);
    const saved = call_offset + CALL_SIZE;
    const pointer_offset = saved + SAVE_ALLOCATED_POINTER.len;
    if (code.len <= pointer_offset or !std.mem.startsWith(u8, code, ALLOCATION) or
        !std.mem.startsWith(u8, code[saved..], SAVE_ALLOCATED_POINTER)) return null;
    const allocation = std.mem.readInt(u32, code[ALLOCATION.len..][0..4], .little);
    if (allocation < 32 or allocation > MAX_LENGTH or allocation % 16 != 0) return null;
    const call = decoder.decode(code[call_offset..], address + call_offset) catch return null;
    if (call.flow != .call or call.length != CALL_SIZE or
        !try pe.isHeapStringAllocator(executable, call.branch_target orelse return null)) return null;

    const pointer = decoder.decode(code[pointer_offset..], address + pointer_offset) catch return null;
    if (pointer.effects.memory_base != @backingInt(Register.rbp) or pointer.effects.memory_width != 8 or
        pointer.effects.source_register != @backingInt(Register.rax)) return null;
    const slot = pointer.effects.displacement;
    var cursor = pointer_offset + pointer.length;
    var length: u32 = 0;
    var size_operand: usize = 0;
    var capacity_operand: usize = 0;
    for (0..2) |_| {
        if (cursor >= code.len) return null;
        const store = decoder.decode(code[cursor..], address + cursor) catch return null;
        const immediate = store.immediates[0] orelse return null;
        if (!store.effects.immediate_source or immediate.bit_size != 32 or store.effects.memory_width != 8 or
            store.effects.memory_base != @backingInt(Register.rbp)) return null;
        if (store.effects.displacement == slot + 16 and size_operand == 0 and
            immediate.value >= 16 and immediate.value < allocation)
        {
            length = @intCast(immediate.value);
            size_operand = cursor + immediate.byte_offset;
        } else if (store.effects.displacement == slot + 24 and capacity_operand == 0 and
            immediate.value == allocation - 1)
        {
            capacity_operand = cursor + immediate.byte_offset;
        } else return null;
        cursor += store.length;
    }
    if (size_operand == 0 or capacity_operand == 0) return null;
    return .{
        .slot = slot,
        .length = length,
        .capacity = allocation - 1,
        .size_operand = size_operand,
        .capacity_operand = capacity_operand,
        .copy = cursor,
    };
}

/// Confirms the next call appends to the same local string object.
fn reachesAppend(executable: []const u8, code: []const u8, address: u64, slot: i64) !bool {
    const object = pe.R8D_LOAD_SIZE + decoder.RIP_LEA_SIZE;
    if (code.len <= object or !std.mem.startsWith(u8, code, pe.R8D_LOAD_PREFIX) or
        !std.mem.startsWith(u8, code[pe.R8D_LOAD_SIZE..], x86.LEA_RDX_RIP_PREFIX)) return false;
    const lea = decoder.decode(code[object..], address + object) catch return false;
    if (!std.mem.startsWith(u8, code[object..], "\x48\x8d") or
        lea.effects.registers_written != 1 << 1 or lea.effects.registers_read != 1 << 5) return false;
    const modrm = code[object + 2];
    const displacement: i64 = switch (modrm) {
        0x4d => @as(i8, @bitCast(code[object + 3])),
        0x8d => if (lea.length == 7) std.mem.readInt(i32, code[object + 3 ..][0..4], .little) else return false,
        else => return false,
    };
    if (displacement != slot) return false;
    const call = decoder.decode(code[object + lea.length ..], address + object + lea.length) catch return false;
    if (call.flow != .call) return false;
    return padding.isPeLengthConsumer((try pe.codeAt(executable, call.branch_target orelse
        return false)) orelse return false);
}

/// Collects a complete chain of consecutive constant loads and writes.
fn match(
    executable: []const u8,
    code: []const u8,
    address: u64,
    file_offset: usize,
    strings: layout.Section,
    dictionary: *const Dictionary,
) !?Candidate {
    const object = (try readObject(executable, code, address)) orelse return null;
    var cursor = object.copy;
    var count: usize = 0;
    var text: [MAX_LENGTH]u8 = undefined;
    var vectors: usize = 0;
    while (count < object.length) {
        if (cursor >= code.len) return null;
        var matched = false;
        inline for (loads) |shape| {
            if (!matched and std.mem.startsWith(u8, code[cursor..], shape[0])) {
                const load = decoder.decode(code[cursor..], address + cursor) catch return null;
                const target = load.rip_relative_address orelse return null;
                const width = shape[1];
                if (target < strings.address or target - strings.address > strings.size or
                    width > strings.size - (target - strings.address) or width > object.length - count) return null;
                cursor += load.length;
                if (cursor >= code.len) return null;
                const store = decoder.decode(code[cursor..], address + cursor) catch return null;
                if (store.effects.memory_width != width or store.effects.displacement != count) return null;
                if (shape[2] != 0) {
                    if (store.effects.memory_base != @backingInt(Register.rax)) return null;
                    if (width == 16) {
                        if (store.vector.store_register != shape[2]) return null;
                        vectors += 1;
                    } else if (!std.mem.startsWith(u8, code[cursor..], "\xf2\x0f\x11") or
                        code[cursor + 3] & 0x38 != 0) return null;
                } else if (store.effects.memory_base != @backingInt(Register.rcx) or
                    store.effects.source_register != @backingInt(Register.rax)) return null;
                const source: usize = strings.offset + @as(usize, @intCast(target - strings.address));
                @memcpy(text[count..][0..width], executable[source..][0..width]);
                count += width;
                cursor += store.length;
                matched = true;
            }
        }
        if (!matched) return null;
    }
    if (vectors < 2 or cursor >= code.len) return null;
    const zero = decoder.decode(code[cursor..], address + cursor) catch return null;
    if (zero.effects.memory_base != @backingInt(Register.rcx) or zero.effects.memory_width != 1 or
        zero.effects.source_register != @backingInt(Register.r13) or zero.effects.displacement != count) return null;
    cursor += zero.length;
    if (!try reachesAppend(executable, code[cursor..], address + cursor, object.slot)) return null;
    const entry = dictionary.entries.getEntry(.{ .original_string = text[0..count] }) orelse return null;
    return .{
        .block = address,
        .address = address + object.copy,
        .span = cursor - object.copy,
        .file_offset = file_offset + object.copy,
        .allocation = file_offset + ALLOCATION.len,
        .size = file_offset + object.size_operand,
        .capacity = file_offset + object.capacity_operand,
        .original_capacity = object.capacity,
        .original = entry.key_ptr.original_string,
    };
}

/// Finds and guards complete heap string initializers.
pub fn find(
    allocator: std.mem.Allocator,
    index: *branches.BranchIndex,
    executable: []const u8,
    strings: layout.Section,
    dictionary: *const Dictionary,
) ![]Candidate {
    const text = (try pe.namedCodeSection(executable, ".text")) orelse return allocator.alloc(Candidate, 0);
    const code = executable[text.offset..][0..text.size];
    var candidates: std.ArrayList(Candidate) = .empty;
    errdefer candidates.deinit(allocator);
    var cursor: usize = 0;
    while (std.mem.indexOfPos(u8, code, cursor, ALLOCATION)) |start| {
        cursor = start + ALLOCATION.len;
        const candidate = (try match(
            executable,
            code[start..],
            text.address +
                start,
            text.offset + start,
            strings,
            dictionary,
        )) orelse continue;
        try candidates.append(allocator, candidate);
        cursor = start + (candidate.address - candidate.block) + candidate.span;
    }
    if (candidates.items.len != 0)
        try index.markInlineBranchEntries(allocator, executable, Candidate, candidates.items);
    return candidates.toOwnedSlice(allocator);
}

/// Writes the resized heap fields and a bounded copy preserving Win64 nonvolatile registers.
pub fn write(
    bytes: []u8,
    candidate: Candidate,
    target: u64,
    length: u32,
    stub: layout.Section,
) !void {
    const capacity = @max(length | 15, candidate.original_capacity);
    const code = bytes[stub.offset..][0..stub.size];
    @memcpy(code[0..COPY_SETUP.len], COPY_SETUP);
    const lea = code[COPY_SETUP.len..][0..decoder.RIP_LEA_SIZE];
    @memcpy(lea[0..x86.LEA_RSI_RIP_PREFIX.len], x86.LEA_RSI_RIP_PREFIX);
    const displacement = decoder.ripLeaDisplacement(stub.address + COPY_SETUP.len, target) orelse
        return error.InvalidStringReference;
    std.mem.writeInt(i32, lea[x86.LEA_RSI_RIP_PREFIX.len..][0..4], displacement, .little);
    const count = COPY_SETUP.len + lea.len;
    @memcpy(code[count..][0..COPY_COUNT.len], COPY_COUNT);
    std.mem.writeInt(u32, code[count + COPY_COUNT.len ..][0..4], length + 1, .little);
    const copy = count + COPY_COUNT.len + @sizeOf(u32);
    @memcpy(code[copy..][0..COPY_AND_RESTORE.len], COPY_AND_RESTORE);
    const jump = copy + COPY_AND_RESTORE.len;
    try writeJump(code[jump..][0..JMP_REL32_SIZE], stub.address + jump, candidate.address + candidate.span);

    const original = bytes[candidate.file_offset..][0..candidate.span];
    try writeJump(original[0..JMP_REL32_SIZE], candidate.address, stub.address);
    @memset(original[JMP_REL32_SIZE..], 0x90);
    std.mem.writeInt(u32, bytes[candidate.allocation..][0..4], capacity + 1, .little);
    std.mem.writeInt(u32, bytes[candidate.size..][0..4], length, .little);
    std.mem.writeInt(u32, bytes[candidate.capacity..][0..4], capacity, .little);
}

/// Encodes a near jump to the translated copy or original continuation.
fn writeJump(code: *[JMP_REL32_SIZE]u8, address: u64, target: u64) !void {
    const offset = std.math.cast(i32, @as(i128, target) - address - JMP_REL32_SIZE) orelse
        return error.InvalidStringReference;
    code[0] = 0xe9;
    std.mem.writeInt(i32, code[1..5], offset, .little);
}

test "pe_heap_copy: resizes the allocation and copies the terminated translation" {
    var bytes: [256]u8 = @splat(0);
    const candidate: Candidate = .{
        .block = 0x1000,
        .address = 0x1020,
        .span = 32,
        .file_offset = 32,
        .allocation = 1,
        .size = 16,
        .capacity = 24,
        .original_capacity = 127,
        .original = "Help text",
    };
    const stub = layout.Section{ .address = 0x2000, .offset = 128, .size = STUB_SIZE };
    try write(
        &bytes,
        candidate,
        0x3000,
        180,
        stub,
    );
    try std.testing.expectEqual(@as(u32, 192), std.mem.readInt(u32, bytes[1..5], .little));
    try std.testing.expectEqual(@as(u32, 180), std.mem.readInt(u32, bytes[16..20], .little));
    try std.testing.expectEqual(@as(u32, 191), std.mem.readInt(u32, bytes[24..28], .little));
    const entry = try decoder.decode(bytes[candidate.file_offset..], candidate.address);
    try std.testing.expectEqual(@as(?u64, stub.address), entry.branch_target);
    const body = bytes[stub.offset..][0..stub.size];
    const lea = try decoder.decode(body[COPY_SETUP.len..], stub.address + COPY_SETUP.len);
    try std.testing.expectEqual(@as(?u64, 0x3000), lea.rip_relative_address);
    try std.testing.expectEqual(@as(u32, 181), std.mem.readInt(u32, body[COPY_SETUP.len +
        decoder.RIP_LEA_SIZE + COPY_COUNT.len ..][0..4], .little));
    const jump = try decoder.decode(body[body.len - JMP_REL32_SIZE ..], stub.address + body.len - JMP_REL32_SIZE);
    try std.testing.expectEqual(@as(?u64, candidate.address + candidate.span), jump.branch_target);
}
