//! Relocates verified Win64 heap strings assembled from constant fragments.

const std = @import("std");
const branches = @import("../common/branch_index.zig");
const layout = @import("../common/executable_layout.zig");
const padding = @import("../common/padding_patch.zig");
const decoder = @import("../x86/x86_decoder.zig");
const Gpr = decoder.Gpr;
const Xmm = decoder.Xmm;
const x86 = @import("../x86/x86_constants.zig");
const pe = @import("pe.zig");
const inline_copy = @import("pe_inline_copy.zig");
const Dictionary = @import("../../Dictionary.zig");

const CALL_SIZE = 5;
const WRITE_LENGTH_SIZE = x86.MOV_QWORD_RBP_DISP32_IMM32_PREFIX.len + 2 * @sizeOf(u32);
const MAX_LENGTH = 512;
const COPY_SETUP =
    "\x4c\x8b\xd6" ++ // mov r10, rsi
    "\x4c\x8b\xdf" ++ // mov r11, rdi
    "\x48\x8b\xf8"; // mov rdi, rax
const COPY_AND_RESTORE =
    x86.REP_MOVSB ++ // rep movs BYTE PTR [rdi], BYTE PTR [rsi]
    "\x49\x8b\xf2" ++ // mov rsi, r10
    "\x49\x8b\xfb" ++ // mov rdi, r11
    x86.MOV_RCX_RAX; // mov rcx, rax
const JMP_REL32_SIZE = 5;
const STUB_SIZE = COPY_SETUP.len + decoder.RIP_LEA_SIZE + x86.MOV_ECX_IMM32_PREFIX.len + @sizeOf(u32) +
    COPY_AND_RESTORE.len + JMP_REL32_SIZE;

const LoadShape = struct {
    opcode_prefix: []const u8,
    byte_width: usize,
    vector_register: ?Xmm = null,
    scalar_register: Gpr = .rax,
};

const loads = [_]LoadShape{
    .{ .opcode_prefix = x86.MOVUPS_XMM0_RIP_PREFIX, .byte_width = 16, .vector_register = .xmm0 },
    .{ .opcode_prefix = x86.MOVUPS_XMM1_RIP_PREFIX, .byte_width = 16, .vector_register = .xmm1 },
    .{ .opcode_prefix = x86.MOV_ECX_RIP_PREFIX, .byte_width = 4, .scalar_register = .rcx },
    .{ .opcode_prefix = x86.MOVZX_ECX_WORD_RIP_PREFIX, .byte_width = 2, .scalar_register = .rcx },
    .{ .opcode_prefix = x86.MOVAPS_XMM0_RIP_PREFIX, .byte_width = 16, .vector_register = .xmm0 },
    .{ .opcode_prefix = x86.MOVAPS_XMM1_RIP_PREFIX, .byte_width = 16, .vector_register = .xmm1 },
    .{ .opcode_prefix = x86.MOVSD_XMM0_RIP_PREFIX, .byte_width = 8, .vector_register = .xmm0 },
    .{ .opcode_prefix = x86.MOV_EAX_RIP_PREFIX, .byte_width = 4 },
    .{ .opcode_prefix = x86.MOVZX_EAX_WORD_RIP_PREFIX, .byte_width = 2 },
    .{ .opcode_prefix = x86.MOVZX_EAX_BYTE_RIP_PREFIX, .byte_width = 1 },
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
    render_slot: ?i32 = null,
    blocked: bool = false,
};

const Consumer = enum { append_string, render_packed, render_immediate };

const Object = struct {
    slot: i64,
    length: u32,
    capacity: u32,
    size_operand: usize,
    capacity_operand: usize,
    copy: usize,
    consumer: Consumer,
};

/// Verifies that the allocator request and MSVC string fields describe the same heap buffer.
fn readObject(
    executable: []const u8,
    code: []const u8,
    address: u64,
    strings: layout.Section,
) !?Object {
    const call_offset = x86.MOV_ECX_IMM32_PREFIX.len + @sizeOf(u32);
    const saved = call_offset + CALL_SIZE;
    if (code.len <= saved or !std.mem.startsWith(u8, code, x86.MOV_ECX_IMM32_PREFIX)) return null;
    const consumer: Consumer = if (std.mem.startsWith(u8, code[saved..], x86.MOV_RDX_RAX))
        .render_packed
    else if (std.mem.startsWith(u8, code[saved..], x86.MOV_RCX_RAX))
        .append_string
    else
        .render_immediate;
    const pointer_offset = saved + switch (consumer) {
        .render_packed => x86.MOV_RDX_RAX.len,
        .append_string => x86.MOV_RCX_RAX.len,
        .render_immediate => 0,
    };
    if (pointer_offset >= code.len) return null;
    const allocation = std.mem.readInt(u32, code[x86.MOV_ECX_IMM32_PREFIX.len..][0..4], .little);
    if (allocation < 32 or allocation > MAX_LENGTH or allocation % 16 != 0) return null;
    const call = decoder.decode(code[call_offset..], address + call_offset) catch return null;
    if (call.flow != .call or call.length != CALL_SIZE or
        !try pe.isHeapStringAllocator(executable, call.branch_target orelse return null)) return null;

    const pointer = decoder.decode(code[pointer_offset..], address + pointer_offset) catch return null;
    if (pointer.effects.memory_base != Gpr.rbp.slot() or pointer.effects.memory_width != 8 or
        pointer.effects.source_register != Gpr.rax.slot()) return null;
    const slot = pointer.effects.displacement;
    var cursor = pointer_offset + pointer.length;
    if (consumer == .render_packed) return readRenderObject(
        executable,
        code[cursor..],
        address + cursor,
        strings,
        .{
            .slot = slot,
            .length = 0,
            .capacity = allocation - 1,
            .size_operand = 0,
            .capacity_operand = 0,
            .copy = cursor,
            .consumer = consumer,
        },
    );
    var length: u32 = 0;
    var size_operand: usize = 0;
    var capacity_operand: usize = 0;
    for (0..2) |_| {
        if (cursor >= code.len) return null;
        const store = decoder.decode(code[cursor..], address + cursor) catch return null;
        const immediate = store.immediates[0] orelse return null;
        if (!store.effects.immediate_source or immediate.bit_size != 32 or store.effects.memory_width != 8 or
            store.effects.memory_base != Gpr.rbp.slot()) return null;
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
        .consumer = consumer,
    };
}

/// Reads the original packed length and capacity, leaving the shared constant intact.
fn readRenderObject(
    executable: []const u8,
    code: []const u8,
    address: u64,
    strings: layout.Section,
    fields: Object,
) ?Object {
    if (!std.mem.startsWith(u8, code, x86.MOVDQA_XMM0_RIP_PREFIX)) return null;
    const load = decoder.decode(code, address) catch return null;
    const target = load.rip_relative_address orelse return null;
    if (target < strings.address or target - strings.address > strings.size or
        strings.size - (target - strings.address) < 16) return null;
    const source = strings.offset + @as(usize, @intCast(target - strings.address));
    const length = std.mem.readInt(u64, executable[source..][0..8], .little);
    const capacity = std.mem.readInt(u64, executable[source + 8 ..][0..8], .little);
    if (capacity != fields.capacity or length < 16 or length > capacity) return null;
    const tail = code[load.length..];
    if (!std.mem.startsWith(u8, tail, x86.MOVDQU_STORE_PREFIX)) return null;
    const store = decoder.decode(tail, address + load.length) catch return null;
    if (store.effects.memory_base != Gpr.rbp.slot() or store.effects.memory_width != 16 or
        store.effects.displacement != fields.slot + 16 or store.vector.store_register != Xmm.xmm0.slot()) return null;
    var result = fields;
    result.copy += load.length + store.length;
    result.length = @intCast(length);
    return result;
}

/// Confirms the next call appends to the same local string object.
fn reachesAppend(executable: []const u8, code: []const u8, address: u64, slot: i64) !bool {
    const object = pe.R8D_LOAD_SIZE + decoder.RIP_LEA_SIZE;
    if (code.len <= object or !std.mem.startsWith(u8, code, pe.R8D_LOAD_PREFIX) or
        !std.mem.startsWith(u8, code[pe.R8D_LOAD_SIZE..], x86.LEA_RDX_RIP_PREFIX)) return false;
    const lea = decoder.decode(code[object..], address + object) catch return false;
    if (!std.mem.startsWith(u8, code[object..], x86.LEA_QWORD_PREFIX) or
        lea.effects.registers_written != Gpr.rcx.mask() or lea.effects.registers_read != Gpr.rbp.mask()) return false;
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
    const object = (try readObject(executable, code, address, strings)) orelse return null;
    var cursor = object.copy;
    var count: usize = 0;
    var text: [MAX_LENGTH]u8 = undefined;
    var vectors: usize = 0;
    var buffer_in_rax = true;
    while (count < object.length) {
        if (cursor >= code.len) return null;
        var matched = false;
        inline for (loads) |shape| {
            if (!matched and std.mem.startsWith(u8, code[cursor..], shape.opcode_prefix)) {
                const load = decoder.decode(code[cursor..], address + cursor) catch return null;
                const target = load.rip_relative_address orelse return null;
                const width = shape.byte_width;
                if (target < strings.address or target - strings.address > strings.size or
                    width > strings.size - (target - strings.address) or width > object.length - count) return null;
                if (load.effects.registers_written & Gpr.rax.mask() != 0) buffer_in_rax = false;
                cursor += load.length;
                if (cursor >= code.len) return null;
                const store = decoder.decode(code[cursor..], address + cursor) catch return null;
                if (store.effects.memory_width != width or store.effects.displacement != count) return null;
                if (shape.vector_register) |register| {
                    if (store.effects.memory_base != Gpr.rax.slot() or !buffer_in_rax) return null;
                    if (width == 16) {
                        if (store.vector.store_register != register.slot()) return null;
                        vectors += 1;
                    } else if (!std.mem.startsWith(u8, code[cursor..], x86.MOVSD_STORE_PREFIX) or
                        code[cursor + 3] & 0x38 != 0) return null;
                } else {
                    const source_register = shape.scalar_register;
                    const base: Gpr = switch (object.consumer) {
                        .append_string => if (source_register == .rax) .rcx else return null,
                        .render_packed => if (source_register == .rcx and buffer_in_rax) .rax else .rdx,
                        .render_immediate => if (buffer_in_rax) .rax else return null,
                    };
                    if (store.effects.memory_base != base.slot() or
                        store.effects.source_register != source_register.slot()) return null;
                }
                const source: usize = strings.offset + @as(usize, @intCast(target - strings.address));
                @memcpy(text[count..][0..width], executable[source..][0..width]);
                count += width;
                cursor += store.length;
                matched = true;
            }
        }
        if (!matched) return null;
    }
    const min_vectors: usize = if (object.consumer == .render_immediate) 1 else 2;
    if (vectors < min_vectors or cursor >= code.len) return null;
    const zero = decoder.decode(code[cursor..], address + cursor) catch return null;
    if (zero.effects.memory_width != 1 or zero.effects.displacement != count) return null;
    cursor += zero.length;
    if (object.consumer != .append_string) {
        const base = if (object.consumer == .render_packed) Gpr.rdx else Gpr.rax;
        if (zero.effects.memory_base != base.slot() or !zero.effects.immediate_source or
            zero.immediates[0] == null or zero.immediates[0].?.value != 0 or
            !try inline_copy.verifyConsumer(executable, code[cursor..], address + cursor, object.slot)) return null;
    } else {
        if (zero.effects.memory_base != Gpr.rcx.slot() or
            zero.effects.source_register != Gpr.r13.slot() or
            !try reachesAppend(executable, code[cursor..], address + cursor, object.slot)) return null;
    }
    const entry = dictionary.entries.getEntry(.{ .original_string = text[0..count] }) orelse return null;
    return .{
        .block = address,
        .address = address + object.copy,
        .span = cursor - object.copy,
        .file_offset = file_offset + object.copy,
        .allocation = file_offset + x86.MOV_ECX_IMM32_PREFIX.len,
        .size = file_offset + object.size_operand,
        .capacity = file_offset + object.capacity_operand,
        .original_capacity = object.capacity,
        .render_slot = if (object.consumer != .append_string) std.math.cast(i32, object.slot + 16) orelse return null else null,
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
    while (std.mem.indexOfPos(u8, code, cursor, x86.MOV_ECX_IMM32_PREFIX)) |start| {
        cursor = start + x86.MOV_ECX_IMM32_PREFIX.len;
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

/// Returns the copy stub size, including the length store for a render object.
pub fn stubSize(candidate: Candidate) usize {
    return STUB_SIZE + if (candidate.render_slot != null) WRITE_LENGTH_SIZE else @as(usize, 0);
}

/// Writes the resized heap fields and a bounded copy preserving Win64 nonvolatile registers.
pub fn write(
    bytes: []u8,
    candidate: Candidate,
    target: u64,
    length: u32,
    stub: layout.Section,
) !void {
    if (candidate.render_slot != null and length > candidate.original_capacity) return error.InvalidStringReference;
    const capacity = @max(length | 15, candidate.original_capacity);
    const code = bytes[stub.offset..][0..stub.size];
    @memcpy(code[0..COPY_SETUP.len], COPY_SETUP);
    const lea = code[COPY_SETUP.len..][0..decoder.RIP_LEA_SIZE];
    @memcpy(lea[0..x86.LEA_RSI_RIP_PREFIX.len], x86.LEA_RSI_RIP_PREFIX);
    const displacement = decoder.ripLeaDisplacement(stub.address + COPY_SETUP.len, target) orelse
        return error.InvalidStringReference;
    std.mem.writeInt(i32, lea[x86.LEA_RSI_RIP_PREFIX.len..][0..4], displacement, .little);
    const count = COPY_SETUP.len + lea.len;
    @memcpy(code[count..][0..x86.MOV_ECX_IMM32_PREFIX.len], x86.MOV_ECX_IMM32_PREFIX);
    std.mem.writeInt(u32, code[count + x86.MOV_ECX_IMM32_PREFIX.len ..][0..4], length + 1, .little);
    const copy = count + x86.MOV_ECX_IMM32_PREFIX.len + @sizeOf(u32);
    @memcpy(code[copy..][0..COPY_AND_RESTORE.len], COPY_AND_RESTORE);
    var jump = copy + COPY_AND_RESTORE.len;
    if (candidate.render_slot) |slot| {
        const field = code[jump..][0..WRITE_LENGTH_SIZE];
        @memcpy(field[0..x86.MOV_QWORD_RBP_DISP32_IMM32_PREFIX.len], x86.MOV_QWORD_RBP_DISP32_IMM32_PREFIX);
        std.mem.writeInt(i32, field[x86.MOV_QWORD_RBP_DISP32_IMM32_PREFIX.len..][0..4], slot, .little);
        std.mem.writeInt(u32, field[WRITE_LENGTH_SIZE - 4 ..][0..4], length, .little);
        jump += field.len;
    }
    try writeJump(code[jump..][0..JMP_REL32_SIZE], stub.address + jump, candidate.address + candidate.span);

    const original = bytes[candidate.file_offset..][0..candidate.span];
    try writeJump(original[0..JMP_REL32_SIZE], candidate.address, stub.address);
    @memset(original[JMP_REL32_SIZE..], x86.NOP_OPCODE);
    if (candidate.render_slot == null) {
        std.mem.writeInt(u32, bytes[candidate.allocation..][0..4], capacity + 1, .little);
        std.mem.writeInt(u32, bytes[candidate.size..][0..4], length, .little);
        std.mem.writeInt(u32, bytes[candidate.capacity..][0..4], capacity, .little);
    }
}

/// Encodes a near jump to the translated copy or original continuation.
fn writeJump(code: *[JMP_REL32_SIZE]u8, address: u64, target: u64) !void {
    const offset = std.math.cast(i32, @as(i128, target) - address - JMP_REL32_SIZE) orelse
        return error.InvalidStringReference;
    code[0] = x86.JMP_REL32_OPCODE;
    std.mem.writeInt(i32, code[1..5], offset, .little);
}

test "pe_heap_copy: render copy changes only the length of the heap object" {
    var bytes: [256]u8 = @splat(0);
    const candidate: Candidate = .{
        .block = 0x1000,
        .address = 0x1020,
        .span = 32,
        .file_offset = 32,
        .allocation = 1,
        .size = 0,
        .capacity = 0,
        .original_capacity = 47,
        .original = "Help text",
        .render_slot = -24,
    };
    const stub = layout.Section{ .address = 0x2000, .offset = 128, .size = stubSize(candidate) };
    try std.testing.expectError(error.InvalidStringReference, write(&bytes, candidate, 0x3000, 48, stub));
    try write(&bytes, candidate, 0x3000, 45, stub);
    try std.testing.expectEqualSlices(u8, &@as([32]u8, @splat(0)), bytes[0..32]);
    const field_offset = stub.offset + stub.size - JMP_REL32_SIZE - WRITE_LENGTH_SIZE;
    const field = try decoder.decode(bytes[field_offset..], stub.address + field_offset - stub.offset);
    try std.testing.expectEqual(@as(i64, -24), field.effects.displacement);
    try std.testing.expectEqual(@as(u64, 45), field.immediates[0].?.value);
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
        decoder.RIP_LEA_SIZE + x86.MOV_ECX_IMM32_PREFIX.len ..][0..4], .little));
    const jump = try decoder.decode(body[body.len - JMP_REL32_SIZE ..], stub.address + body.len - JMP_REL32_SIZE);
    try std.testing.expectEqual(@as(?u64, candidate.address + candidate.span), jump.branch_target);
}
