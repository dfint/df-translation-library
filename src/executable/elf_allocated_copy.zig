//! Recognizes short translations of GCC heap-backed std::string assembly.

const std = @import("std");
const elf = @import("elf.zig");
const decoder = @import("x86_decoder.zig");
const assembled = @import("elf_assembled_strings.zig");
const Dictionary = @import("../Dictionary.zig");
const format = @import("format.zig");

pub const PAYLOAD_SIZE = 16;
const MAX_BODY_SIZE = 192;
const ALLOCATION = "\x48\x89\x1c\x24\xe8";
const CALL_SIZE = 5;
const LOAD_OFFSET = 14;
const LOAD_SIZE = 8;
const LOAD = "\x66\x0f\x6f\x05";
const RESULT_STORE = "\x0f\x11\x00";
const OBJECT_POINTER = "\x48\x89\x04\x24";
const OBJECT_CAPACITY = "\x48\xc7\x44\x24\x10";
const OBJECT_LENGTH = "\x48\xc7\x44\x24\x08";
const FIELD_SIZE = 4;
const RAX_SLOT = 1;
const RAX_BIT = 1 << (RAX_SLOT - 1);
const RSP_BIT = 1 << 4;
const consumers = [_][]const u8{
    "_ZN17curses_text_boxst13add_paragraphERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEi",
    "_ZN9graphicst5addstERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE13justificationi",
    "_ZN9graphicst10addst_flagERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE13justificationij",
};

pub const Candidate = struct {
    block: u64,
    address: u64,
    span: usize,
    load_file_offset: usize,
    length_file_offset: usize,
    original: []const u8,
    blocked: bool = false,
};

const Assembly = struct {
    end: usize,
    length_offset: usize,
    consumer: u64,
};

/// Verifies the initial vector store and final heap string fields.
fn matchBody(code: []const u8, address: u64, original_length: u32) ?Assembly {
    var cursor: usize = LOAD_OFFSET + LOAD_SIZE;
    var stores_head = false;
    var original_vector_live = true;
    while (cursor < code.len) {
        const tail = code[cursor..];
        if (std.mem.startsWith(u8, tail, OBJECT_POINTER)) {
            if (stores_head) return matchObject(tail, address + cursor, cursor, original_length);
            return null;
        }

        const instruction = decoder.decode(tail, address + cursor) catch return null;
        if (instruction.flow != .next or instruction.effects.registers_written & (RAX_BIT | RSP_BIT) != 0)
            return null;
        if (std.mem.startsWith(u8, tail, RESULT_STORE)) {
            if (stores_head) return null;
            stores_head = true;
        } else {
            if (!safeInstruction(instruction, tail, original_length)) return null;
            if (original_vector_live and instruction.vector.accessed & 1 != 0) {
                // A subsequent independent load can reuse XMM0 once the head was written.
                if (!stores_head or instruction.vector.load_register != 1) return null;
                original_vector_live = false;
            }
        }
        cursor += instruction.length;
    }
    return null;
}

/// Allows only register bookkeeping, constant loads, and stores beyond the translated head.
fn safeInstruction(instruction: decoder.Instruction, code: []const u8, original_length: u32) bool {
    const effects = instruction.effects;
    if (effects.writes_memory) {
        return effects.memory_base == RAX_SLOT and effects.displacement >= PAYLOAD_SIZE and
            effects.displacement + effects.memory_width <= @as(i64, original_length) + 1 and
            (effects.immediate_source or effects.source_register != 0 or instruction.vector.store_register != 0);
    }
    return instruction.vector.load_register != 0 or std.mem.startsWith(u8, code, "\x48\x8d\x3d") or
        (effects.destination_register != 0 and
            (effects.immediate_source or effects.source_register != 0 or effects.zero_source));
}

/// Checks the stored pointer, capacity, length, and following direct call.
fn matchObject(code: []const u8, address: u64, start: usize, original_length: u32) ?Assembly {
    const capacity = OBJECT_POINTER.len;
    const length = capacity + OBJECT_CAPACITY.len + FIELD_SIZE;
    const call = length + OBJECT_LENGTH.len + FIELD_SIZE;
    if (code.len < call + CALL_SIZE or
        !std.mem.startsWith(u8, code[capacity..], OBJECT_CAPACITY) or
        !std.mem.startsWith(u8, code[length..], OBJECT_LENGTH) or
        code[call] != 0xe8) return null;
    if (std.mem.readInt(u32, code[capacity + OBJECT_CAPACITY.len ..][0..FIELD_SIZE], .little) != original_length or
        std.mem.readInt(u32, code[length + OBJECT_LENGTH.len ..][0..FIELD_SIZE], .little) != original_length) return null;
    const consumer = decoder.decode(code[call..], address + call) catch return null;
    return .{
        .end = start,
        .length_offset = start + length + OBJECT_LENGTH.len,
        .consumer = consumer.branch_target orelse return null,
    };
}

/// Finds verified heap-backed constructions containing a dictionary original.
pub fn find(allocator: std.mem.Allocator, executable: []const u8, strings: format.Section, dictionary: *const Dictionary) ![]Candidate {
    const new_slot = (try elf.findImportSlot(executable, "_Znwm")) orelse return allocator.alloc(Candidate, 0);
    const code_section = (try elf.namedCodeSection(executable, ".text")) orelse return allocator.alloc(Candidate, 0);
    var slots: [consumers.len]?u64 = undefined;
    for (consumers, &slots) |name, *slot| slot.* = try elf.findImportSlot(executable, name);

    const code = executable[code_section.offset..][0..code_section.size];
    const literals = executable[strings.offset..][0..strings.size];
    var candidates: std.ArrayList(Candidate) = .empty;
    defer candidates.deinit(allocator);
    var recovered: std.ArrayList(assembled.Match) = .empty;
    defer recovered.deinit(allocator);

    var cursor: usize = 0;
    while (std.mem.indexOfPos(u8, code, cursor, ALLOCATION)) |anchor| {
        cursor = anchor + ALLOCATION.len;
        if (anchor < CALL_SIZE) continue;
        const start = anchor - CALL_SIZE;
        const body = code[start..][0..@min(MAX_BODY_SIZE, code.len - start)];
        const address = code_section.address + start;
        if (body.len < LOAD_OFFSET + LOAD_SIZE or body[0] != 0xbf or
            !std.mem.startsWith(u8, body[LOAD_OFFSET..], LOAD)) continue;
        const capacity = std.mem.readInt(u32, body[1..][0..FIELD_SIZE], .little);
        if (capacity <= PAYLOAD_SIZE or capacity > MAX_BODY_SIZE) continue;
        const original_length = capacity - 1;
        const allocation = decoder.decode(body[LOAD_OFFSET - CALL_SIZE ..], address + LOAD_OFFSET - CALL_SIZE) catch continue;
        if (!try elf.isImportThunk(executable, allocation.branch_target orelse continue, new_slot)) continue;

        const shape = matchBody(body, address, original_length) orelse continue;
        if (!try isConsumer(executable, shape.consumer, &slots)) continue;
        recovered.clearRetainingCapacity();
        try assembled.scanCode(allocator, body[LOAD_OFFSET..shape.end], address + LOAD_OFFSET, literals, strings.address, dictionary, &recovered);
        for (recovered.items) |match| {
            if (match.base_register_slot != RAX_SLOT or match.displacement != 0 or
                match.text.len != original_length or !match.terminated) continue;
            try candidates.append(allocator, .{
                .block = address,
                .address = address,
                .span = shape.length_offset + FIELD_SIZE,
                .load_file_offset = code_section.offset + start + LOAD_OFFSET,
                .length_file_offset = code_section.offset + start + shape.length_offset,
                .original = match.text,
            });
        }
    }

    if (candidates.items.len != 0)
        try elf.markInlineBranchEntries(executable, Candidate, candidates.items);
    return candidates.toOwnedSlice(allocator);
}

/// Checks the consumer against imports with a known std::string ABI.
fn isConsumer(executable: []const u8, target: u64, slots: []const ?u64) !bool {
    for (slots) |maybe_slot| {
        const slot = maybe_slot orelse continue;
        if (try elf.isImportThunk(executable, target, slot)) return true;
    }
    return false;
}

/// Redirects the first load to a NUL-padded replacement and updates only string length.
pub fn write(executable: []u8, candidate: Candidate, target: u64, length: u32) !void {
    const displacement = std.math.cast(i32, @as(i128, target) - candidate.address - LOAD_OFFSET - LOAD_SIZE) orelse
        return error.InvalidStringReference;
    const load = executable[candidate.load_file_offset..][0..LOAD_SIZE];
    if (!std.mem.startsWith(u8, load, LOAD)) return error.InvalidStringReference;
    // MOVDQU has the same length and operands as MOVDQA and supports unaligned payloads.
    load[0] = 0xf3;
    std.mem.writeInt(i32, load[LOAD.len..][0..FIELD_SIZE], displacement, .little);
    std.mem.writeInt(u32, executable[candidate.length_file_offset..][0..FIELD_SIZE], length, .little);
}

test "elf_allocated_copy: verifies object bookkeeping after the vector and tail stores" {
    const prefix = "\xbf\x13\x00\x00\x00" ++ ALLOCATION ++ "\x00\x00\x00\x00" ++ LOAD ++ "\x00\x00\x00\x00";
    const tail_stores = "\x66\xc7\x40\x10d.\xc6\x40\x12\x00";
    const fields = OBJECT_POINTER ++ OBJECT_CAPACITY ++ "\x12\x00\x00\x00" ++
        OBJECT_LENGTH ++ "\x12\x00\x00\x00\xe8\x00\x00\x00\x00";
    const body = prefix ++ tail_stores ++ RESULT_STORE ++ fields;
    const shape = matchBody(body, 0, 18).?;
    try std.testing.expectEqual(prefix.len + tail_stores.len + RESULT_STORE.len, shape.end);
    try std.testing.expectEqual(body.len - CALL_SIZE - FIELD_SIZE, shape.length_offset);
    try std.testing.expect(matchBody(body, 0, 19) == null);
    // Reject a second use of the vector whose bytes are going to change.
    try std.testing.expect(matchBody(prefix ++ tail_stores ++ "\x0f\x11\x40\x10" ++ RESULT_STORE ++ fields, 0, 18) == null);
}

test "elf_allocated_copy: changes vector source and size while retaining heap capacity" {
    const original = LOAD ++ "\x00\x00\x00\x00" ++ OBJECT_CAPACITY ++ "\x12\x00\x00\x00" ++
        OBJECT_LENGTH ++ "\x12\x00\x00\x00";
    var bytes = original.*;
    const patch: Candidate = .{
        .block = 0x1000,
        .address = 0x1000,
        .span = bytes.len,
        .load_file_offset = 0,
        .length_file_offset = bytes.len - FIELD_SIZE,
        .original = "You are terrified.",
    };
    const target = 0x2345;
    try write(&bytes, patch, target, 11);
    const instruction = try decoder.decode(&bytes, patch.address + LOAD_OFFSET);
    try std.testing.expectEqual(@as(?u64, target), instruction.rip_relative_address);
    try std.testing.expectEqual(@as(u8, 0xf3), bytes[0]);
    try std.testing.expectEqualSlices(u8, original[LOAD_SIZE .. bytes.len - FIELD_SIZE], bytes[LOAD_SIZE .. bytes.len - FIELD_SIZE]);
    try std.testing.expectEqual(@as(u32, 11), std.mem.readInt(u32, bytes[bytes.len - FIELD_SIZE ..][0..FIELD_SIZE], .little));
}
