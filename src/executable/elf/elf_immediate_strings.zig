//! Recognizes a GCC stack-string construction with an inline buffer.

const std = @import("std");
const x86_constants = @import("../x86/x86_constants.zig");
const encoder = @import("../x86/x86_encoder.zig");

pub const Fragment = struct {
    file_offset: usize,
    string_offset: u8,
    size: u8,
};

pub const Match = struct {
    code_address: u64,
    code_file_offset: usize,
    code_size: usize,
    code_bytes_remaining: usize,
    text: [11]u8,
    fragments: [3]Fragment,
};

const before_head =
    "\x00\x00" ++ // mov ecx, imm32 (high two bytes)
    "\x48\x8d\x94\x24\x90\x00\x00\x00" ++ // lea rdx, [rsp+0x90]
    "\xbe\x4d\x1d\x00\x00" ++ // mov esi, 0x1d4d
    "\x48\x89\x84\x24\xe0\x01\x00\x00" ++ // mov [rsp+0x1e0], rax
    "\x31\xc0" ++ // xor eax, eax
    "\x66\x89\x84\x24\xec\x01\x00\x00" ++ // mov [rsp+0x1ec], ax
    "\x48\x8d\x84\x24\xa0\x00\x00\x00" ++ // lea rax, [rsp+0xa0]
    "\x48\x89\x44\x24\x08" ++ // mov [rsp+0x8], rax
    "\x48\x89\x84\x24\x90\x00\x00\x00" ++ // mov [rsp+0x90], rax
    encoder.movImm64Prefix(.rax); // movabs rax, imm64 (string bytes follow)

const before_tail =
    "\x48\x89\x84\x24\xa0\x00\x00\x00" ++ // mov [rsp+0xa0], rax
    "\x48\x8d\x84\x24\xf0\x01\x00\x00" ++ // lea rax, [rsp+0x1f0]
    "\x48\x89\xc7" ++ // mov rdi, rax
    "\x66\x89\x8c\x24\xa8\x00\x00\x00" ++ // mov [rsp+0xa8], cx
    "\xc7\x84\x24\xe8\x01\x00\x00\x4c\x1d\x00\x00" ++ // mov dword ptr [rsp+0x1e8], 0x1d4c
    "\xc6\x84\x24\xaa\x00\x00\x00"; // mov byte ptr [rsp+0xaa], imm8 (last string byte follows)

const suffix =
    "\x48\xc7\x84\x24\x98\x00\x00\x00\x0b\x00\x00\x00" ++ // mov qword ptr [rsp+0x98], 11
    "\xc6\x84\x24\xab\x00\x00\x00\x00"; // mov byte ptr [rsp+0xab], 0

// Displacement operands in each pattern, in instruction order.
const before_head_slots = [_]usize{ 6, 19, 29, 37, 50 };
const before_tail_slots = [_]usize{ 4, 12, 23, 30, 41 };
const suffix_slots = [_]usize{ 4, 15 };

/// Checks the instruction bytes while extracting their signed stack displacements.
fn matchSlots(code: []const u8, pattern: []const u8, positions: []const usize, slots: []i64) bool {
    var start: usize = 0;
    for (positions, slots) |position, *slot| {
        if (!std.mem.eql(u8, code[start..position], pattern[start..position])) return false;
        slot.* = std.mem.readInt(i32, code[position..][0..4], .little);
        start = position + @sizeOf(i32);
    }
    return std.mem.eql(u8, code[start..], pattern[start..]);
}

/// Reconstructs a printable string when the full instruction sequence matches.
pub fn matchAt(code: []const u8, address: u64, file_offset: usize) ?Match {
    const middle = x86_constants.MOV_ECX_IMM32_PREFIX.len;
    const head = middle + 2 + before_head.len;
    const tail = head + 8 + before_tail.len;
    const end = tail + 1 + suffix.len;
    if (code.len < end or !std.mem.startsWith(u8, code, x86_constants.MOV_ECX_IMM32_PREFIX)) return null;
    var setup: [before_head_slots.len]i64 = undefined;
    var stores: [before_tail_slots.len]i64 = undefined;
    var final: [suffix_slots.len]i64 = undefined;
    if (!matchSlots(code[middle + 2 .. head], before_head, &before_head_slots, &setup) or
        !matchSlots(code[head + 8 .. tail], before_tail, &before_tail_slots, &stores) or
        !matchSlots(code[tail + 1 .. end], suffix, &suffix_slots, &final)) return null;
    const object = setup[0];
    const buffer = setup[3];
    if (setup[4] != object or buffer != object + 16 or stores[0] != buffer or
        stores[2] != buffer + 8 or stores[4] != buffer + 10 or final[0] != object + 8 or final[1] != buffer + 11 or
        setup[2] != setup[1] + 12 or stores[1] != setup[1] + 16 or stores[3] != setup[1] + 8) return null;

    const text = code[head..][0..8].* ++ code[middle..][0..2].* ++ code[tail..][0..1].*;
    for (text) |byte| {
        if (byte < ' ' or byte > '~') return null;
    }
    return .{
        .code_address = address,
        .code_file_offset = file_offset,
        .code_size = end,
        .code_bytes_remaining = code.len,
        .text = text,
        .fragments = .{
            .{ .file_offset = file_offset + head, .string_offset = 0, .size = 8 },
            .{ .file_offset = file_offset + middle, .string_offset = 8, .size = 2 },
            .{ .file_offset = file_offset + tail, .string_offset = 10, .size = 1 },
        },
    };
}

test "elf_immediate_strings: extracts signed slots and checks the remaining instruction bytes" {
    const pattern = "\x48\x89\x84\x24\xa0\x00\x00\x00"; // mov [rsp+0xa0], rax
    var moved = pattern.*;
    std.mem.writeInt(i32, moved[4..8], -32, .little);
    var slots: [1]i64 = undefined;
    try std.testing.expect(matchSlots(&moved, pattern, &.{4}, &slots));
    try std.testing.expectEqual(@as(i64, -32), slots[0]);
    moved[1] ^= 1;
    try std.testing.expect(!matchSlots(&moved, pattern, &.{4}, &slots));
}

test "elf_immediate_strings: accepts relocated stack slots and rejects broken relations" {
    const head_pattern = x86_constants.MOV_ECX_IMM32_PREFIX ++ "oo";
    const middle_pattern = before_head ++ "flying-l";
    const tail_pattern = before_tail ++ "p";
    var code = (head_pattern ++ middle_pattern ++ tail_pattern ++ suffix).*;
    const groups = [_]struct { start: usize, operands: []const usize }{
        .{ .start = head_pattern.len, .operands = &before_head_slots },
        .{ .start = head_pattern.len + middle_pattern.len, .operands = &before_tail_slots },
        .{ .start = head_pattern.len + middle_pattern.len + tail_pattern.len, .operands = &suffix_slots },
    };
    for (groups) |group| {
        for (group.operands) |operand| {
            const field = code[group.start + operand ..][0..4];
            const displacement = std.mem.readInt(i32, field, .little);
            std.mem.writeInt(i32, field, displacement + 32, .little);
        }
    }
    const matched = matchAt(&code, 0, 0) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("flying-loop", &matched.text);

    var wrong_slot = code;
    wrong_slot[groups[0].start + before_head_slots[3]] ^= 1;
    try std.testing.expect(matchAt(&wrong_slot, 0, 0) == null);

    var wrong_instruction = code;
    wrong_instruction[groups[2].start + 1] ^= 1;
    try std.testing.expect(matchAt(&wrong_instruction, 0, 0) == null);
}
