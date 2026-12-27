//! Recognizes a GCC stack-string construction with an inline buffer.

const std = @import("std");
const x86_constants = @import("../x86/x86_constants.zig");
const decoder = @import("../x86/x86_decoder.zig");
const encoder = @import("../x86/x86_encoder.zig");
const registers = @import("../x86/x86_registers.zig");
const Gpr = registers.Gpr;

pub const MAX_TEXT = 15;
pub const MAX_FRAGMENTS = 4;

/// Immediate byte store fragment contributing to an inline stack string.
pub const Fragment = struct {
    file_offset: usize,
    string_offset: u8,
    size: u8,
};

/// Reconstructed GCC inline stack string together with its immediate store fragments.
pub const Match = struct {
    code_address: u64,
    code_file_offset: usize,
    code_size: usize,
    code_bytes_remaining: usize,
    text_buf: [MAX_TEXT]u8 = @splat(0),
    text_len: u8 = 0,
    fragments_buf: [MAX_FRAGMENTS]Fragment = @splat(.{ .file_offset = 0, .string_offset = 0, .size = 0 }),
    fragment_count: u8 = 0,

    /// Returns the reconstructed ASCII text slice.
    pub fn textSlice(self: *const Match) []const u8 {
        return self.text_buf[0..self.text_len];
    }

    /// Returns the active immediate fragments for this match.
    pub fn fragmentSlice(self: *const Match) []const Fragment {
        return self.fragments_buf[0..self.fragment_count];
    }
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
    var result: Match = .{
        .code_address = address,
        .code_file_offset = file_offset,
        .code_size = end,
        .code_bytes_remaining = code.len,
        .text_len = 11,
        .fragment_count = 3,
    };
    @memcpy(result.text_buf[0..11], &text);
    result.fragments_buf[0] = .{ .file_offset = file_offset + head, .string_offset = 0, .size = 8 };
    result.fragments_buf[1] = .{ .file_offset = file_offset + middle, .string_offset = 8, .size = 2 };
    result.fragments_buf[2] = .{ .file_offset = file_offset + tail, .string_offset = 10, .size = 1 };
    return result;
}

/// Reconstructs a printable stack SSO string ending at a `mov qword [base+disp], len` + NUL store.
pub fn matchSsoTail(
    code: []const u8,
    tail_offset: usize,
    section_address: u64,
    section_file_offset: usize,
) ?Match {
    if (tail_offset >= code.len) return null;
    const address = section_address + tail_offset;
    const length_inst = decoder.decode(code[tail_offset..], address) catch return null;
    const le = length_inst.effects;
    const imm = length_inst.immediates[0] orelse return null;
    if (length_inst.flow != .next or !le.writes_memory or !le.immediate_source or
        (le.memory_base != Gpr.rsp.slot() and le.memory_base != Gpr.rbp.slot()) or
        le.memory_width != 8 or imm.bit_size != 32 or imm.value == 0 or imm.value > MAX_TEXT) return null;
    const length: usize = @intCast(imm.value);
    const buffer_disp = le.displacement + 8;

    const nul_offset = tail_offset + length_inst.length;
    if (nul_offset >= code.len) return null;
    const nul_inst = decoder.decode(code[nul_offset..], section_address + nul_offset) catch return null;
    const ne = nul_inst.effects;
    const nul_imm = nul_inst.immediates[0] orelse return null;
    if (nul_inst.flow != .next or !ne.writes_memory or !ne.immediate_source or
        ne.memory_base != le.memory_base or ne.memory_width != 1 or nul_imm.value != 0 or
        ne.displacement != buffer_disp + @as(i64, @intCast(length))) return null;

    var result: Match = .{
        .code_address = address,
        .code_file_offset = section_file_offset + tail_offset,
        .code_size = length_inst.length + nul_inst.length,
        .code_bytes_remaining = code.len - tail_offset,
        .text_len = @intCast(length),
    };
    var filled: [MAX_TEXT]bool = @splat(false);
    var movabs_rax: ?struct { bytes: [8]u8, file_offset: usize } = null;

    const scan_start = tail_offset -| 64;
    var cursor = scan_start;
    while (cursor < tail_offset) {
        const step = decoder.decode(code[cursor..], section_address + cursor) catch {
            cursor += 1;
            continue;
        };
        if (cursor + step.length > tail_offset) return null;
        const inst_bytes = code[cursor..][0..step.length];
        if (step.flow != .next) {
            filled = @splat(false);
            result.fragment_count = 0;
            movabs_rax = null;
            cursor += step.length;
            continue;
        }
        if (step.length == 10 and std.mem.startsWith(u8, inst_bytes, encoder.movImm64Prefix(.rax))) {
            movabs_rax = .{
                .bytes = inst_bytes[2..10].*,
                .file_offset = section_file_offset + cursor + 2,
            };
        } else if (step.effects.indexed_write) |iw| {
            if (iw.base == le.memory_base or iw.index == le.memory_base) return null;
        } else if (step.effects.writes_memory and step.effects.memory_base == le.memory_base) {
            const rel = step.effects.displacement - buffer_disp;
            const width = step.effects.memory_width;
            if (rel + width > 0 and rel < length) {
                if (rel < 0 or width == 0 or rel + width > length) return null;
                const start_idx: usize = @intCast(rel);
                if (std.mem.indexOfScalar(bool, filled[start_idx..][0..width], true) != null) return null;
                var recorded = false;
                if (step.effects.immediate_source) {
                    if (step.immediates[0]) |frag_imm| {
                        if (frag_imm.byte_offset + width <= step.length and
                            result.fragment_count < MAX_FRAGMENTS)
                        {
                            const frag_bytes = inst_bytes[frag_imm.byte_offset..][0..width];
                            @memcpy(result.text_buf[start_idx..][0..width], frag_bytes);
                            @memset(filled[start_idx..][0..width], true);
                            result.fragments_buf[result.fragment_count] = .{
                                .file_offset = section_file_offset + cursor + frag_imm.byte_offset,
                                .string_offset = @intCast(start_idx),
                                .size = @intCast(width),
                            };
                            result.fragment_count += 1;
                            recorded = true;
                        }
                    }
                } else if (width == 8 and step.effects.source_register == Gpr.rax.slot()) {
                    if (movabs_rax) |rax_val| {
                        if (result.fragment_count < MAX_FRAGMENTS) {
                            @memcpy(result.text_buf[start_idx..][0..8], &rax_val.bytes);
                            @memset(filled[start_idx..][0..8], true);
                            result.fragments_buf[result.fragment_count] = .{
                                .file_offset = rax_val.file_offset,
                                .string_offset = @intCast(start_idx),
                                .size = 8,
                            };
                            result.fragment_count += 1;
                            recorded = true;
                        }
                    }
                }
                if (!recorded) return null;
            }
        } else if (step.effects.writes_memory) {
            filled = @splat(false);
            result.fragment_count = 0;
        }
        if ((step.effects.registers_written & registers.registerBit(le.memory_base)) != 0) {
            filled = @splat(false);
            result.fragment_count = 0;
            movabs_rax = null;
        } else if (step.effects.registers_written & Gpr.rax.mask() != 0 and
            !(step.length == 10 and std.mem.startsWith(u8, inst_bytes, encoder.movImm64Prefix(.rax))))
        {
            movabs_rax = null;
        }
        cursor += step.length;
    }

    for (0..length) |i| {
        if (!filled[i] or result.text_buf[i] < ' ' or result.text_buf[i] > '~') return null;
    }
    return result;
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
    try std.testing.expectEqualStrings("flying-loop", matched.textSlice());

    var wrong_slot = code;
    wrong_slot[groups[0].start + before_head_slots[3]] ^= 1;
    try std.testing.expect(matchAt(&wrong_slot, 0, 0) == null);

    var wrong_instruction = code;
    wrong_instruction[groups[2].start + 1] ^= 1;
    try std.testing.expect(matchAt(&wrong_instruction, 0, 0) == null);
}

test "elf_immediate_strings: matchSsoTail reconstructs general stack SSO strings" {
    const snippet =
        "\x48\xb8bar grap" ++ // movabs rax, "bar grap"
        "\x48\x89\x45\x90" ++ // mov [rbp-0x70], rax
        "\xc7\x45\x98hics" ++ // mov dword ptr [rbp-0x68], "hics"
        "\x48\xc7\x45\x88\x0c\x00\x00\x00" ++ // mov qword ptr [rbp-0x78], 12
        "\xc6\x45\x9c\x00"; // mov byte ptr [rbp-0x64], 0
    const tail_offset = 10 + 4 + 7;
    const matched = matchSsoTail(snippet, tail_offset, 0x1000, 512) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("bar graphics", matched.textSlice());
    try std.testing.expectEqual(@as(usize, 2), matched.fragmentSlice().len);

    // Tail inside a preceding instruction (movabs rcx, ...) must be rejected.
    const inside_movabs =
        "\x48\xb8bar grap" ++
        "\x48\x89\x45\x90" ++
        "\xc7\x45\x98hics" ++
        "\x48\xb9" ++ // movabs rcx, <length-store bytes>
        "\x48\xc7\x45\x88\x0c\x00\x00\x00" ++
        "\xc6\x45\x9c\x00";
    try std.testing.expect(matchSsoTail(inside_movabs, tail_offset + 2, 0x1000, 512) == null);

    // Indexed write targeting the buffer must be rejected.
    const indexed_overwrite =
        "\x48\xb8bar grap" ++
        "\x48\x89\x45\x90" ++
        "\xc7\x45\x98hics" ++
        "\x31\xc9\xc6\x44\x0d\x90\x58" ++ // xor ecx, ecx; mov byte ptr [rbp+rcx-0x70], 'X'
        "\x48\xc7\x45\x88\x0c\x00\x00\x00" ++
        "\xc6\x45\x9c\x00";
    try std.testing.expect(matchSsoTail(indexed_overwrite, tail_offset + 7, 0x1000, 512) == null);

    // Overlapping store into an earlier fragment must be rejected.
    const overlapping_store =
        "\x48\xb8bar grap" ++
        "\x48\x89\x45\x90" ++
        "\xc7\x45\x98hics" ++
        "\xc6\x45\x90\x58" ++ // mov byte ptr [rbp-0x70], 'X'
        "\x48\xc7\x45\x88\x0c\x00\x00\x00" ++
        "\xc6\x45\x9c\x00";
    try std.testing.expect(matchSsoTail(overlapping_store, tail_offset + 4, 0x1000, 512) == null);

    // Modifying the selected stack base invalidates earlier reconstructed bytes.
    const shifted_rsp =
        "\x48\xb8bar grap" ++
        "\x48\x89\x44\x24\x20" ++ // mov [rsp+0x20], rax
        "\xc7\x44\x24\x28hics" ++ // mov dword ptr [rsp+0x28], "hics"
        "\x48\x83\xec\x20" ++ // sub rsp, 0x20
        "\x48\xc7\x44\x24\x18\x0c\x00\x00\x00" ++ // mov qword ptr [rsp+0x18], 12
        "\xc6\x44\x24\x2c\x00"; // mov byte ptr [rsp+0x2c], 0
    try std.testing.expect(matchSsoTail(shifted_rsp, 10 + 5 + 8 + 4, 0x1000, 512) == null);

    // Unproved alias write invalidates earlier reconstructed text.
    const alias_overwrite =
        "\x48\xb8bar grap" ++
        "\x48\x89\x45\x90" ++
        "\xc7\x45\x98hics" ++
        "\x48\x8d\x55\x90" ++ // lea rdx, [rbp-0x70]
        "\xc6\x02\x58" ++ // mov byte ptr [rdx], 'X'
        "\x48\xc7\x45\x88\x0c\x00\x00\x00" ++
        "\xc6\x45\x9c\x00";
    try std.testing.expect(matchSsoTail(alias_overwrite, tail_offset + 7, 0x1000, 512) == null);
}
