//! Recognizes ELF string consumers and their length fields.

const std = @import("std");
const decoder = @import("x86_decoder.zig");
const elf = @import("elf.zig");
const padding = @import("padding_patch.zig");
const intersections = @import("trace_intersections.zig");

const StackMutation = struct { argument: usize, finalization: padding.RelocationLengths.Finalization };
const MUTATION_PREFIX_SIZE = 18;
const MUTATION_SUFFIX_SIZE = 39;

/// Finds the length fields for a recognized ELF consumer and checks shared code.
pub fn relocationLengths(executable: []const u8, ref: padding.Reference, index: *const intersections.Index, owner: u64, old_length: usize, new_length: usize, allow_mutation: bool) !?padding.RelocationLengths {
    const length = try padding.elfLengthOperand(executable, ref, old_length) orelse
        try padding.elfReplaceLengthOperand(executable, ref, old_length);
    if (length) |operand| {
        if (index.touchesOtherOwner(operand.address, 4, owner)) return null;
        return .{ .argument = operand.file_offset };
    }
    if (allow_mutation) {
        if (try stackMutation(executable, ref, old_length, new_length)) |match| {
            if (index.touchesOtherOwner(ref.source - MUTATION_PREFIX_SIZE, MUTATION_PREFIX_SIZE + MUTATION_SUFFIX_SIZE, owner)) return null;
            return .{ .argument = match.argument, .finalization = match.finalization };
        }
    }
    return if (try usesNullTerminator(executable, ref)) .{} else null;
}

/// Matches an empty-range _M_mutate followed by direct finalization of the same stack object.
fn stackMutation(bytes: []const u8, ref: padding.Reference, old_length: usize, new_length: usize) !?StackMutation {
    if (old_length > std.math.maxInt(i8) or new_length > std.math.maxInt(i8) or
        ref.source < MUTATION_PREFIX_SIZE or ref.file_offset < MUTATION_PREFIX_SIZE or
        ref.code_remaining < MUTATION_SUFFIX_SIZE) return null;
    const start = ref.file_offset - MUTATION_PREFIX_SIZE;
    const code = (try elf.codeAt(bytes, ref.source - MUTATION_PREFIX_SIZE)) orelse return null;
    if (code.ptr != bytes[start..].ptr or code.len < MUTATION_PREFIX_SIZE + MUTATION_SUFFIX_SIZE) return null;

    if (!std.mem.startsWith(u8, code, "\x48\x8d\xbc\x24") or
        !std.mem.eql(u8, code[8..10], "\x41\xb8") or
        !std.mem.eql(u8, code[14..21], "\x31\xd2\x31\xf6\x48\x8d\x0d")) return null;
    if (std.mem.readInt(u32, code[10..14], .little) != old_length) return null;
    const call = decoder.decode(code[25..], ref.source + 7) catch return null;
    if (call.flow != .call or call.length != 5) return null;
    const body = (try elf.codeAt(bytes, call.branch_target orelse return null)) orelse return null;
    if (!std.mem.startsWith(u8, body, padding.ELF_CONSUMER)) return null;

    if (!std.mem.eql(u8, code[30..34], "\x48\x8b\x84\x24") or
        !std.mem.eql(u8, code[41..45], "\x48\xc7\x84\x24") or
        !std.mem.eql(u8, code[53..55], "\xc6\x40") or code[56] != 0) return null;
    // Only a self-XOR of a high register may separate the pointer load from the size store.
    if (code[38] != 0x45 or code[39] != 0x31 or code[40] & 0xc0 != 0xc0 or
        (code[40] >> 3) & 7 != code[40] & 7) return null;
    const slot = std.mem.readInt(i32, code[4..8], .little);
    if (std.mem.readInt(i32, code[34..38], .little) != slot or
        std.mem.readInt(i32, code[45..49], .little) != @as(i64, slot) + 8 or
        std.mem.readInt(u32, code[49..53], .little) != old_length or code[55] != old_length) return null;

    return .{ .argument = start + 10, .finalization = .{ .size = start + 49, .terminator = start + 55 } };
}

// libstdc++ C-string consumers and the GCC C-string constructor.
const assign_prefix = "\xf3\x0f\x1e\xfa\x41\x56\x41\x55\x49\x89\xf5\x41\x54\x49\x89\xfc\x48\x89\xf7\x55\x53\xe8";
const constructor_prefix = "\x41\x55\x4c\x8d\x6f\x10\x41\x54\x55\x53\x48\x83\xec\x08\x4c\x89\x2f\x48\x85\xf6\x74\x72\x48\x89\xfd\x48\x89\xf7\x49\x89\xf4\xe8";
const append_prefix = "\xf3\x0f\x1e\xfa\x41\x55\x49\x89\xf5\x41\x54\x49\x89\xfc\x48\x89\xf7\x53\xe8";
const append_after_strlen = "\x49\x8b\x74\x24\x08\x49\x89\xc0\x48\xb8\xff\xff\xff\xff\xff\xff\xff\x7f\x48\x29\xf0\x4c\x39\xc0";

/// Recognizes the append implementation that measures RSI before checking the resulting length.
fn isCStringAppend(body: []const u8) bool {
    const after_call = append_prefix.len + @sizeOf(i32);
    return std.mem.startsWith(u8, body, append_prefix) and body.len >= after_call and
        std.mem.startsWith(u8, body[after_call..], append_after_strlen);
}

/// Checks that RSI reaches a recognized C-string consumer through a direct call or tail jump.
pub fn usesNullTerminator(executable: []const u8, ref: padding.Reference) !bool {
    if (ref.kind != .rip_relative or ref.instruction_length != 7 or ref.code_remaining < 7) return false;
    const code = executable[ref.file_offset..][0..ref.code_remaining];
    if (!std.mem.startsWith(u8, code, "\x48\x8d\x35")) return false;
    var offset: usize = 7;
    for (0..12) |_| {
        if (offset >= code.len) return false;
        const step = decoder.decode(code[offset..], ref.source + offset) catch return false;
        if (step.flow == .call or step.flow == .jump) {
            const target = step.branch_target orelse return false;
            const body = (try elf.codeAt(executable, target)) orelse return false;
            return std.mem.startsWith(u8, body, assign_prefix) or
                isCStringAppend(body) or
                (step.flow == .call and std.mem.startsWith(u8, body, constructor_prefix));
        }
        if (step.flow != .next or step.effects.registers_written & (@as(u16, 1) << 6) != 0) return false;
        offset += step.length;
    }
    return false;
}

test "elf_relocation_patch: recognizes C-string append independently of call displacement" {
    const body = append_prefix ++ "\x12\x34\x56\x78" ++ append_after_strlen;
    try std.testing.expect(isCStringAppend(body));
    try std.testing.expect(isCStringAppend(append_prefix ++ "\x87\x65\x43\x21" ++ append_after_strlen));
    try std.testing.expect(!isCStringAppend(body[0 .. body.len - 1]));
    try std.testing.expect(!isCStringAppend(append_prefix ++ "\x12\x34\x56\x78" ++ "\x49\x89\xd0"));
}

test "elf_relocation_patch: shortens C strings only when all references use the full literal" {
    const patcher = @import("../patch_executable.zig");
    for ([_]bool{ false, true }) |tail_jump| {
        for ([_]bool{ false, true }) |interior| {
            var bytes: [768]u8 = undefined;
            const fixture = @import("elf_fixture.zig");
            const body = append_prefix ++ "\x12\x34\x56\x78" ++ append_after_strlen;
            try fixture.buildCStringCandidate(&bytes, body, interior, tail_jump);

            const original_code = bytes;
            const stats = try patcher.patch(std.testing.allocator, &bytes, "Hello,Hi");
            try std.testing.expectEqual(@as(usize, if (interior) 0 else 1), stats.shortened_without_spaces);
            try std.testing.expectEqualSlices(u8, if (interior) "Hi   \x00" else "Hi\x00\x00\x00\x00", bytes[512..518]);
            try std.testing.expectEqualSlices(u8, original_code[544..557], bytes[544..557]);
        }
    }
}

test "elf_relocation_patch: stack mutation requires matching size and terminator operands" {
    var bytes: [768]u8 = undefined;
    try @import("elf_fixture.zig").buildStackMutation(&bytes, padding.ELF_CONSUMER);
    const ref: padding.Reference = .{
        .kind = .rip_relative,
        .source = 0x1012,
        .file_offset = 562,
        .target = 0,
        .instruction_length = 7,
        .code_remaining = 80,
    };
    try std.testing.expectEqualDeep(StackMutation{
        .argument = 554,
        .finalization = .{ .size = 593, .terminator = 599 },
    }, (try stackMutation(&bytes, ref, 5, 20)).?);
    try std.testing.expectEqual(@as(?StackMutation, null), try stackMutation(&bytes, ref, 5, 128));
    bytes[589] ^= 1;
    try std.testing.expectEqual(@as(?StackMutation, null), try stackMutation(&bytes, ref, 5, 20));
}
