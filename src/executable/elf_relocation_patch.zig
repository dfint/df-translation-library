//! Plans redirection of string literals with recognized consumers.

const std = @import("std");
const decoder = @import("x86_decoder.zig");
const elf = @import("elf.zig");
const pe = @import("pe.zig");
const padding = @import("padding_patch.zig");
const intersections = @import("trace_intersections.zig");

const ReferenceEdit = struct {
    reference: elf.CrossReference,
    length: ?usize,
    finalization: ?MutationFinalization = null,
};

const Replacement = struct {
    payload_offset: usize,
    length: u32,
    edits: []const ReferenceEdit,
};

pub const Plan = struct {
    allocator: std.mem.Allocator,
    payload: std.ArrayList(u8) = .empty,
    pe_layout: ?pe.TranslationLayout = null,
    replacements: std.ArrayList(Replacement) = .empty,

    /// Frees candidate translations and their planned code edits.
    pub fn deinit(self: *Plan) void {
        for (self.replacements.items) |replacement| self.allocator.free(replacement.edits);
        self.replacements.deinit(self.allocator);
        self.payload.deinit(self.allocator);
    }

    /// Plans a move only if every reference in the given range is a supported use.
    pub fn record(self: *Plan, executable: []const u8, refs: []const padding.Reference, index: *const intersections.Index, owner: u64, address: u64, old_length: usize, translation: []const u8) !bool {
        if (refs.len == 0 or translation.len > std.math.maxInt(u32)) return false;
        const edits = try self.allocator.alloc(ReferenceEdit, refs.len);
        var keep = false;
        defer if (!keep) self.allocator.free(edits);
        for (refs, edits) |ref, *edit| {
            if (ref.target != address or ref.kind != .rip_relative or ref.instruction_length != 7 or ref.code_remaining < 7)
                return false;
            if (index.touchesOtherOwner(ref.source, 7, owner)) return false;
            const code = executable[ref.file_offset..][0..ref.code_remaining];
            if (code[0] & 0xf8 != 0x48 or code[1] != 0x8d or code[2] & 0xc7 != 0x05)
                return false;
            if (self.pe_layout) |layout| {
                const target = try std.math.add(u64, layout.address, self.payload.items.len);
                if (pe.stringDisplacement(ref.source, target) == null) return false;
                const length = try padding.peLengthOperand(executable, ref, old_length);
                if (length) |operand| {
                    if (index.touchesOtherOwner(operand.address, 4, owner)) return false;
                } else if (!try pe.usesNullTerminator(executable, ref.source, code)) return false;
                edit.* = .{
                    .reference = relocationReference(ref, address),
                    .length = if (length) |operand| operand.file_offset else null,
                };
                continue;
            }
            const length = try padding.elfLengthOperand(executable, ref, old_length) orelse
                try padding.elfReplaceLengthOperand(executable, ref, old_length);
            const mutation = if (length == null and refs.len == 1 and owner == address)
                try stackMutation(executable, ref, old_length, translation.len)
            else
                null;
            if (mutation) |match| {
                if (index.touchesOtherOwner(ref.source - MUTATION_PREFIX_SIZE, MUTATION_PREFIX_SIZE + MUTATION_SUFFIX_SIZE, owner)) return false;
                edit.* = .{
                    .reference = relocationReference(ref, address),
                    .length = match.argument,
                    .finalization = match.finalization,
                };
                continue;
            }
            if (length) |operand| {
                if (index.touchesOtherOwner(operand.address, 4, owner)) return false;
            } else if (!try usesNullTerminator(executable, ref)) return false;
            edit.* = .{
                .reference = relocationReference(ref, address),
                .length = if (length) |operand| operand.file_offset else null,
            };
        }

        const offset = self.payload.items.len;
        try self.payload.appendSlice(self.allocator, translation);
        try self.payload.append(self.allocator, 0);
        try self.replacements.append(self.allocator, .{ .payload_offset = offset, .length = @intCast(translation.len), .edits = edits });
        keep = true;
        return true;
    }

    /// Creates the section and applies the confirmed edits to the new image.
    pub fn apply(self: Plan, bytes: []const u8) !?[]u8 {
        if (self.payload.items.len == 0) return null;
        const image: struct { bytes: []u8, address: u64 } = if (self.pe_layout) |layout| image: {
            const result = try pe.addTranslationSection(self.allocator, bytes, layout, self.payload.items);
            break :image .{ .bytes = result, .address = @as(u64, layout.address) };
        } else image: {
            const result = try elf.addTranslationSection(self.allocator, bytes, self.payload.items);
            break :image .{ .bytes = result.bytes, .address = result.section.address };
        };
        errdefer self.allocator.free(image.bytes);
        for (self.replacements.items) |replacement| {
            const address = try std.math.add(u64, image.address, replacement.payload_offset);
            for (replacement.edits) |edit| {
                const ref = edit.reference;
                if (self.pe_layout != null) {
                    try pe.redirectStringReference(image.bytes, ref.source_address, ref.source_file_offset, ref.target_address, address);
                } else {
                    try elf.redirectStringReference(image.bytes, ref, address);
                }
                if (edit.length) |offset| {
                    std.mem.writeInt(u32, image.bytes[offset..][0..4], replacement.length, .little);
                }
                if (edit.finalization) |finalization| {
                    std.mem.writeInt(u32, image.bytes[finalization.size..][0..4], replacement.length, .little);
                    image.bytes[finalization.terminator] = @intCast(replacement.length);
                }
            }
        }
        return image.bytes;
    }
};

const MutationFinalization = struct { size: usize, terminator: usize };
const StackMutation = struct { argument: usize, finalization: MutationFinalization };
const MUTATION_PREFIX_SIZE = 18;
const MUTATION_SUFFIX_SIZE = 39;

/// Converts the collected reference into an ELF relocation edit.
fn relocationReference(ref: padding.Reference, address: u64) elf.CrossReference {
    return .{
        .source_address = ref.source,
        .source_file_offset = ref.file_offset,
        .instruction_length = 7,
        .target_address = address,
        .offset_in_string = 0,
    };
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

test "elf_relocation_patch: maps a translation and rewrites a validated reference" {
    const allocator = std.testing.allocator;
    const format = @import("format.zig");
    const Header = std.elf.Elf64.Ehdr;
    const Program = std.elf.Elf64.Phdr;
    var original: [768]u8 = undefined;
    try @import("elf_fixture.zig").buildWithReferences(&original);
    var header = try format.read(Header, &original, 0);
    header.ehsize = @sizeOf(Header);
    header.phoff = 320;
    header.phentsize = @sizeOf(Program);
    header.phnum = 1;
    format.writeFixture(Header, &original, 0, header);
    format.writeFixture(Program, &original, header.phoff, .{
        .type = .LOAD,
        .flags = .{ .R = true, .X = true },
        .offset = 0,
        .vaddr = 0,
        .paddr = 0,
        .filesz = original.len,
        .memsz = 0x4000,
        .@"align" = 4096,
    });

    var plan: Plan = .{ .allocator = allocator };
    defer plan.deinit();
    try plan.payload.appendSlice(allocator, "New text\x00");
    const edits = try allocator.dupe(ReferenceEdit, &.{
        .{
            .reference = .{ .source_address = 0x1000, .source_file_offset = 544, .target_address = 0x2000, .instruction_length = 7, .offset_in_string = 0 },
            .length = null,
        },
    });
    plan.replacements.append(allocator, .{ .payload_offset = 0, .length = 8, .edits = edits }) catch |err| {
        allocator.free(edits);
        return err;
    };
    const result = (try plan.apply(&original)).?;
    defer allocator.free(result);
    const instruction = try decoder.decode(result[544..], 0x1000);
    try std.testing.expectEqual(@as(?u64, 0x4070), instruction.rip_relative_address);
    try std.testing.expectEqualSlices(u8, "New text\x00", result[0x1070..][0..9]);
    try std.testing.expectEqualSlices(u8, original[512..518], result[512..518]);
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
