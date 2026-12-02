//! Plans redirection of ELF string literals with recognized consumers.

const std = @import("std");
const decoder = @import("x86_decoder.zig");
const elf = @import("elf.zig");
const padding = @import("padding_patch.zig");
const intersections = @import("trace_intersections.zig");

const ReferenceEdit = struct {
    reference: elf.CrossReference,
    length: ?usize,
};

const Replacement = struct {
    payload_offset: usize,
    length: u32,
    edits: []const ReferenceEdit,
};

pub const Plan = struct {
    allocator: std.mem.Allocator,
    payload: std.ArrayList(u8) = .empty,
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
            const length = try padding.elfLengthOperand(executable, ref, old_length) orelse
                try padding.elfReplaceLengthOperand(executable, ref, old_length);
            if (length) |operand| {
                if (index.touchesOtherOwner(operand.address, 4, owner)) return false;
            } else if (!try usesNullTerminator(executable, ref)) return false;
            edit.* = .{
                .reference = .{
                    .source_address = ref.source,
                    .source_file_offset = ref.file_offset,
                    .instruction_length = 7,
                    .target_address = address,
                    .offset_in_string = 0,
                },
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
        const result = try elf.addTranslationSection(self.allocator, bytes, self.payload.items);
        errdefer self.allocator.free(result.bytes);
        for (self.replacements.items) |replacement| {
            const address = try std.math.add(u64, result.section.address, replacement.payload_offset);
            for (replacement.edits) |edit| {
                try elf.redirectStringReference(result.bytes, edit.reference, address);
                if (edit.length) |offset| {
                    std.mem.writeInt(u32, result.bytes[offset..][0..4], replacement.length, .little);
                }
            }
        }
        return result.bytes;
    }
};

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
