//! PE32+ section lookup.

const std = @import("std");
const format = @import("format.zig");
const decoder = @import("x86_decoder.zig");
const spec = @import("pe_constants.zig");

const coff = std.coff;
const STRING_ALIGNMENT = 4;
const OptionalHeader = coff.OptionalHeader.@"PE32+";

const Image = struct {
    optional: OptionalHeader,
    sections: []const u8,
    directories: []const u8,
};

/// Reads the AMD64 image headers and the file-backed section table.
fn readImage(bytes: []const u8) format.FormatError!Image {
    const pe_offset = try format.read(u32, bytes, coff.pe_pointer_offset);
    const pe = try format.region(bytes, pe_offset, bytes.len -| pe_offset);
    if (!std.mem.startsWith(u8, pe, coff.pe_signature)) return error.InvalidExecutable;
    const header = try format.read(coff.Header, pe, coff.pe_signature.len);
    if (header.machine != .AMD64 or !header.flags.EXECUTABLE_IMAGE or header.flags.DLL)
        return error.UnsupportedExecutable;

    const optional_offset = coff.pe_signature.len + @sizeOf(coff.Header);
    if (header.size_of_optional_header < @sizeOf(OptionalHeader)) return error.UnsupportedExecutable;
    const optional = try format.read(OptionalHeader, pe, optional_offset);
    if (optional.standard.magic != .@"PE32+") return error.UnsupportedExecutable;

    const table_offset = optional_offset + @as(u64, header.size_of_optional_header);
    const table = try format.region(pe, table_offset, @as(u64, header.number_of_sections) * @sizeOf(coff.SectionHeader));
    if (optional.size_of_headers < @as(u64, pe_offset) + table_offset + table.len or optional.size_of_headers > bytes.len)
        return error.InvalidExecutable;

    return .{
        .optional = optional,
        .sections = table,
        .directories = pe[optional_offset + @sizeOf(OptionalHeader) .. @intCast(table_offset)],
    };
}

/// Finds the initialized, read-only PE string section, excluding file alignment padding.
pub fn stringSection(bytes: []const u8) format.FormatError!format.Section {
    const image = try readImage(bytes);
    const table = image.sections;
    var found: ?format.Section = null;
    for (0..table.len / @sizeOf(coff.SectionHeader)) |index| {
        const entry = try format.read(coff.SectionHeader, table, @as(u64, index) * @sizeOf(coff.SectionHeader));
        if (!std.mem.eql(u8, &entry.name, spec.STRING_SECTION_NAME)) continue;
        if (found != null or !entry.flags.CNT_INITIALIZED_DATA or !entry.flags.MEM_READ or entry.flags.MEM_EXECUTE or entry.flags.MEM_WRITE)
            return error.InvalidExecutable;
        const offset = entry.pointer_to_raw_data;
        if (offset < image.optional.size_of_headers) return error.InvalidExecutable;
        const raw = try format.region(bytes, offset, entry.size_of_raw_data);
        found = .{ .offset = offset, .size = @min(raw.len, entry.virtual_size), .address = entry.virtual_address, .literal_alignment = STRING_ALIGNMENT };
    }
    return found orelse error.MissingStringSection;
}

pub const CrossReference = struct {
    kind: enum { rip_relative, dir64 },
    source_rva: u32,
    source_file_offset: usize,
    code_bytes_remaining: usize = 0,
    target_rva: u32,
    offset_in_string: u32,
    instruction_length: ?u8 = null,
};

const ReferenceSearch = struct {
    allocator: std.mem.Allocator,
    image_base: u64,
    string_rva: u32,
    string_size: u32,
    references: std.ArrayList(CrossReference) = .empty,

    /// Records a source if its target falls inside the requested byte range.
    fn record(search: *ReferenceSearch, reference: CrossReference) !void {
        if (reference.target_rva < search.string_rva) return;
        const offset = reference.target_rva - search.string_rva;
        if (offset >= search.string_size) return;
        var matched = reference;
        matched.offset_in_string = offset;
        try search.references.append(search.allocator, matched);
    }
};

/// Finds candidate references to a string range in an AMD64 PE image.
/// The range excludes its terminator. RIP-relative hits come from a linear
/// sweep and require control-flow validation before rewriting instructions.
/// DIR64 hits include table entries and describe pointers without classifying them.
/// The caller owns the returned slice.
pub fn findCrossReferences(allocator: std.mem.Allocator, bytes: []const u8, string_rva: u32, string_size: u32) ![]CrossReference {
    const image = try readImage(bytes);
    if (string_size == 0) return allocator.alloc(CrossReference, 0);
    _ = try rvaToOffset(image, string_rva, string_size);
    var search: ReferenceSearch = .{ .allocator = allocator, .image_base = image.optional.image_base, .string_rva = string_rva, .string_size = string_size };
    defer search.references.deinit(allocator);

    const stride = @sizeOf(coff.SectionHeader);
    for (0..image.sections.len / stride) |index| {
        const entry = try format.read(coff.SectionHeader, image.sections, index * stride);
        if (entry.flags.MEM_EXECUTE and entry.size_of_raw_data != 0)
            try scanInstructions(&search, entry, bytes);
    }
    try scanRelocations(&search, image, bytes);
    return search.references.toOwnedSlice(allocator);
}

/// Maps an RVA range to its backing bytes without using virtual padding.
fn rvaToOffset(image: Image, rva: u32, size: u32) format.FormatError!u64 {
    if (rva < image.optional.size_of_headers and size <= image.optional.size_of_headers - rva) return rva;
    const stride = @sizeOf(coff.SectionHeader);
    for (0..image.sections.len / stride) |index| {
        const entry = try format.read(coff.SectionHeader, image.sections, index * stride);
        if (rva < entry.virtual_address) continue;
        const start = rva - entry.virtual_address;
        const extent = @min(entry.virtual_size, entry.size_of_raw_data);
        if (start < extent and size <= extent - start) return @as(u64, entry.pointer_to_raw_data) + start;
    }
    return error.InvalidExecutable;
}

/// Decodes an executable section in file order, advancing a byte after decode errors.
fn scanInstructions(search: *ReferenceSearch, entry: coff.SectionHeader, bytes: []const u8) !void {
    const code = try format.region(bytes, entry.pointer_to_raw_data, @min(entry.virtual_size, entry.size_of_raw_data));
    var offset: usize = 0;
    while (offset < code.len) {
        const source = std.math.cast(u32, @as(u64, entry.virtual_address) + offset) orelse return error.InvalidExecutable;
        const address = std.math.add(u64, search.image_base, source) catch return error.InvalidExecutable;
        const instruction = decoder.decode(code[offset..], address) catch {
            offset += 1;
            continue;
        };
        defer offset += instruction.length;
        const target = instruction.rip_relative_address orelse continue;
        if (target < search.image_base) continue;
        const target_rva = std.math.cast(u32, target - search.image_base) orelse continue;
        try search.record(.{
            .kind = .rip_relative,
            .source_rva = source,
            .source_file_offset = @as(usize, entry.pointer_to_raw_data) + offset,
            .target_rva = target_rva,
            .offset_in_string = 0,
            .code_bytes_remaining = code.len - offset,
            .instruction_length = instruction.length,
        });
    }
}

/// Finds relocated absolute pointers in file-backed PE data or code.
fn scanRelocations(search: *ReferenceSearch, image: Image, bytes: []const u8) !void {
    const base_relocation_index = 5;
    if (image.optional.number_of_rva_and_sizes <= base_relocation_index) return;
    const directory = try format.read(coff.ImageDataDirectory, image.directories, base_relocation_index * @sizeOf(coff.ImageDataDirectory));
    if (directory.size == 0) return;
    const start = try rvaToOffset(image, directory.virtual_address, directory.size);
    const relocations = try format.region(bytes, start, directory.size);

    const header_size = @sizeOf(coff.BaseRelocationDirectoryEntry);
    const entry_size = @sizeOf(coff.BaseRelocation);
    var cursor: usize = 0;
    while (cursor < relocations.len) {
        const header = try format.read(coff.BaseRelocationDirectoryEntry, relocations, cursor);
        if (header.block_size < header_size or header.block_size % entry_size != 0)
            return error.InvalidExecutable;
        const block = try format.region(relocations, cursor, header.block_size);
        cursor += block.len;
        var index: usize = header_size;
        while (index < block.len) {
            const relocation = try format.read(coff.BaseRelocation, block, index);
            index += entry_size;
            if (relocation.type == .HIGHADJ) {
                _ = try format.region(block, index, entry_size);
                index += entry_size;
                continue;
            }
            if (relocation.type != .DIR64) continue;
            const source = std.math.add(u32, header.page_rva, relocation.offset) catch return error.InvalidExecutable;
            const offset = try rvaToOffset(image, source, @sizeOf(u64));
            const pointer = try format.read(u64, bytes, offset);
            if (pointer < search.image_base) continue;
            const target = std.math.cast(u32, pointer - search.image_base) orelse continue;
            try search.record(.{
                .kind = .dir64,
                .source_rva = source,
                .source_file_offset = @intCast(offset),
                .target_rva = target,
                .offset_in_string = 0,
            });
        }
    }
}

test "pe: finds direct and relocated references to the start and interior of a string" {
    const allocator = std.testing.allocator;
    var bytes: [640]u8 = undefined;
    try @import("pe_fixture.zig").buildWithReferences(&bytes);
    const refs = try findCrossReferences(allocator, &bytes, 0x2000, 5);
    defer allocator.free(refs);
    const expected = [_]CrossReference{
        .{ .kind = .rip_relative, .source_rva = 0x1000, .source_file_offset = 544, .code_bytes_remaining = 21, .target_rva = 0x2000, .offset_in_string = 0, .instruction_length = 7 },
        .{ .kind = .rip_relative, .source_rva = 0x1007, .source_file_offset = 551, .code_bytes_remaining = 14, .target_rva = 0x2003, .offset_in_string = 3, .instruction_length = 7 },
        .{ .kind = .dir64, .source_rva = 0x2010, .source_file_offset = 528, .target_rva = 0x2002, .offset_in_string = 2 },
    };
    try std.testing.expectEqualSlices(CrossReference, &expected, refs);
}

test "pe: rejects a malformed base relocation block" {
    var bytes: [640]u8 = undefined;
    try @import("pe_fixture.zig").buildWithReferences(&bytes);
    format.writeFixture(u32, &bytes, 580, 4);
    try std.testing.expectError(error.InvalidExecutable, findCrossReferences(std.testing.allocator, &bytes, 0x2000, 5));
}

/// Returns the file-backed executable bytes starting at an RVA.
pub fn codeAt(bytes: []const u8, rva: u64) format.FormatError!?[]const u8 {
    const image = try readImage(bytes);
    const stride = @sizeOf(coff.SectionHeader);
    for (0..image.sections.len / stride) |index| {
        const entry = try format.read(coff.SectionHeader, image.sections, index * stride);
        const size = @min(entry.virtual_size, entry.size_of_raw_data);
        if (!entry.flags.MEM_EXECUTE or rva < entry.virtual_address or rva - entry.virtual_address >= size) continue;
        return (try format.region(bytes, entry.pointer_to_raw_data, size))[@intCast(rva - entry.virtual_address)..];
    }
    return null;
}

// MSVC wrappers that compute the byte count from RDX before passing it in R8.
const C_STRING_LENGTH_LOOP = "\x49\xc7\xc0\xff\xff\xff\xff\x66\x0f\x1f\x84\x00\x00\x00\x00\x00\x49\xff\xc0\x42\x80\x3c\x02\x00\x75\xf6\xe9";
const C_STRING_CONSTRUCTOR = "\x40\x53\x48\x83\xec\x20\x33\xc0\x0f\x57\xc0\x0f\x11\x01\x48\x89\x41\x10\x48\x8b\xd9\x48\x89\x41\x18\x49\xc7\xc0\xff\xff\xff\xff\x49\xff\xc0\x42\x38\x04\x02\x75\xf7\xe8";
const C_STRING_CONSTRUCTOR_RETURN = "\x48\x8b\xc3\x48\x83\xc4\x20\x5b\xc3";
const RDX_MASK: u16 = 1 << 2;

/// Checks that the reference reaches a known Win64 C-string consumer with RDX untouched.
pub fn usesNullTerminator(bytes: []const u8, source: u64, code: []const u8) !bool {
    const lea_size = 7;
    if (code.len < lea_size or !std.mem.startsWith(u8, code, "\x48\x8d\x15")) return false;
    var offset: usize = lea_size;
    for (0..12) |_| {
        if (offset >= code.len) return false;
        const step = decoder.decode(code[offset..], source + offset) catch return false;
        if (step.flow == .call or step.flow == .jump) {
            const body = (try codeAt(bytes, step.branch_target orelse return false)) orelse return false;
            const after_call = C_STRING_CONSTRUCTOR.len + @sizeOf(i32);
            return std.mem.startsWith(u8, body, C_STRING_LENGTH_LOOP) or
                (std.mem.startsWith(u8, body, C_STRING_CONSTRUCTOR) and body.len >= after_call and
                    std.mem.startsWith(u8, body[after_call..], C_STRING_CONSTRUCTOR_RETURN));
        }
        if (step.flow != .next or step.effects.registers_accessed & RDX_MASK != 0) return false;
        offset += step.length;
    }
    return false;
}

test "pe: shortens a recognized C string only if RDX is untouched" {
    const patcher = @import("../patch_executable.zig");
    const body = C_STRING_LENGTH_LOOP ++ "\x00\x00\x00\x00";
    for ([_]bool{ false, true }) |uses_rdx| {
        var bytes: [768]u8 = undefined;
        const consumer = try @import("pe_fixture.zig").buildPaddingCandidate(&bytes, body, false);
        if (uses_rdx) {
            // Replace the length move with a read through RDX and three NOPs.
            @memcpy(bytes[consumer - 11 ..][0..6], "\x8a\x02\x90\x90\x90\x90");
        }
        const stats = try patcher.patch(std.testing.allocator, &bytes, "Hello,Hi");
        try std.testing.expectEqual(@as(usize, if (uses_rdx) 0 else 1), stats.shortened_without_spaces);
        try std.testing.expectEqualSlices(u8, if (uses_rdx) "Hi   \x00" else "Hi\x00\x00\x00\x00", bytes[512..518]);
    }
}
