//! PE32+ section lookup.

const std = @import("std");
const format = @import("format.zig");

const spec = @import("pe_constants.zig");

/// Finds the initialized, read-only PE string section, excluding file alignment padding.
pub fn stringSection(bytes: []const u8) format.FormatError!format.Section {
    const pe_offset = try format.read(u32, bytes, spec.DOS_PE_POINTER_OFFSET);
    const pe = try format.region(bytes, pe_offset, bytes.len -| pe_offset);
    if (!std.mem.startsWith(u8, pe, spec.PE_SIGNATURE)) return error.InvalidExecutable;
    if (try format.read(u16, pe, spec.COFF_MACHINE_OFFSET) != spec.MACHINE_AMD64 or try format.read(u16, pe, spec.COFF_CHARACTERISTICS_OFFSET) & (spec.EXECUTABLE_IMAGE | spec.DLL_IMAGE) != spec.EXECUTABLE_IMAGE)
        return error.UnsupportedExecutable;
    const count = try format.read(u16, pe, spec.COFF_SECTION_COUNT_OFFSET);
    const optional_size = try format.read(u16, pe, spec.COFF_OPTIONAL_HEADER_SIZE_OFFSET);
    if (optional_size < spec.OPTIONAL_HEADER_MIN_SIZE or try format.read(u16, pe, spec.OPTIONAL_HEADER_OFFSET + spec.OPTIONAL_HEADER_MAGIC_OFFSET) != spec.PE32_PLUS_MAGIC) return error.UnsupportedExecutable;
    const table = try format.region(pe, spec.OPTIONAL_HEADER_OFFSET + @as(u64, optional_size), @as(u64, count) * spec.SECTION_HEADER_SIZE);
    const headers_size = try format.read(u32, pe, spec.OPTIONAL_HEADER_OFFSET + spec.OPTIONAL_HEADER_HEADERS_SIZE_OFFSET);
    if (headers_size < @as(u64, pe_offset) + spec.OPTIONAL_HEADER_OFFSET + optional_size + table.len or headers_size > bytes.len)
        return error.InvalidExecutable;

    var found: ?format.Section = null;
    for (0..count) |index| {
        const entry = table[index * spec.SECTION_HEADER_SIZE ..][0..spec.SECTION_HEADER_SIZE];
        if (!std.mem.eql(u8, entry[0..spec.SECTION_NAME_SIZE], spec.STRING_SECTION_NAME)) continue;
        if (found != null or try format.read(u32, entry, spec.SECTION_CHARACTERISTICS_OFFSET) & spec.STRING_SECTION_FLAG_MASK != spec.STRING_SECTION_FLAGS)
            return error.InvalidExecutable;
        const offset = try format.read(u32, entry, spec.SECTION_RAW_POINTER_OFFSET);
        if (offset < headers_size) return error.InvalidExecutable;
        const raw = try format.region(bytes, offset, try format.read(u32, entry, spec.SECTION_RAW_SIZE_OFFSET));
        found = .{ .offset = offset, .size = @min(raw.len, try format.read(u32, entry, spec.SECTION_VIRTUAL_SIZE_OFFSET)) };
    }
    return found orelse error.MissingStringSection;
}
