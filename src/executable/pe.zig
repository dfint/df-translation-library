//! PE32+ section lookup.

const std = @import("std");
const format = @import("format.zig");
const spec = @import("pe_constants.zig");

const coff = std.coff;
const STRING_ALIGNMENT = 4;
const OptionalHeader = coff.OptionalHeader.@"PE32+";

/// Finds the initialized, read-only PE string section, excluding file alignment padding.
pub fn stringSection(bytes: []const u8) format.FormatError!format.Section {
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

    var found: ?format.Section = null;
    for (0..header.number_of_sections) |index| {
        const entry = try format.read(coff.SectionHeader, table, @as(u64, index) * @sizeOf(coff.SectionHeader));
        if (!std.mem.eql(u8, &entry.name, spec.STRING_SECTION_NAME)) continue;
        if (found != null or !entry.flags.CNT_INITIALIZED_DATA or !entry.flags.MEM_READ or entry.flags.MEM_EXECUTE or entry.flags.MEM_WRITE)
            return error.InvalidExecutable;
        const offset = entry.pointer_to_raw_data;
        if (offset < optional.size_of_headers) return error.InvalidExecutable;
        const raw = try format.region(bytes, offset, entry.size_of_raw_data);
        found = .{ .offset = offset, .size = @min(raw.len, entry.virtual_size), .literal_alignment = STRING_ALIGNMENT };
    }
    return found orelse error.MissingStringSection;
}
