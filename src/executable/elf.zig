//! ELF64 section lookup.

const std = @import("std");
const format = @import("format.zig");

const spec = @import("elf_constants.zig");

/// Finds the file-backed, allocated ELF string section.
pub fn stringSection(bytes: []const u8) format.FormatError!format.Section {
    const header = try format.region(bytes, 0, spec.ELF_HEADER_SIZE);
    const kind = try format.read(u16, header, spec.ELF_TYPE_OFFSET);
    if (header[spec.IDENT_CLASS_OFFSET] != spec.ELF_CLASS_64 or header[spec.IDENT_DATA_OFFSET] != spec.ELF_DATA_LITTLE_ENDIAN or header[spec.IDENT_VERSION_OFFSET] != spec.ELF_VERSION_CURRENT or
        (kind != spec.ELF_TYPE_EXECUTABLE and kind != spec.ELF_TYPE_SHARED_OBJECT) or try format.read(u16, header, spec.ELF_MACHINE_OFFSET) != spec.ELF_MACHINE_X86_64)
        return error.UnsupportedExecutable;

    const count = try format.read(u16, header, spec.SECTION_COUNT_OFFSET);
    const names_index = try format.read(u16, header, spec.SECTION_NAMES_INDEX_OFFSET);
    if (count == 0 or names_index >= count or try format.read(u16, header, spec.SECTION_ENTRY_SIZE_OFFSET) != spec.SECTION_HEADER_SIZE)
        return error.UnsupportedExecutable;
    const table_offset = try format.read(u64, header, spec.SECTION_TABLE_OFFSET_FIELD);
    if (table_offset < header.len) return error.InvalidExecutable;
    const table = try format.region(bytes, table_offset, @as(u64, count) * spec.SECTION_HEADER_SIZE);
    const names_header = table[@as(usize, names_index) * spec.SECTION_HEADER_SIZE ..][0..spec.SECTION_HEADER_SIZE];
    if (try format.read(u32, names_header, spec.SECTION_TYPE_OFFSET) != spec.SECTION_TYPE_STRTAB) return error.InvalidExecutable;
    const names = try format.region(bytes, try format.read(u64, names_header, spec.SECTION_FILE_OFFSET), try format.read(u64, names_header, spec.SECTION_SIZE_OFFSET));

    var found: ?format.Section = null;
    for (0..count) |index| {
        const entry = table[index * spec.SECTION_HEADER_SIZE ..][0..spec.SECTION_HEADER_SIZE];
        const name_offset = try format.read(u32, entry, spec.SECTION_NAME_OFFSET);
        if (name_offset >= names.len) return error.InvalidExecutable;
        const name = std.mem.sliceTo(names[name_offset..], 0);
        if (!std.mem.eql(u8, name, spec.STRING_SECTION_NAME)) continue;
        if (found != null or try format.read(u32, entry, spec.SECTION_TYPE_OFFSET) != spec.SECTION_TYPE_PROGBITS or try format.read(u64, entry, spec.SECTION_FLAGS_OFFSET) & spec.SECTION_PERMISSION_MASK != spec.SECTION_ALLOCATED)
            return error.InvalidExecutable;
        const offset = try format.read(u64, entry, spec.SECTION_FILE_OFFSET);
        const data = try format.region(bytes, offset, try format.read(u64, entry, spec.SECTION_SIZE_OFFSET));
        if (offset < header.len or
            (offset < table_offset + table.len and table_offset < offset + data.len))
            return error.InvalidExecutable;
        found = .{ .offset = @intCast(offset), .size = data.len };
    }
    return found orelse error.MissingStringSection;
}
