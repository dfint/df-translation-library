const std = @import("std");
const spec = @import("elf_constants.zig");

/// Builds an ELF64 test image with a named string section at the requested offset.
pub fn build(bytes: []u8, offset: usize, strings: []const u8) void {
    // Start with a zero-filled image and choose the header layout.
    @memset(bytes, 0);
    const section_count = 3;
    const names_index = 1;
    const strings_index = 2;
    const names_offset = 264;
    const table_offset = spec.ELF_HEADER_SIZE;

    // Write the ELF64 header and locate the section header table.
    @memcpy(bytes[0..spec.ELF_MAGIC.len], spec.ELF_MAGIC);
    bytes[spec.IDENT_CLASS_OFFSET] = spec.ELF_CLASS_64;
    bytes[spec.IDENT_DATA_OFFSET] = spec.ELF_DATA_LITTLE_ENDIAN;
    bytes[spec.IDENT_VERSION_OFFSET] = spec.ELF_VERSION_CURRENT;
    std.mem.writeInt(u16, bytes[spec.ELF_TYPE_OFFSET..][0..2], spec.ELF_TYPE_EXECUTABLE, .little);
    std.mem.writeInt(u16, bytes[spec.ELF_MACHINE_OFFSET..][0..2], spec.ELF_MACHINE_X86_64, .little);
    std.mem.writeInt(u64, bytes[spec.SECTION_TABLE_OFFSET_FIELD..][0..8], table_offset, .little);
    std.mem.writeInt(u16, bytes[spec.SECTION_ENTRY_SIZE_OFFSET..][0..2], spec.SECTION_HEADER_SIZE, .little);
    std.mem.writeInt(u16, bytes[spec.SECTION_COUNT_OFFSET..][0..2], section_count, .little);
    std.mem.writeInt(u16, bytes[spec.SECTION_NAMES_INDEX_OFFSET..][0..2], names_index, .little);

    // Build the section name table and describe it in the first non-null section header.
    const names_prefix = "\x00.shstrtab\x00";
    const names = names_prefix ++ spec.STRING_SECTION_NAME ++ "\x00";
    const table = bytes[table_offset..];
    const names_header = table[names_index * spec.SECTION_HEADER_SIZE ..][0..spec.SECTION_HEADER_SIZE];
    std.mem.writeInt(u32, names_header[spec.SECTION_NAME_OFFSET..][0..4], 1, .little);
    std.mem.writeInt(u32, names_header[spec.SECTION_TYPE_OFFSET..][0..4], spec.SECTION_TYPE_STRTAB, .little);
    std.mem.writeInt(u64, names_header[spec.SECTION_FILE_OFFSET..][0..8], names_offset, .little);
    std.mem.writeInt(u64, names_header[spec.SECTION_SIZE_OFFSET..][0..8], names.len, .little);
    @memcpy(bytes[names_offset..][0..names.len], names);

    // Describe the read-only string section and copy its payload.
    const strings_header = table[strings_index * spec.SECTION_HEADER_SIZE ..][0..spec.SECTION_HEADER_SIZE];
    std.mem.writeInt(u32, strings_header[spec.SECTION_NAME_OFFSET..][0..4], names_prefix.len, .little);
    std.mem.writeInt(u32, strings_header[spec.SECTION_TYPE_OFFSET..][0..4], spec.SECTION_TYPE_PROGBITS, .little);
    std.mem.writeInt(u64, strings_header[spec.SECTION_FLAGS_OFFSET..][0..8], spec.SECTION_ALLOCATED, .little);
    std.mem.writeInt(u64, strings_header[spec.SECTION_FILE_OFFSET..][0..8], offset, .little);
    std.mem.writeInt(u64, strings_header[spec.SECTION_SIZE_OFFSET..][0..8], strings.len, .little);
    @memcpy(bytes[offset..][0..strings.len], strings);
}
