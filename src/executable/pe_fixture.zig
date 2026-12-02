const std = @import("std");
const spec = @import("pe_constants.zig");

/// Builds a PE32+ test image with a string section at a caller-selected offset.
pub fn build(bytes: []u8, offset: u32, data: []const u8) void {
    // Start with a zero-filled image and choose the header layout.
    @memset(bytes, 0);
    const pe_offset = 64;
    const headers_size = 256;
    const section_table_offset = spec.OPTIONAL_HEADER_OFFSET + spec.OPTIONAL_HEADER_MIN_SIZE;

    // Write the DOS signature and locate the PE header.
    @memcpy(bytes[0..spec.DOS_MAGIC.len], spec.DOS_MAGIC);
    std.mem.writeInt(u32, bytes[spec.DOS_PE_POINTER_OFFSET..][0..4], pe_offset, .little);
    const pe_header = bytes[pe_offset..];

    // Describe an AMD64 executable with one section in the COFF header.
    @memcpy(pe_header[0..spec.PE_SIGNATURE.len], spec.PE_SIGNATURE);
    std.mem.writeInt(u16, pe_header[spec.COFF_MACHINE_OFFSET..][0..2], spec.MACHINE_AMD64, .little);
    std.mem.writeInt(u16, pe_header[spec.COFF_SECTION_COUNT_OFFSET..][0..2], 1, .little);
    std.mem.writeInt(u16, pe_header[spec.COFF_OPTIONAL_HEADER_SIZE_OFFSET..][0..2], spec.OPTIONAL_HEADER_MIN_SIZE, .little);
    std.mem.writeInt(u16, pe_header[spec.COFF_CHARACTERISTICS_OFFSET..][0..2], spec.EXECUTABLE_IMAGE, .little);
    
    // Set the PE32+ magic and the extent of the headers.
    const optional = pe_header[spec.OPTIONAL_HEADER_OFFSET..];
    std.mem.writeInt(u16, optional[spec.OPTIONAL_HEADER_MAGIC_OFFSET..][0..2], spec.PE32_PLUS_MAGIC, .little);
    std.mem.writeInt(u32, optional[spec.OPTIONAL_HEADER_HEADERS_SIZE_OFFSET..][0..4], headers_size, .little);

    // Describe the read-only string section and copy its payload.
    const entry = pe_header[section_table_offset..][0..spec.SECTION_HEADER_SIZE];
    @memcpy(entry[0..spec.SECTION_NAME_SIZE], spec.STRING_SECTION_NAME);
    std.mem.writeInt(u32, entry[spec.SECTION_VIRTUAL_SIZE_OFFSET..][0..4], @intCast(data.len), .little);
    std.mem.writeInt(u32, entry[spec.SECTION_RAW_SIZE_OFFSET..][0..4], @intCast(data.len), .little);
    std.mem.writeInt(u32, entry[spec.SECTION_RAW_POINTER_OFFSET..][0..4], offset, .little);
    std.mem.writeInt(u32, entry[spec.SECTION_CHARACTERISTICS_OFFSET..][0..4], spec.STRING_SECTION_FLAGS, .little);
    @memcpy(bytes[offset..][0..data.len], data);
}
