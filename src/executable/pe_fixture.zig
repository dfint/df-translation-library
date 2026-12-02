const std = @import("std");
const format = @import("format.zig");
const spec = @import("pe_constants.zig");

const coff = std.coff;
const OptionalHeader = coff.OptionalHeader.@"PE32+";

/// Builds a PE32+ test image with a string section at a caller-selected offset.
pub fn build(bytes: []u8, offset: u32, data: []const u8) void {
    // Start with a zero-filled image and choose the header layout.
    @memset(bytes, 0);
    const pe_offset = 64;
    const headers_size = 256;
    const coff_offset = pe_offset + coff.pe_signature.len;
    const optional_offset = coff_offset + @sizeOf(coff.Header);
    const section_table_offset = optional_offset + @sizeOf(OptionalHeader);

    // Write the DOS signature and locate the PE header.
    @memcpy(bytes[0..spec.DOS_MAGIC.len], spec.DOS_MAGIC);
    format.writeFixture(u32, bytes, coff.pe_pointer_offset, pe_offset);
    @memcpy(bytes[pe_offset..][0..coff.pe_signature.len], coff.pe_signature);

    // Describe an AMD64 executable with one section in the COFF header.
    var header = std.mem.zeroes(coff.Header);
    header.machine = .AMD64;
    header.number_of_sections = 1;
    header.size_of_optional_header = @sizeOf(OptionalHeader);
    header.flags.EXECUTABLE_IMAGE = true;
    format.writeFixture(coff.Header, bytes, coff_offset, header);

    // Set the PE32+ magic and the extent of the headers.
    var optional = std.mem.zeroes(OptionalHeader);
    optional.standard.magic = .@"PE32+";
    optional.size_of_headers = headers_size;
    format.writeFixture(OptionalHeader, bytes, optional_offset, optional);

    // Describe the read-only string section and copy its payload.
    var entry = std.mem.zeroes(coff.SectionHeader);
    entry.name = spec.STRING_SECTION_NAME.*;
    entry.virtual_size = @intCast(data.len);
    entry.size_of_raw_data = @intCast(data.len);
    entry.pointer_to_raw_data = offset;
    entry.flags.CNT_INITIALIZED_DATA = true;
    entry.flags.MEM_READ = true;
    format.writeFixture(coff.SectionHeader, bytes, section_table_offset, entry);
    @memcpy(bytes[offset..][0..data.len], data);
}
