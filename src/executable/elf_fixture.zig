const std = @import("std");
const format = @import("format.zig");
const spec = @import("elf_constants.zig");

const Header = std.elf.Elf64.Ehdr;
const SectionHeader = std.elf.Elf64.Shdr;

/// Builds an ELF64 test image with a named string section at the requested offset.
pub fn build(bytes: []u8, offset: usize, strings: []const u8) void {
    // Start with a zero-filled image and choose the header layout.
    @memset(bytes, 0);
    const section_count = 3;
    const names_index = 1;
    const strings_index = 2;
    const names_offset = 264;
    const table_offset = @sizeOf(Header);

    // Write the ELF64 header and locate the section header table.
    var header = std.mem.zeroes(Header);
    header.ident.magic = std.elf.MAGIC.*;
    header.ident.class = .@"64";
    header.ident.data = .@"2LSB";
    header.ident.version = spec.IDENT_VERSION;
    header.type = .EXEC;
    header.machine = .X86_64;
    header.shoff = table_offset;
    header.shentsize = @sizeOf(SectionHeader);
    header.shnum = section_count;
    header.shstrndx = names_index;
    format.writeFixture(Header, bytes, 0, header);

    // Build the section name table and describe it in the first non-null section header.
    const names_prefix = "\x00.shstrtab\x00";
    const names = names_prefix ++ spec.STRING_SECTION_NAME ++ "\x00";
    var names_header = std.mem.zeroes(SectionHeader);
    names_header.name = 1;
    names_header.type = .STRTAB;
    names_header.offset = names_offset;
    names_header.size = names.len;
    format.writeFixture(SectionHeader, bytes, table_offset + names_index * @sizeOf(SectionHeader), names_header);
    @memcpy(bytes[names_offset..][0..names.len], names);

    // Describe the read-only string section and copy its payload.
    var strings_header = std.mem.zeroes(SectionHeader);
    strings_header.name = names_prefix.len;
    strings_header.type = .PROGBITS;
    strings_header.flags.shf.ALLOC = true;
    strings_header.offset = offset;
    strings_header.size = strings.len;
    format.writeFixture(SectionHeader, bytes, table_offset + strings_index * @sizeOf(SectionHeader), strings_header);
    @memcpy(bytes[offset..][0..strings.len], strings);
}
