//! ELF64 section lookup.

const std = @import("std");
const format = @import("format.zig");
const spec = @import("elf_constants.zig");

const Header = std.elf.Elf64.Ehdr;
const SectionHeader = std.elf.Elf64.Shdr;

/// Finds the file-backed, allocated ELF string section.
pub fn stringSection(bytes: []const u8) format.FormatError!format.Section {
    const header = try format.read(Header, bytes, 0);
    if (header.ident.class != .@"64" or header.ident.data != .@"2LSB" or header.ident.version != spec.IDENT_VERSION or
        (header.type != .EXEC and header.type != .DYN) or header.machine != .X86_64)
        return error.UnsupportedExecutable;

    if (header.shnum == 0 or header.shstrndx >= header.shnum or header.shentsize != @sizeOf(SectionHeader))
        return error.UnsupportedExecutable;
    if (header.shoff < @sizeOf(Header)) return error.InvalidExecutable;
    const table = try format.region(bytes, header.shoff, @as(u64, header.shnum) * @sizeOf(SectionHeader));
    const names_header = try format.read(SectionHeader, table, @as(u64, header.shstrndx) * @sizeOf(SectionHeader));
    if (names_header.type != .STRTAB) return error.InvalidExecutable;
    const names = try format.region(bytes, names_header.offset, names_header.size);

    var found: ?format.Section = null;
    for (0..header.shnum) |index| {
        const entry = try format.read(SectionHeader, table, @as(u64, index) * @sizeOf(SectionHeader));
        if (entry.name >= names.len) return error.InvalidExecutable;
        const name = std.mem.sliceTo(names[entry.name..], 0);
        if (!std.mem.eql(u8, name, spec.STRING_SECTION_NAME)) continue;
        const flags = entry.flags.shf;
        if (found != null or entry.type != .PROGBITS or !flags.ALLOC or flags.WRITE or flags.EXECINSTR)
            return error.InvalidExecutable;
        const data = try format.region(bytes, entry.offset, entry.size);
        if (entry.offset < @sizeOf(Header) or
            (entry.offset < header.shoff + table.len and header.shoff < entry.offset + entry.size))
            return error.InvalidExecutable;
        found = .{ .offset = @intCast(entry.offset), .size = data.len };
    }
    return found orelse error.MissingStringSection;
}
