//! Appends separate ELF segments for translations and optional copy code.

const std = @import("std");
const executable_layout = @import("../common/executable_layout.zig");
const Header = std.elf.Elf64.Ehdr;
const Program = std.elf.Elf64.Phdr;
const Section = std.elf.Elf64.Shdr;
const page_size = 4096;

/// Modified ELF image bytes and virtual/file bounds of appended translation and code segments.
pub const Result = struct {
    bytes: []u8,
    section: executable_layout.Section,
    code: ?executable_layout.Section = null,
};

const Tables = struct {
    header: Header,
    programs: []const u8,
    sections: []const u8,
    names: []const u8,
    names_header: Section,
    phdr_index: ?usize,
    memory_end: u64,
};

/// Virtual base addresses reserved for appended ELF translation data and optional copy code.
pub const PayloadAddresses = struct {
    data_only: ?u64 = null,
    with_code: ?u64 = null,
};

/// Returns the size of the relocated program table if the layout can be emitted.
fn programTableSize(header: Header, added_sections: u16) ?usize {
    if (@as(usize, header.shnum) + added_sections >= 0xff00) return null;
    const size = (@as(usize, header.phnum) + added_sections) * @sizeOf(Program);
    return if (size <= 65536) size else null;
}

/// Computes the payload starts for the layouts the writer can emit.
pub fn payloadAddresses(bytes: []const u8) !PayloadAddresses {
    const tables = try readTables(bytes);
    const segment = try alignUp(tables.memory_end, page_size);
    const data_only = programTableSize(tables.header, 1);
    const code_name = @as(u64, tables.names.len) + executable_layout.TRANSLATION_SECTION_NAME.len + 1;
    const with_code = if (code_name <= std.math.maxInt(u32)) programTableSize(tables.header, 2) else null;
    return .{
        .data_only = if (data_only) |size| std.math.add(u64, segment, size) catch null else null,
        .with_code = if (with_code) |size| std.math.add(u64, segment, size) catch null else null,
    };
}

/// Returns the page-aligned virtual address of the code segment after the payload.
pub fn codeAddress(payload_end: u64) !u64 {
    return alignUp(payload_end, page_size);
}

/// Appends payload to a new read-only PT_LOAD in an AMD64 ELF image.
/// The caller owns the resulting file bytes. Existing load segments stay in place.
pub fn add(allocator: std.mem.Allocator, bytes: []const u8, payload: []const u8) !Result {
    return addWithCode(allocator, bytes, payload, 0);
}

/// Reserves an optional read-execute segment separately from translation data.
pub fn addWithCode(allocator: std.mem.Allocator, bytes: []const u8, payload: []const u8, code_size: usize) !Result {
    if (payload.len == 0) return error.EmptyTranslationSection;
    const tables = try readTables(bytes);
    const added_sections: u16 = if (code_size == 0) 1 else 2;
    const program_size = programTableSize(tables.header, added_sections) orelse return error.UnsupportedExecutable;
    const program_count = @as(usize, tables.header.phnum) + added_sections;
    const segment_offset = try alignUp(bytes.len, page_size);
    const segment_address = try alignUp(tables.memory_end, page_size);
    const payload_offset = try std.math.add(usize, segment_offset, program_size);
    const payload_address = try std.math.add(u64, segment_address, program_size);
    const data_end = try std.math.add(usize, payload_offset, payload.len);
    const segment_size = data_end - segment_offset;
    const memory_end = try std.math.add(u64, segment_address, segment_size);
    const code: ?executable_layout.Section = if (code_size == 0) null else .{
        .offset = try alignUp(data_end, page_size),
        .address = try codeAddress(memory_end),
        .size = code_size,
    };
    if (code) |entry| _ = try std.math.add(u64, entry.address, entry.size);
    const names_offset = if (code) |entry| try std.math.add(usize, entry.offset, entry.size) else data_end;
    const extra_names = executable_layout.TRANSLATION_SECTION_NAME.len + 1 +
        if (code != null) @as(usize, executable_layout.COPY_CODE_SECTION_NAME.len + 1) else 0;
    const names_size = try std.math.add(usize, tables.names.len, extra_names);
    if (code != null and names_size - executable_layout.COPY_CODE_SECTION_NAME.len - 1 > std.math.maxInt(u32))
        return error.UnsupportedExecutable;
    const section_offset = try alignUp(try std.math.add(usize, names_offset, names_size), @alignOf(Section));
    const total_size = try std.math.add(usize, section_offset, tables.sections.len + added_sections * @sizeOf(Section));

    const output = try allocator.alloc(u8, total_size);
    @memcpy(output[0..bytes.len], bytes);
    @memset(output[bytes.len..], 0);

    var header = tables.header;
    header.phoff = segment_offset;
    header.phnum = @intCast(program_count);
    header.shoff = section_offset;
    header.shnum += added_sections;
    executable_layout.write(Header, output, 0, header);

    @memcpy(output[segment_offset..][0..tables.programs.len], tables.programs);
    if (tables.phdr_index) |index| {
        executable_layout.write(Program, output, segment_offset + index *
            @sizeOf(Program), programSegment(
            .PHDR,
            segment_offset,
            segment_address,
            program_size,
            @alignOf(Program),
        ));
    }
    executable_layout.write(Program, output, segment_offset +
        tables.programs.len, programSegment(
        .LOAD,
        segment_offset,
        segment_address,
        segment_size,
        page_size,
    ));
    @memcpy(output[payload_offset..][0..payload.len], payload);

    @memcpy(output[names_offset..][0..tables.names.len], tables.names);
    @memcpy(
        output[names_offset + tables.names.len ..][0..executable_layout.TRANSLATION_SECTION_NAME.len],
        executable_layout.TRANSLATION_SECTION_NAME,
    );
    @memcpy(output[section_offset..][0..tables.sections.len], tables.sections);
    var names_header = tables.names_header;
    names_header.offset = names_offset;
    names_header.size = names_size;
    executable_layout.write(Section, output, section_offset + @as(usize, header.shstrndx) *
        @sizeOf(Section), names_header);
    executable_layout.write(Section, output, section_offset + tables.sections.len, .{
        .name = @intCast(tables.names.len),
        .type = .PROGBITS,
        .flags = .{ .shf = .{ .ALLOC = true } },
        .addr = payload_address,
        .offset = payload_offset,
        .size = payload.len,
        .link = 0,
        .info = 0,
        .addralign = 1,
        .entsize = 0,
    });

    if (code) |entry| {
        const name_offset = tables.names.len + executable_layout.TRANSLATION_SECTION_NAME.len + 1;
        @memcpy(
            output[names_offset + name_offset ..][0..executable_layout.COPY_CODE_SECTION_NAME.len],
            executable_layout.COPY_CODE_SECTION_NAME,
        );
        var program = programSegment(
            .LOAD,
            entry.offset,
            entry.address,
            entry.size,
            page_size,
        );
        program.flags.X = true;
        executable_layout.write(Program, output, segment_offset + tables.programs.len + @sizeOf(Program), program);
        var code_header = std.mem.zeroes(Section);
        code_header.name = @intCast(name_offset);
        code_header.type = .PROGBITS;
        code_header.flags.shf = .{ .ALLOC = true, .EXECINSTR = true };
        code_header.addr = entry.address;
        code_header.offset = entry.offset;
        code_header.size = entry.size;
        code_header.addralign = 1;
        executable_layout.write(Section, output, section_offset + tables.sections.len + @sizeOf(Section), code_header);
    }

    return .{
        .bytes = output,
        .section = .{ .offset = payload_offset, .address = payload_address, .size = payload.len },
        .code = code,
    };
}

/// Validates input tables and finds the end of the existing load segments.
fn readTables(bytes: []const u8) !Tables {
    const header = try executable_layout.read(Header, bytes, 0);
    if (!std.mem.eql(u8, &header.ident.magic, std.elf.MAGIC) or header.ident.class != .@"64" or
        header.ident.data != .@"2LSB" or header.ident.version != 1 or header.machine != .X86_64 or
        (header.type != .EXEC and header.type != .DYN) or header.ehsize != @sizeOf(Header) or
        header.phentsize != @sizeOf(Program) or header.shentsize != @sizeOf(Section) or
        header.phnum == 0 or header.phnum >= std.math.maxInt(u16) - 1 or
        header.shnum == 0 or header.shnum >= 0xfeff or header.shstrndx == 0 or header.shstrndx >= header.shnum)
        return error.UnsupportedExecutable;

    const programs = try executable_layout.region(bytes, header.phoff, @as(u64, header.phnum) * @sizeOf(Program));
    const sections = try executable_layout.region(bytes, header.shoff, @as(u64, header.shnum) * @sizeOf(Section));
    const names_header = try executable_layout.read(Section, sections, @as(u64, header.shstrndx) * @sizeOf(Section));
    if (names_header.type != .STRTAB or names_header.flags.shf.ALLOC or names_header.size > std.math.maxInt(u32))
        return error.UnsupportedExecutable;
    const names = try executable_layout.region(bytes, names_header.offset, names_header.size);
    if (names.len == 0 or names[0] != 0 or names[names.len - 1] != 0) return error.InvalidExecutable;
    for (0..header.shnum) |i| {
        const entry = try executable_layout.read(Section, sections, i * @sizeOf(Section));
        if (entry.name >= names.len) return error.InvalidExecutable;
        const name = std.mem.sliceTo(names[entry.name..], 0);
        if (std.mem.eql(u8, name, executable_layout.TRANSLATION_SECTION_NAME) or
            std.mem.eql(u8, name, executable_layout.COPY_CODE_SECTION_NAME)) return error.TranslationSectionExists;
    }

    var phdr_index: ?usize = null;
    var last_load_address: ?u64 = null;
    var memory_end: u64 = 0;
    var has_interpreter = false;
    for (0..header.phnum) |i| {
        const program = try executable_layout.read(Program, programs, i * @sizeOf(Program));
        switch (program.type) {
            .PHDR => {
                if (phdr_index != null or last_load_address != null) return error.InvalidExecutable;
                phdr_index = i;
            },
            .INTERP => has_interpreter = true,
            .LOAD => {
                if (program.filesz > program.memsz or program.offset % page_size != program.vaddr % page_size or
                    program.vaddr < (last_load_address orelse 0))
                    return error.InvalidExecutable;
                _ = try executable_layout.region(bytes, program.offset, program.filesz);
                memory_end = @max(memory_end, try std.math.add(u64, program.vaddr, program.memsz));
                last_load_address = program.vaddr;
            },
            else => {},
        }
    }
    if (last_load_address == null or (has_interpreter and phdr_index == null)) return error.UnsupportedExecutable;

    return .{
        .header = header,
        .programs = programs,
        .sections = sections,
        .names = names,
        .names_header = names_header,
        .phdr_index = phdr_index,
        .memory_end = memory_end,
    };
}

/// Builds the read-only program header describing appended bytes.
fn programSegment(
    kind: std.elf.PT,
    offset: u64,
    address: u64,
    size: u64,
    alignment: u64,
) Program {
    return .{
        .type = kind,
        .flags = .{ .R = true },
        .offset = offset,
        .vaddr = address,
        .paddr = address,
        .filesz = size,
        .memsz = size,
        .@"align" = alignment,
    };
}

/// Aligns up without allowing addition to wrap.
fn alignUp(value: anytype, alignment: @TypeOf(value)) !@TypeOf(value) {
    return (try std.math.add(@TypeOf(value), value, alignment - 1)) & ~(alignment - 1);
}

test "elf_translation_section: maps the new section and relocated program headers read-only" {
    const elf_fixture = @import("elf_fixture.zig");
    const allocator = std.testing.allocator;
    var original: [640]u8 = undefined;
    elf_fixture.build(&original, 288, "Original\x00");
    var header = try executable_layout.read(Header, &original, 0);
    header.ehsize = @sizeOf(Header);
    header.phoff = 384;
    header.phentsize = @sizeOf(Program);
    header.phnum = 2;
    executable_layout.writeFixture(Header, &original, 0, header);
    executable_layout.writeFixture(Program, &original, header.phoff, programSegment(
        .PHDR,
        header.phoff,
        0x400000 +
            header.phoff,
        2 * @sizeOf(Program),
        8,
    ));
    var old_load = programSegment(
        .LOAD,
        0,
        0x400000,
        original.len,
        page_size,
    );
    old_load.memsz = page_size + 128;
    executable_layout.writeFixture(Program, &original, header.phoff + @sizeOf(Program), old_load);

    const payload = "Translated\x00";
    const result = try add(allocator, &original, payload);
    defer allocator.free(result.bytes);
    const updated = try executable_layout.read(Header, result.bytes, 0);
    const new_phdr = try executable_layout.read(Program, result.bytes, updated.phoff);
    const existing_load = try executable_layout.read(Program, result.bytes, updated.phoff + @sizeOf(Program));
    const load = try executable_layout.read(Program, result.bytes, updated.phoff + 2 * @sizeOf(Program));
    try std.testing.expectEqualSlices(u8, std.mem.asBytes(&old_load), std.mem.asBytes(&existing_load));
    try std.testing.expectEqual(@as(u16, 3), updated.phnum);
    try std.testing.expectEqual(updated.phoff, new_phdr.offset);
    try std.testing.expectEqual(load.vaddr, new_phdr.vaddr);
    try std.testing.expectEqual(@as(u64, 3 * @sizeOf(Program)), new_phdr.filesz);
    try std.testing.expectEqual(std.elf.PT.LOAD, load.type);
    try std.testing.expect(load.flags.R and !load.flags.W and !load.flags.X);
    try std.testing.expectEqual(@as(u64, 0x402000), load.vaddr);
    try std.testing.expectEqual(load.vaddr + result.section.offset - load.offset, result.section.address);
    try std.testing.expectEqualSlices(
        u8,
        payload,
        try executable_layout.region(result.bytes, result.section.offset, result.section.size),
    );

    const names = try executable_layout.read(Section, result.bytes, updated.shoff +
        @as(u64, updated.shstrndx) * @sizeOf(Section));
    const section = try executable_layout.read(Section, result.bytes, updated.shoff +
        @as(u64, updated.shnum - 1) * @sizeOf(Section));
    try std.testing.expect(section.flags.shf.ALLOC and !section.flags.shf.WRITE and !section.flags.shf.EXECINSTR);
    try std.testing.expectEqual(result.section.address, section.addr);
    try std.testing.expectEqualStrings(
        executable_layout.TRANSLATION_SECTION_NAME,
        std.mem.sliceTo(result.bytes[@intCast(names.offset + section.name)..], 0),
    );
    try std.testing.expectEqualSlices(u8, original[@sizeOf(Header)..], result.bytes[@sizeOf(Header)..original.len]);
    try std.testing.expectError(error.TranslationSectionExists, add(allocator, result.bytes, payload));

    const with_code = try addWithCode(allocator, &original, payload, 39);
    defer allocator.free(with_code.bytes);
    const code = with_code.code.?;
    const with_code_header = try executable_layout.read(Header, with_code.bytes, 0);
    const data_load = try executable_layout.read(Program, with_code.bytes, with_code_header.phoff +
        2 * @sizeOf(Program));
    const code_load = try executable_layout.read(Program, with_code.bytes, with_code_header.phoff +
        3 * @sizeOf(Program));
    try std.testing.expect(data_load.flags.R and !data_load.flags.W and !data_load.flags.X);
    try std.testing.expect(code_load.flags.R and !code_load.flags.W and code_load.flags.X);
    try std.testing.expectEqual(code.address, code_load.vaddr);
    try std.testing.expectEqual(code.offset, code_load.offset);
    try std.testing.expectEqual(code.size, code_load.filesz);
    try std.testing.expect(data_load.vaddr + data_load.memsz <= code.address);
    try std.testing.expectEqual(@as(u64, 0), code.address % page_size);
    const code_header = try executable_layout.read(Section, with_code.bytes, with_code_header.shoff +
        @as(u64, with_code_header.shnum - 1) * @sizeOf(Section));
    try std.testing.expect(code_header.flags.shf.ALLOC and code_header.flags.shf.EXECINSTR and
        !code_header.flags.shf.WRITE);
    const code_names = try executable_layout.read(Section, with_code.bytes, with_code_header.shoff +
        @as(u64, with_code_header.shstrndx) * @sizeOf(Section));
    try std.testing.expectEqualStrings(
        executable_layout.COPY_CODE_SECTION_NAME,
        std.mem.sliceTo(with_code.bytes[@intCast(code_names.offset + code_header.name)..], 0),
    );
}

test "elf_translation_section: program table limit permits data-only at 1169 headers" {
    var header = std.mem.zeroes(Header);
    header.phnum = 1169;
    try std.testing.expectEqual(@as(?usize, 65520), programTableSize(header, 1));
    try std.testing.expectEqual(@as(?usize, null), programTableSize(header, 2));
    header.phnum += 1;
    try std.testing.expectEqual(@as(?usize, null), programTableSize(header, 1));
}
