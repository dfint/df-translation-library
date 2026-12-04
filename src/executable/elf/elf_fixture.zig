const std = @import("std");
const x86_constants = @import("../x86/x86_constants.zig");
const executable_layout = @import("../common/executable_layout.zig");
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
    executable_layout.writeFixture(Header, bytes, 0, header);

    // Build the section name table and describe it in the first non-null section header.
    const names_prefix = "\x00.shstrtab\x00";
    const names = names_prefix ++ spec.STRING_SECTION_NAME ++ "\x00";
    var names_header = std.mem.zeroes(SectionHeader);
    names_header.name = 1;
    names_header.type = .STRTAB;
    names_header.offset = names_offset;
    names_header.size = names.len;
    executable_layout.writeFixture(SectionHeader, bytes, table_offset + names_index *
        @sizeOf(SectionHeader), names_header);
    @memcpy(bytes[names_offset..][0..names.len], names);

    // Describe the read-only string section and copy its payload.
    var strings_header = std.mem.zeroes(SectionHeader);
    strings_header.name = names_prefix.len;
    strings_header.type = .PROGBITS;
    strings_header.flags.shf.ALLOC = true;
    strings_header.offset = offset;
    strings_header.size = strings.len;
    executable_layout.writeFixture(SectionHeader, bytes, table_offset + strings_index *
        @sizeOf(SectionHeader), strings_header);
    @memcpy(bytes[offset..][0..strings.len], strings);
}

/// Builds an ELF image with direct references and a stack-constructed string.
pub fn buildWithReferences(bytes: []u8) !void {
    try buildReferenceImage(bytes, 0x2000);
}

/// Builds the shared ELF fixture with the selected string section address.
pub fn buildReferenceImage(bytes: []u8, string_address: u64) !void {
    build(bytes, 512, "Hello\x00");
    const strings_offset = @sizeOf(Header) + 2 * @sizeOf(SectionHeader);
    var strings = try executable_layout.read(SectionHeader, bytes, strings_offset);
    strings.addr = string_address;
    executable_layout.writeFixture(SectionHeader, bytes, strings_offset, strings);
    var header = try executable_layout.read(Header, bytes, 0);
    header.shnum += 1;
    executable_layout.writeFixture(Header, bytes, 0, header);

    const names_header_offset = @sizeOf(Header) + @sizeOf(SectionHeader);
    var names = try executable_layout.read(SectionHeader, bytes, names_header_offset);
    const text_name = ".text\x00";
    const name_offset = names.size;
    names.size += text_name.len;
    names.offset = 400;
    executable_layout.writeFixture(SectionHeader, bytes, names_header_offset, names);
    @memcpy(bytes[400..][0..names.size], "\x00.shstrtab\x00" ++ spec.STRING_SECTION_NAME ++ "\x00" ++ text_name);

    // Address calculations target the start, interior and terminator of Hello.
    const code =
        "H\x8d\x05\xf9\x0f\x00\x00" ++ // lea    rax,[rip+0xff9]
        "H\x8d\x05\xf5\x0f\x00\x00" ++ // lea    rax,[rip+0xff5]
        "H\x8d\x05\xf0\x0f\x00\x00" ++ // lea    rax,[rip+0xff0]
        "\xb9oo\x00\x00" ++ // mov    ecx,0x6f6f
        "H\x8d\x94$\x90\x00\x00\x00" ++ // lea    rdx,[rsp+0x90]
        "\xbeM\x1d\x00\x00" ++ // mov    esi,0x1d4d
        "H\x89\x84$\xe0\x01\x00\x00" ++ // mov    QWORD PTR [rsp+0x1e0],rax
        "1\xc0" ++ // xor    eax,eax
        "f\x89\x84$\xec\x01\x00\x00" ++ // mov    WORD PTR [rsp+0x1ec],ax
        "H\x8d\x84$\xa0\x00\x00\x00" ++ // lea    rax,[rsp+0xa0]
        "H\x89D$\x08" ++ // mov    QWORD PTR [rsp+0x8],rax
        "H\x89\x84$\x90\x00\x00\x00" ++ // mov    QWORD PTR [rsp+0x90],rax
        "H\xb8flying-l" ++ // movabs rax,0x6c2d676e69796c66
        "H\x89\x84$\xa0\x00\x00\x00" ++ // mov    QWORD PTR [rsp+0xa0],rax
        "H\x8d\x84$\xf0\x01\x00\x00" ++ // lea    rax,[rsp+0x1f0]
        "H\x89\xc7" ++ // mov    rdi,rax
        "f\x89\x8c$\xa8\x00\x00\x00" ++ // mov    WORD PTR [rsp+0xa8],cx
        "\xc7\x84$\xe8\x01\x00\x00L\x1d\x00\x00" ++ // mov    DWORD PTR [rsp+0x1e8],0x1d4c
        "\xc6\x84$\xaa\x00\x00\x00p" ++ // mov    BYTE PTR [rsp+0xaa],0x70
        "H\xc7\x84$\x98\x00\x00\x00\x0b\x00\x00\x00" ++ // mov    QWORD PTR [rsp+0x98],0xb
        "\xc6\x84$\xab\x00\x00\x00\x00"; // mov    BYTE PTR [rsp+0xab],0x0
    var text = std.mem.zeroes(SectionHeader);
    text.name = @intCast(name_offset);
    text.type = .PROGBITS;
    text.flags.shf = .{ .ALLOC = true, .EXECINSTR = true };
    text.addr = 0x1000;
    text.offset = 544;
    text.size = code.len;
    executable_layout.writeFixture(SectionHeader, bytes, @sizeOf(Header) + 3 * @sizeOf(SectionHeader), text);
    @memcpy(bytes[544..][0..code.len], code);
    const targets = [_]u64{ 0, 3, 5 };
    for (targets, 0..) |target, index| {
        const next = (index + 1) * 7;
        const delta = @as(i64, @intCast(string_address + target)) - @as(i64, @intCast(text.addr + next));
        std.mem.writeInt(i32, bytes[544 + next - 4 ..][0..4], @intCast(delta), .little);
    }
}

const C_STRING_CALLER =
    "H\x8d5\xf9\xef\xff\xff" ++ // lea    rsi,[rip+0xffffffffffffeff9]
    "\xe8\x08\x00\x00\x00" ++ // call   0x14
    "\xc3"; // ret

/// Builds a caller that passes Hello to the supplied C-string consumer.
pub fn buildCStringCandidate(bytes: []u8, body: []const u8, interior: bool, tail_jump: bool) !void {
    try buildReferenceImage(bytes, 0);

    // Replace the reference fixture's code with a direct call or jump and an optional suffix reference.
    @memset(bytes[544..], x86_constants.NOP_OPCODE);
    @memcpy(bytes[544..][0..C_STRING_CALLER.len], C_STRING_CALLER);
    if (tail_jump) bytes[551] = x86_constants.JMP_REL32_OPCODE;
    if (interior) @memcpy(bytes[557..564], "\x48\x8d\x05\xee\xef\xff\xff");

    // Extend the code section when the synthetic consumer needs more room.
    const text_offset = @sizeOf(Header) + 3 * @sizeOf(SectionHeader);
    var text = try executable_layout.read(SectionHeader, bytes, text_offset);
    text.size = @max(text.size, 564 - 544 + body.len);
    executable_layout.writeFixture(SectionHeader, bytes, text_offset, text);
    // Place the consumer at the direct call's target in the existing code section.
    @memcpy(bytes[564..][0..body.len], body);
}

/// Builds a stack-based _M_mutate call with the matching size and terminator stores.
pub fn buildStackMutation(bytes: []u8, consumer: []const u8) !void {
    try buildReferenceImage(bytes, 0);

    // Load the stack object, pass the literal and call the supplied consumer.
    const caller =
        "H\x8d\xbc$\x00\x01\x00\x00" ++ // lea    rdi,[rsp+0x100]
        "A\xb8\x05\x00\x00\x00" ++ // mov    r8d,0x5
        "1\xd2" ++ // xor    edx,edx
        "1\xf6" ++ // xor    esi,esi
        "H\x8d\x0d\xe7\xef\xff\xff" ++ // lea    rcx,[rip+0xffffffffffffefe7]
        "\xe8\x1c\x00\x00\x00"; // call   0x3a
    @memcpy(bytes[544..][0..caller.len], caller);

    // Reload the data pointer from the same stack object and finalize its length.
    const finalization =
        "H\x8b\x84$\x00\x01\x00\x00" ++ // mov    rax,QWORD PTR [rsp+0x100]
        "E1\xed" ++ // xor    r13d,r13d
        "H\xc7\x84$\x08\x01\x00\x00\x05\x00\x00\x00" ++ // mov    QWORD PTR [rsp+0x108],0x5
        "\xc6@\x05\x00"; // mov    BYTE PTR [rax+0x5],0x0
    @memcpy(bytes[574..][0..finalization.len], finalization);
    @memcpy(bytes[602..][0..consumer.len], consumer);
    const text_offset = @sizeOf(Header) + 3 * @sizeOf(SectionHeader);
    var text = try executable_layout.read(SectionHeader, bytes, text_offset);
    text.size = @max(text.size, 602 - text.offset + consumer.len);
    executable_layout.writeFixture(SectionHeader, bytes, text_offset, text);
}
