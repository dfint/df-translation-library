const std = @import("std");
const x86_constants = @import("../x86/x86_constants.zig");
const executable_layout = @import("../common/executable_layout.zig");
const spec = @import("pe_constants.zig");
const x86_decoder = @import("../x86/x86_decoder.zig");
const pe = @import("pe.zig");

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
    executable_layout.writeFixture(u32, bytes, coff.pe_pointer_offset, pe_offset);
    @memcpy(bytes[pe_offset..][0..coff.pe_signature.len], coff.pe_signature);

    // Describe an AMD64 executable with one section in the COFF header.
    var header = std.mem.zeroes(coff.Header);
    header.machine = .AMD64;
    header.number_of_sections = 1;
    header.size_of_optional_header = @sizeOf(OptionalHeader);
    header.flags.EXECUTABLE_IMAGE = true;
    executable_layout.writeFixture(coff.Header, bytes, coff_offset, header);

    // Set the PE32+ magic and the extent of the headers.
    var optional = std.mem.zeroes(OptionalHeader);
    optional.standard.magic = .@"PE32+";
    optional.size_of_headers = headers_size;
    executable_layout.writeFixture(OptionalHeader, bytes, optional_offset, optional);

    // Describe the read-only string section and copy its payload.
    var entry = std.mem.zeroes(coff.SectionHeader);
    entry.name = spec.STRING_SECTION_NAME.*;
    entry.virtual_size = @intCast(data.len);
    entry.size_of_raw_data = @intCast(data.len);
    entry.pointer_to_raw_data = offset;
    entry.flags.CNT_INITIALIZED_DATA = true;
    entry.flags.MEM_READ = true;
    executable_layout.writeFixture(coff.SectionHeader, bytes, section_table_offset, entry);
    @memcpy(bytes[offset..][0..data.len], data);
}

/// Builds a PE image with direct and relocated references into one string.
pub fn buildWithReferences(bytes: []u8) !void {
    build(bytes, 512, "Hello\x00");
    const coff_offset = 64 + coff.pe_signature.len;
    const optional_offset = coff_offset + @sizeOf(coff.Header);
    const directory_offset = optional_offset + @sizeOf(OptionalHeader);
    const directory_count = 6;
    const directory_size = directory_count * @sizeOf(coff.ImageDataDirectory);
    const table_offset = directory_offset + directory_size;

    var header = try executable_layout.read(coff.Header, bytes, coff_offset);
    header.number_of_sections = 3;
    header.size_of_optional_header += directory_size;
    executable_layout.writeFixture(coff.Header, bytes, coff_offset, header);
    var optional = try executable_layout.read(OptionalHeader, bytes, optional_offset);
    optional.image_base = 0x140000000;
    optional.size_of_headers = 512;
    optional.number_of_rva_and_sizes = directory_count;
    executable_layout.writeFixture(OptionalHeader, bytes, optional_offset, optional);

    var data = try executable_layout.read(coff.SectionHeader, bytes, directory_offset);
    data.virtual_address = 0x2000;
    data.virtual_size = 24;
    data.size_of_raw_data = 24;
    executable_layout.writeFixture(coff.SectionHeader, bytes, table_offset, data);
    @memset(bytes[directory_offset..table_offset], 0);
    executable_layout.writeFixture(u64, bytes, 528, optional.image_base + 0x2002);

    // Three LEAs point to the first byte, an interior byte, and the terminator.
    const code =
        "H\x8d\x05\xf9\x0f\x00\x00" ++ // lea    rax,[rip+0xff9]
        "H\x8d\x05\xf5\x0f\x00\x00" ++ // lea    rax,[rip+0xff5]
        "H\x8d\x05\xf0\x0f\x00\x00"; // lea    rax,[rip+0xff0]
    var text = std.mem.zeroes(coff.SectionHeader);
    text.name = ".text\x00\x00\x00".*;
    text.virtual_address = 0x1000;
    text.pointer_to_raw_data = 544;
    text.virtual_size = code.len;
    text.size_of_raw_data = code.len;
    text.flags.MEM_EXECUTE = true;
    executable_layout.writeFixture(coff.SectionHeader, bytes, table_offset + @sizeOf(coff.SectionHeader), text);
    @memcpy(bytes[544..][0..code.len], code);

    // One DIR64 fixup identifies the pointer above. The second entry pads the block.
    const relocation_size = 12;
    var reloc = std.mem.zeroes(coff.SectionHeader);
    reloc.name = ".reloc\x00\x00".*;
    reloc.virtual_address = 0x3000;
    reloc.pointer_to_raw_data = 576;
    reloc.virtual_size = relocation_size;
    reloc.size_of_raw_data = relocation_size;
    executable_layout.writeFixture(coff.SectionHeader, bytes, table_offset + 2 * @sizeOf(coff.SectionHeader), reloc);
    executable_layout.writeFixture(coff.ImageDataDirectory, bytes, directory_offset + 5 *
        @sizeOf(coff.ImageDataDirectory), .{ .virtual_address = reloc.virtual_address, .size = relocation_size });
    executable_layout.writeFixture(coff.BaseRelocationDirectoryEntry, bytes, 576, .{
        .page_rva = 0x2000,
        .block_size = relocation_size,
    });
    executable_layout.writeFixture(coff.BaseRelocation, bytes, 584, .{ .type = .DIR64, .offset = 16 });
}

/// Builds a candidate whose length-setting instruction can also be reached from another literal.
pub fn buildPaddingCandidate(bytes: []u8, consumer: []const u8, shared: bool) !usize {
    try buildWithReferences(bytes);

    // Disable the relocation directory and place a second literal past the candidate's padding.
    const optional_offset = 64 + coff.pe_signature.len + @sizeOf(coff.Header);
    const directory_offset = optional_offset + @sizeOf(OptionalHeader);
    executable_layout.writeFixture(coff.ImageDataDirectory, bytes, directory_offset + 5 *
        @sizeOf(coff.ImageDataDirectory), .{
        .virtual_address = 0,
        .size = 0,
    });
    @memcpy(bytes[524..][0..6], "Other\x00");

    // The optional second reference jumps forward to the first literal's mov r8d.
    const second_reference =
        "H\x8d\x15\x05\x10\x00\x00" ++ // lea    rdx,[rip+0x1005]
        "\xe9\x07\x00\x00\x00"; // jmp    0x13
    const call_site =
        "H\x8d\x15\xed\x0f\x00\x00" ++ // lea    rdx,[rip+0xfed]
        "A\xb8\x05\x00\x00\x00" ++ // mov    r8d,0x5
        "\xe9\x00\x00\x00\x00"; // jmp    0x12
    const text_entry_offset = directory_offset + 6 * @sizeOf(coff.ImageDataDirectory) + @sizeOf(coff.SectionHeader);
    var text = try executable_layout.read(coff.SectionHeader, bytes, text_entry_offset);
    text.pointer_to_raw_data = 640;
    text.virtual_size = @intCast(second_reference.len + call_site.len + consumer.len);
    text.size_of_raw_data = text.virtual_size;
    executable_layout.writeFixture(coff.SectionHeader, bytes, text_entry_offset, text);
    const code = bytes[text.pointer_to_raw_data..][0..text.size_of_raw_data];
    @memset(code[0..second_reference.len], x86_constants.NOP_OPCODE);
    if (shared) @memcpy(code[0..second_reference.len], second_reference);
    @memcpy(code[second_reference.len..][0..call_site.len], call_site);
    @memcpy(code[second_reference.len + call_site.len ..], consumer);
    return text.pointer_to_raw_data + second_reference.len + call_site.len;
}

/// Sets the PE file and virtual alignments for section-appending tests.
pub fn setImageAlignments(bytes: []u8) !void {
    const optional_offset = 64 + coff.pe_signature.len + @sizeOf(coff.Header);
    var optional = try executable_layout.read(OptionalHeader, bytes, optional_offset);
    optional.file_alignment = 512;
    optional.section_alignment = 4096;
    optional.size_of_image = 0x4000;
    executable_layout.writeFixture(OptionalHeader, bytes, optional_offset, optional);
}

/// Builds a dense three-cell string table and a separate relocated pointer.
pub fn buildPointerTable(bytes: []u8) !void {
    try buildWithReferences(bytes);
    const optional_offset = 64 + coff.pe_signature.len + @sizeOf(coff.Header);
    const directory_offset = optional_offset + @sizeOf(OptionalHeader);
    const table_offset = directory_offset + 6 * @sizeOf(coff.ImageDataDirectory);

    // Move the code-backed bytes out of the enlarged data section.
    const text_offset = table_offset + @sizeOf(coff.SectionHeader);
    var text = try executable_layout.read(coff.SectionHeader, bytes, text_offset);
    @memcpy(bytes[640..][0..text.size_of_raw_data], bytes[544..][0..text.size_of_raw_data]);
    text.pointer_to_raw_data = 640;
    executable_layout.writeFixture(coff.SectionHeader, bytes, text_offset, text);

    // Place three adjacent pointers, including a suffix, and one isolated pointer.
    var data = try executable_layout.read(coff.SectionHeader, bytes, table_offset);
    data.virtual_size = 64;
    data.size_of_raw_data = 64;
    executable_layout.writeFixture(coff.SectionHeader, bytes, table_offset, data);
    @memset(bytes[512..576], 0);
    const literals = "One\x00Two\x00Three\x00\x00\x00Four\x00";
    @memcpy(bytes[512..][0..literals.len], literals);
    const optional = try executable_layout.read(OptionalHeader, bytes, optional_offset);
    const cells = [_]u12{ 24, 32, 40, 56 };
    for (cells, [_]u64{ 0, 4, 10, 16 }) |cell, target| {
        executable_layout.writeFixture(u64, bytes, 512 + @as(usize, cell), optional.image_base +
            data.virtual_address + target);
    }

    // Replace the original fixup block with one entry per pointer.
    const relocation_size = 16;
    const reloc_offset = text_offset + @sizeOf(coff.SectionHeader);
    var reloc = try executable_layout.read(coff.SectionHeader, bytes, reloc_offset);
    reloc.virtual_size = relocation_size;
    reloc.size_of_raw_data = relocation_size;
    executable_layout.writeFixture(coff.SectionHeader, bytes, reloc_offset, reloc);
    executable_layout.writeFixture(coff.ImageDataDirectory, bytes, directory_offset + 5 *
        @sizeOf(coff.ImageDataDirectory), .{ .virtual_address = reloc.virtual_address, .size = relocation_size });
    executable_layout.writeFixture(coff.BaseRelocationDirectoryEntry, bytes, 576, .{
        .page_rva = data.virtual_address,
        .block_size = relocation_size,
    });
    for (cells, 0..) |cell, index| {
        executable_layout.writeFixture(coff.BaseRelocation, bytes, 584 + index *
            @sizeOf(coff.BaseRelocation), .{ .type = .DIR64, .offset = cell });
    }
}

/// Builds a direct string call with an optional preceding length load and bypass edge.
pub fn buildDirectStringCall(bytes: []u8, consumer: []const u8, before: bool, bypass: bool) !void {
    const target = try buildPaddingCandidate(bytes, consumer, false);

    // Turn the tail jump into a call at the same address and keep its displacement.
    bytes[target - 5] = x86_constants.CALL_REL32_OPCODE;
    if (before) {
        // Move the length load before the LEA while preserving both existing addresses.
        const length = bytes[target - 11 ..][0..6].*;
        @memcpy(bytes[target - 24 ..][0..6], &length);
        @memset(bytes[target - 11 ..][0..6], x86_constants.NOP_OPCODE);
    }
    if (bypass) {
        // A separate edge enters the LEA without passing through the length load.
        @memcpy(bytes[target - 30 ..][0..2], "\xeb\x0a");
    }
}

/// Builds two independent pointer and length loads that join at one direct call.
pub fn buildJoinedStringCalls(bytes: []u8, consumer: []const u8) !void {
    _ = try buildPaddingCandidate(bytes, consumer, false);
    try setImageAlignments(bytes);

    // Both paths jump or fall through to the call after setting their own arguments.
    const callers =
        "H\x8d\x15\x05\x10\x00\x00" ++ // lea    rdx,[rip+0x1005]
        "A\xb8\x05\x00\x00\x00" ++ // mov    r8d,0x5
        "\xeb\x0d" ++ // jmp    0x1c
        "H\x8d\x15\xea\x0f\x00\x00" ++ // lea    rdx,[rip+0xfea]
        "A\xb8\x05\x00\x00\x00" ++ // mov    r8d,0x5
        "\xe8\x00\x00\x00\x00"; // call   0x21
    @memcpy(bytes[640..][0..callers.len], callers);
    @memcpy(bytes[640 + callers.len ..][0..consumer.len], consumer);

    // Update the executable extent to include the longer caller sequence.
    const optional_offset = 64 + coff.pe_signature.len + @sizeOf(coff.Header);
    const text_offset = optional_offset + @sizeOf(OptionalHeader) + 6 *
        @sizeOf(coff.ImageDataDirectory) + @sizeOf(coff.SectionHeader);
    var text = try executable_layout.read(coff.SectionHeader, bytes, text_offset);
    text.virtual_size = @intCast(callers.len + consumer.len);
    text.size_of_raw_data = text.virtual_size;
    executable_layout.writeFixture(coff.SectionHeader, bytes, text_offset, text);
}

/// Inserts Win64 RCX setup between the source pointer and byte count.
pub fn buildSeparatedLengthCall(bytes: []u8, consumer: []const u8, before: bool, bypass: bool) !usize {
    const rcx_setup = "\x48\x8b\xcb";
    const target = try buildPaddingCandidate(bytes, consumer, false);
    const lea_size = x86_decoder.RIP_LEA_SIZE;
    const length_size = pe.R8D_LOAD_SIZE;
    const length = target - 5 - length_size;
    const source = length - lea_size;
    const movement = bytes[length..][0..length_size].*;
    if (before) {
        const setup = source - length_size - rcx_setup.len;
        @memcpy(bytes[setup..][0..length_size], &movement);
        @memcpy(bytes[source - rcx_setup.len ..][0..rcx_setup.len], rcx_setup);
        @memset(bytes[length..][0..length_size], x86_constants.NOP_OPCODE);
        if (bypass) @memcpy(bytes[setup - 2 ..][0..2], "\xeb\x06");
        return setup + 2;
    }

    const optional_offset = 64 + coff.pe_signature.len + @sizeOf(coff.Header);
    const text_offset = optional_offset + @sizeOf(OptionalHeader) + 6 *
        @sizeOf(coff.ImageDataDirectory) + @sizeOf(coff.SectionHeader);
    var text = try executable_layout.read(coff.SectionHeader, bytes, text_offset);
    const end = text.pointer_to_raw_data + text.size_of_raw_data;
    std.mem.copyBackwards(u8, bytes[length + rcx_setup.len .. end + rcx_setup.len], bytes[length..end]);
    @memcpy(bytes[length..][0..rcx_setup.len], rcx_setup);
    text.virtual_size += rcx_setup.len;
    text.size_of_raw_data += rcx_setup.len;
    executable_layout.writeFixture(coff.SectionHeader, bytes, text_offset, text);
    if (bypass) {
        const jump = source - 2;
        bytes[jump] = x86_constants.JMP_REL8_OPCODE;
        bytes[jump + 1] = @intCast(lea_size + rcx_setup.len);
    }
    return length + rcx_setup.len + 2;
}

/// Builds a conditional choice between two literals followed by a common explicit length.
pub fn buildPairedLengthCall(bytes: []u8, consumer: []const u8) !void {
    _ = try buildPaddingCandidate(bytes, consumer, false);
    try setImageAlignments(bytes);
    // TEST AL,AL chooses either Hello or Other. Both originals contain five bytes.
    const caller =
        "H\x8d\x15\xf9\x0f\x00\x00" ++ // lea    rdx,[rip+0xff9]
        "\x84\xc0" ++ // test   al,al
        "t\x07" ++ // je     0x12
        "H\x8d\x15\xfa\x0f\x00\x00" ++ // lea    rdx,[rip+0xffa]
        "A\xb8\x05\x00\x00\x00" ++ // mov    r8d,0x5
        "\xe8\x00\x00\x00\x00"; // call   0x1d
    try writeTestText(bytes, caller, consumer);
}

/// Builds the guarded conditional selection with unequal original byte counts.
pub fn buildCmovLengthCall(bytes: []u8, consumer: []const u8) !void {
    _ = try buildPaddingCandidate(bytes, consumer, false);
    try setImageAlignments(bytes);
    @memcpy(bytes[524..529], "Else\x00");
    const caller =
        "A\xb8\x05\x00\x00\x00" ++ // mov    r8d,0x5
        "A9\xaf\xb8\x00\x00\x00" ++ // cmp    DWORD PTR [r15+0xb8],ebp
        "u$" ++ // jne    0x33
        "A\x8b\x87\xbc\x00\x00\x00" ++ // mov    eax,DWORD PTR [r15+0xbc]
        "H\x8d\x15\xe3\x0f\x00\x00" ++ // lea    rdx,[rip+0xfe3]
        "\x85\xc0" ++ // test   eax,eax
        "\xb9\x04\x00\x00\x00" ++ // mov    ecx,0x4
        "D\x0fN\xc1" ++ // cmovle r8d,ecx
        "H\x8d\x0d\xdd\x0f\x00\x00" ++ // lea    rcx,[rip+0xfdd]
        "H\x0fN\xd1" ++ // cmovle rdx,rcx
        "I\x8b\xce" ++ // mov    rcx,r14
        "\xe8\x00\x00\x00\x00"; // call   0x3b
    try writeTestText(bytes, caller, consumer);
}

/// Builds a conditional pointer selection whose length is computed by SETNE.
pub fn buildSetccLengthCall(bytes: []u8, consumer: []const u8) !void {
    _ = try buildPaddingCandidate(bytes, consumer, false);
    try setImageAlignments(bytes);
    @memcpy(bytes[524..529], "Else\x00");
    const caller =
        "H\x8d\x15\xf9\x0f\x00\x00" ++ // lea    rdx,[rip+0xff9]
        "\x8bD$x" ++ // mov    eax,DWORD PTR [rsp+0x78]
        "\x84\xc0" ++ // test   al,al
        "H\x8d\x0d\xf8\x0f\x00\x00" ++ // lea    rcx,[rip+0xff8]
        "H\x0fD\xd1" ++ // cmove  rdx,rcx
        "E3\xc0" ++ // xor    r8d,r8d
        "\x84\xc0" ++ // test   al,al
        "A\x0f\x95\xc0" ++ // setne  r8b
        "I\x83\xc0\x04" ++ // add    r8,0x4
        "H\x8b\xce" ++ // mov    rcx,rsi
        "\xe8\x00\x00\x00\x00"; // call   0x2d
    try writeTestText(bytes, caller, consumer);
}

/// Builds two pointer choices whose original lengths are retained in R15.
pub fn buildSharedR15LengthArms(bytes: []u8, consumer: []const u8, object_move_at_join: bool) !void {
    _ = try buildPaddingCandidate(bytes, consumer, false);
    try setImageAlignments(bytes);
    const arms =
        "\x84\xc0" ++ // test   al,al
        "t\x0f" ++ // je     0x13
        "H\x8d\x15\xf5\x0f\x00\x00" ++ // lea    rdx,[rip+0xff5]
        "A\xbf\x05\x00\x00\x00" ++ // mov    r15d,0x5
        "\xeb\x0d" ++ // jmp    0x20
        "H\x8d\x15\xf2\x0f\x00\x00" ++ // lea    rdx,[rip+0xff2]
        "A\xbf\x05\x00\x00\x00"; // mov    r15d,0x5
    const transfer =
        "M\x8b\xc7" ++ // mov    r8,r15
        "\xe8\x00\x00\x00\x00"; // call   0x8
    const object_move = "\x48\x8b\xce"; // mov rcx, rsi
    const caller: []const u8 = if (object_move_at_join)
        arms ++ object_move ++ transfer
    else
        arms ++ transfer;
    try writeTestText(bytes, caller, consumer);
}

/// Builds two pointer choices with an R13 length and an R12 initialization at the join.
pub fn buildSharedR13LengthArms(bytes: []u8, consumer: []const u8) !void {
    _ = try buildPaddingCandidate(bytes, consumer, false);
    try setImageAlignments(bytes);
    const caller =
        "\x84\xc0" ++ // test   al,al
        "t\x0f" ++ // je     0x13
        "H\x8d\x15\xf5\x0f\x00\x00" ++ // lea    rdx,[rip+0xff5]
        "A\xbd\x05\x00\x00\x00" ++ // mov    r13d,0x5
        "\xeb\x0d" ++ // jmp    0x20
        "H\x8d\x15\xf2\x0f\x00\x00" ++ // lea    rdx,[rip+0xff2]
        "A\xbd\x05\x00\x00\x00" ++ // mov    r13d,0x5
        "A\xbc\x12\x00\x00\x00" ++ // mov    r12d,0x12
        "H\x8b\xce" ++ // mov    rcx,rsi
        "M\x8b\xc5" ++ // mov    r8,r13
        "\xe8\x00\x00\x00\x00"; // call   0x31
    try writeTestText(bytes, caller, consumer);
}

/// Builds one jumping and one fallthrough arm that share the original R8D load.
pub fn buildSharedImmediateLengthArms(bytes: []u8, consumer: []const u8, other_reference: bool) !void {
    _ = try buildPaddingCandidate(bytes, consumer, false);
    try setImageAlignments(bytes);
    const arms =
        "\x84\xc0" ++ // test   al,al
        "t\x09" ++ // je     0xd
        "H\x8d\x15\xf5\x0f\x00\x00" ++ // lea    rdx,[rip+0xff5]
        "\xeb\x07" ++ // jmp    0x14
        "H\x8d\x15\xf8\x0f\x00\x00" ++ // lea    rdx,[rip+0xff8]
        "A\xb8\x05\x00\x00\x00"; // mov    r8d,0x5
    const additional_reference =
        "\xe8\x08\x00\x00\x00" ++ // call rel32 +8
        "\x48\x8d\x35\xda\x0f\x00\x00" ++ // lea rsi, [rip+0xfda]
        "\xc3"; // ret
    const direct_call = "\xe8\x00\x00\x00\x00"; // call rel32 +0
    const caller: []const u8 = if (other_reference) arms ++ additional_reference else arms ++ direct_call;
    try writeTestText(bytes, caller, consumer);
}

/// Builds two independent literal choices with a common transfer of the byte count to R8.
pub fn buildJoinedRaxLengthCall(bytes: []u8, consumer: []const u8) !void {
    _ = try buildPaddingCandidate(bytes, consumer, false);
    try setImageAlignments(bytes);
    const caller =
        "\x84\xc0" ++ // test   al,al
        "t\x0e" ++ // je     0x12
        "H\x8d\x15\xf5\x0f\x00\x00" ++ // lea    rdx,[rip+0xff5]
        "\xb8\x05\x00\x00\x00" ++ // mov    eax,0x5
        "\xeb\x0c" ++ // jmp    0x1e
        "H\x8d\x15\xf3\x0f\x00\x00" ++ // lea    rdx,[rip+0xff3]
        "\xb8\x05\x00\x00\x00" ++ // mov    eax,0x5
        "L\x8b\xc0" ++ // mov    r8,rax
        "\xe8\x00\x00\x00\x00"; // call   0x26
    try writeTestText(bytes, caller, consumer);
}

/// Sets R8D via R15D and optionally reads the temporary after the string call.
pub fn buildForwardedLengthCall(bytes: []u8, consumer: []const u8, reads_temporary: bool) !usize {
    _ = try buildPaddingCandidate(bytes, consumer, false);
    const caller =
        "H\x8d\x15\xf9\x0f\x00\x00" ++ // lea    rdx,[rip+0xff9]
        "A\xbf\x05\x00\x00\x00" ++ // mov    r15d,0x5
        "E\x8b\xc7" ++ // mov    r8d,r15d
        "\xe8\x06\x00\x00\x00"; // call   0x1b
    const test_temporary = "\x45\x85\xff"; // test r15d, r15d
    const spare =
        "\x90" ++ // nop
        "\x90" ++ // nop
        "\x90"; // nop
    const epilogue =
        "\x41\x5f" ++ // pop r15
        "\xc3"; // ret
    const restore = if (reads_temporary) test_temporary else spare;
    var body = (caller ++ spare ++ epilogue).*;
    @memcpy(body[caller.len..][0..restore.len], restore);
    try writeTestText(bytes, &body, consumer);
    return 640 + x86_decoder.RIP_LEA_SIZE + 2;
}

/// Points a regular explicit-length call at the interior of a longer literal.
pub fn buildSuffixLengthCall(bytes: []u8, consumer: []const u8) !void {
    const target = try buildPaddingCandidate(bytes, consumer, false);
    try setImageAlignments(bytes);
    @memcpy(bytes[512..][0..9], "Hi Hello\x00");
    const pointer_operand = target - 15;
    const displacement = std.mem.readInt(i32, bytes[pointer_operand..][0..4], .little);
    std.mem.writeInt(i32, bytes[pointer_operand..][0..4], displacement + 3, .little);
}

/// Writes a caller and its consumer into the fixture's code section.
fn writeTestText(bytes: []u8, caller: []const u8, consumer: []const u8) !void {
    const optional_offset = 64 + coff.pe_signature.len + @sizeOf(coff.Header);
    const text_offset = optional_offset + @sizeOf(OptionalHeader) + 6 *
        @sizeOf(coff.ImageDataDirectory) + @sizeOf(coff.SectionHeader);
    var text = try executable_layout.read(coff.SectionHeader, bytes, text_offset);
    text.virtual_size = @intCast(caller.len + consumer.len);
    text.size_of_raw_data = text.virtual_size;
    executable_layout.writeFixture(coff.SectionHeader, bytes, text_offset, text);
    @memcpy(bytes[text.pointer_to_raw_data..][0..caller.len], caller);
    @memcpy(bytes[text.pointer_to_raw_data + caller.len ..][0..consumer.len], consumer);
}

/// Adds one named runtime import in the spare section of the PE fixture.
pub fn addRuntimeImport(bytes: []u8, name: []const u8) !u32 {
    const optional_offset = 64 + coff.pe_signature.len + @sizeOf(coff.Header);
    const directory_offset = optional_offset + @sizeOf(OptionalHeader);
    const table_offset = directory_offset + 6 * @sizeOf(coff.ImageDataDirectory);
    const spare_offset = table_offset + 2 * @sizeOf(coff.SectionHeader);
    var section = try executable_layout.read(coff.SectionHeader, bytes, spare_offset);
    section.name = ".idata\x00\x00".*;
    section.pointer_to_raw_data = @intCast(bytes.len - 128);
    section.virtual_size = 128;
    section.size_of_raw_data = 128;
    executable_layout.writeFixture(coff.SectionHeader, bytes, spare_offset, section);

    // Write a descriptor and terminator, then the lookup table, IAT and names.
    const descriptor_size = 2 * @sizeOf(coff.ImportDirectoryEntry);
    const lookup = descriptor_size;
    const iat = lookup + 2 * @sizeOf(u64);
    const hint_name = iat + 2 * @sizeOf(u64);
    const dll_name = "VCRUNTIME140.dll";
    const name_offset = hint_name + @offsetOf(coff.ImportHintNameEntry, "name");
    const dll = try std.math.add(u32, name_offset, try std.math.add(u32, std.math.cast(u32, name.len) orelse
        return error.InvalidExecutable, 1));
    if (dll > section.size_of_raw_data or dll_name.len + 1 > section.size_of_raw_data - dll)
        return error.InvalidExecutable;
    const data = bytes[section.pointer_to_raw_data..][0..section.size_of_raw_data];
    @memset(data, 0);
    const rva = section.virtual_address;
    executable_layout.writeFixture(coff.ImageDataDirectory, bytes, directory_offset +
        spec.IMPORT_DIRECTORY_INDEX * @sizeOf(coff.ImageDataDirectory), .{
        .virtual_address = rva,
        .size = descriptor_size,
    });
    executable_layout.writeFixture(coff.ImportDirectoryEntry, data, 0, .{
        .import_lookup_table_rva = rva + lookup,
        .import_address_table_rva = rva + iat,
        .name_rva = rva + dll,
        .time_date_stamp = 0,
        .forwarder_chain = 0,
    });
    executable_layout.writeFixture(u64, data, lookup, rva + hint_name);
    executable_layout.writeFixture(u64, data, iat, rva + hint_name);
    @memcpy(data[name_offset..][0..name.len], name);
    @memcpy(data[dll..][0..dll_name.len], dll_name);
    return rva + iat;
}
