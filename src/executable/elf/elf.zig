//! ELF64 section lookup.

const x86_constants = @import("../x86/x86_constants.zig");
const branch_index = @import("../common/branch_index.zig");
const std = @import("std");
const executable_layout = @import("../common/executable_layout.zig");
const decoder = @import("../x86/x86_decoder.zig");
const encoder = @import("../x86/x86_encoder.zig");
const immediate_strings = @import("elf_immediate_strings.zig");
const assembled_strings = @import("../common/assembled_strings.zig");
const Dictionary = @import("../../dictionary/Dictionary.zig");
pub const addTranslationSections = @import("elf_translation_section.zig").addWithCode;

const spec = @import("elf_constants.zig");

const Header = std.elf.Elf64.Ehdr;
const SectionHeader = std.elf.Elf64.Shdr;

const Image = struct {
    sections: []const u8,
    names: []const u8,
    table_offset: u64,
};

/// Reads the section table for a supported ELF64 image.
fn readImage(bytes: []const u8) executable_layout.FormatError!Image {
    const header = try executable_layout.read(Header, bytes, 0);
    if (!std.mem.eql(u8, &header.ident.magic, std.elf.MAGIC)) return error.InvalidExecutable;
    if (header.ident.class != .@"64" or header.ident.data != .@"2LSB" or header.ident.version != spec.IDENT_VERSION or
        (header.type != .EXEC and header.type != .DYN) or header.machine != .X86_64)
        return error.UnsupportedExecutable;

    if (header.shnum == 0 or header.shstrndx >= header.shnum or header.shentsize != @sizeOf(SectionHeader))
        return error.UnsupportedExecutable;
    if (header.shoff < @sizeOf(Header)) return error.InvalidExecutable;
    const table = try executable_layout.region(bytes, header.shoff, @as(u64, header.shnum) * @sizeOf(SectionHeader));
    const names_header = try executable_layout.read(SectionHeader, table, @as(u64, header.shstrndx) *
        @sizeOf(SectionHeader));
    if (names_header.type != .STRTAB) return error.InvalidExecutable;
    const names = try executable_layout.region(bytes, names_header.offset, names_header.size);
    if (names.len != 0 and (names[0] != 0 or names[names.len - 1] != 0)) return error.InvalidExecutable;
    if (names.len == 0) {
        for (0..header.shnum) |index| {
            const entry = try executable_layout.read(SectionHeader, table, index * @sizeOf(SectionHeader));
            if (entry.name != 0) return error.InvalidExecutable;
        }
    }

    return .{ .sections = table, .names = names, .table_offset = header.shoff };
}

/// Finds the file-backed, allocated ELF string section.
pub fn stringSection(bytes: []const u8) executable_layout.FormatError!executable_layout.Section {
    const image = try readImage(bytes);
    const table = image.sections;
    const names = image.names;
    var found: ?executable_layout.Section = null;
    for (0..table.len / @sizeOf(SectionHeader)) |index| {
        const entry = try executable_layout.read(SectionHeader, table, @as(u64, index) * @sizeOf(SectionHeader));
        if (entry.name == 0) continue;
        if (entry.name >= names.len) return error.InvalidExecutable;
        const name = std.mem.sliceTo(names[entry.name..], 0);
        if (!std.mem.eql(u8, name, spec.STRING_SECTION_NAME)) continue;
        const flags = entry.flags.shf;
        if (found != null or entry.type != .PROGBITS or !flags.ALLOC or flags.WRITE or flags.EXECINSTR)
            return error.InvalidExecutable;
        const data = try executable_layout.region(bytes, entry.offset, entry.size);
        if (entry.size > std.math.maxInt(u64) - entry.addr) return error.InvalidExecutable;
        if (entry.offset < @sizeOf(Header) or
            (entry.offset < image.table_offset + table.len and image.table_offset < entry.offset + entry.size))
            return error.InvalidExecutable;
        found = .{ .offset = @intCast(entry.offset), .size = data.len, .address = entry.addr };
    }
    return found orelse error.MissingStringSection;
}

pub const CrossReference = struct {
    source_address: u64,
    source_file_offset: usize,
    code_bytes_remaining: usize = 0,
    instruction_length: u8,
    target_address: u64,
    offset_in_string: u64,
    previous_instruction_length: u8 = 0,
};

/// Finds RIP-relative candidates into a file-backed ELF string range.
/// The range excludes the terminator. A linear sweep does not establish control flow.
/// The caller owns the returned slice.
pub fn findCrossReferences(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    string_address: u64,
    string_size: u64,
) ![]CrossReference {
    return findCrossReferencesAndBranches(
        allocator,
        bytes,
        string_address,
        string_size,
        null,
    );
}

/// Collects string references and optionally records direct branches from the same sweep.
pub fn findCrossReferencesAndBranches(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    string_address: u64,
    string_size: u64,
    branches: ?*std.ArrayList(branch_index.DirectBranch),
) ![]CrossReference {
    const image = try readImage(bytes);
    var refs: std.ArrayList(CrossReference) = .empty;
    defer refs.deinit(allocator);

    const stride = @sizeOf(SectionHeader);
    for (0..image.sections.len / stride) |index| {
        const entry = try executable_layout.read(SectionHeader, image.sections, index * stride);
        if (!isCode(entry)) continue;
        const code = try codeBytes(bytes, entry);
        var offset: usize = 0;
        var previous_length: u8 = 0;
        while (offset < code.len) {
            const address = entry.addr + offset;
            const instruction = decoder.scanAddresses(code[offset..], address) catch {
                previous_length = 0;
                offset += 1;
                continue;
            };
            defer {
                previous_length = instruction.length;
                offset += instruction.length;
            }
            if (branches) |edges| {
                if (instruction.branch_target) |target|
                    try edges.append(allocator, .{ .source = address, .target = target });
            }
            const target = instruction.rip_relative_address orelse continue;
            if (target < string_address or target - string_address >= string_size) continue;
            try refs.append(allocator, .{
                .source_address = address,
                .source_file_offset = @as(usize, @intCast(entry.offset)) + offset,
                .code_bytes_remaining = code.len - offset,
                .instruction_length = instruction.length,
                .previous_instruction_length = previous_length,
                .target_address = target,
                .offset_in_string = target - string_address,
            });
        }
    }
    return refs.toOwnedSlice(allocator);
}

pub const ImmediateString = immediate_strings.Match;
pub const AssembledString = assembled_strings.Match;

/// Finds dictionary candidates assembled in code. The caller owns the returned slice.
pub fn findAssembledStrings(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    dictionary: *const Dictionary,
) ![]AssembledString {
    const image = try readImage(bytes);
    const data = try stringSection(bytes);
    var matches: std.ArrayList(AssembledString) = .empty;
    defer matches.deinit(allocator);

    const stride = @sizeOf(SectionHeader);
    for (0..image.sections.len / stride) |index| {
        const entry = try executable_layout.read(SectionHeader, image.sections, index * stride);
        if (!isCode(entry)) continue;
        try assembled_strings.scanCode(
            allocator,
            try codeBytes(
                bytes,
                entry,
            ),
            entry.addr,
            bytes[data.offset..][0..data.size],
            data.address,
            dictionary,
            &matches,
        );
    }
    return matches.toOwnedSlice(allocator);
}

/// Finds candidates for strings built with the recognized GCC stack-store sequence.
/// Fragment offsets are file offsets. The caller owns the returned slice.
pub fn findImmediateStrings(allocator: std.mem.Allocator, bytes: []const u8) ![]ImmediateString {
    const image = try readImage(bytes);
    var matches: std.ArrayList(ImmediateString) = .empty;
    defer matches.deinit(allocator);

    const stride = @sizeOf(SectionHeader);
    for (0..image.sections.len / stride) |index| {
        const entry = try executable_layout.read(SectionHeader, image.sections, index * stride);
        if (!isCode(entry)) continue;
        const code = try codeBytes(bytes, entry);
        var start: usize = 0;
        while (std.mem.indexOfPos(u8, code, start, x86_constants.MOV_ECX_IMM32_PREFIX)) |offset| {
            start = offset + 1;
            const match = immediate_strings.matchAt(code[offset..], entry.addr +
                offset, @as(usize, @intCast(entry.offset)) + offset) orelse continue;
            try matches.append(allocator, match);
        }
    }
    return matches.toOwnedSlice(allocator);
}

/// Checks whether the ELF section contains executable file-backed code.
fn isCode(section: SectionHeader) bool {
    return section.type == .PROGBITS and section.flags.shf.ALLOC and section.flags.shf.EXECINSTR;
}

/// Bounds-checks the code extent in both file and virtual address space.
fn codeBytes(bytes: []const u8, section: SectionHeader) executable_layout.FormatError![]const u8 {
    _ = std.math.add(u64, section.addr, section.size) catch return error.InvalidExecutable;
    return executable_layout.region(bytes, section.offset, section.size);
}

test "elf: finds references to the start and interior of a string" {
    const elf_fixture = @import("elf_fixture.zig");
    const allocator = std.testing.allocator;
    var bytes: [768]u8 = undefined;
    try elf_fixture.buildWithReferences(&bytes);
    const section = try stringSection(&bytes);
    const refs = try findCrossReferences(allocator, &bytes, section.address, section.size - 1);
    defer allocator.free(refs);
    try std.testing.expectEqualSlices(CrossReference, &.{
        .{
            .source_address = 0x1000,
            .source_file_offset = 544,
            .code_bytes_remaining = 154,
            .instruction_length = 7,
            .target_address = 0x2000,
            .offset_in_string = 0,
        },
        .{
            .source_address = 0x1007,
            .source_file_offset = 551,
            .code_bytes_remaining = 147,
            .instruction_length = 7,
            .target_address = 0x2003,
            .offset_in_string = 3,
            .previous_instruction_length = 7,
        },
    }, refs);
}

test "elf: reconstructs a stack string and reports its immediate fragments" {
    const elf_fixture = @import("elf_fixture.zig");
    const allocator = std.testing.allocator;
    var bytes: [768]u8 = undefined;
    try elf_fixture.buildWithReferences(&bytes);
    const matches = try findImmediateStrings(allocator, &bytes);
    defer allocator.free(matches);
    try std.testing.expectEqual(@as(usize, 1), matches.len);
    const match = matches[0];
    try std.testing.expectEqualStrings("flying-loop", &match.text);
    try std.testing.expectEqual(@as(u64, 0x1015), match.code_address);
    for (match.fragments) |fragment| {
        try std.testing.expectEqualSlices(
            u8,
            match.text[fragment.string_offset..][0..fragment.size],
            bytes[fragment.file_offset..][0..fragment.size],
        );
    }
    bytes[match.code_file_offset + match.code_size - 1] = 1;
    const damaged = try findImmediateStrings(allocator, &bytes);
    defer allocator.free(damaged);
    try std.testing.expectEqual(@as(usize, 0), damaged.len);
}

/// Returns the file-backed executable bytes starting at a virtual address.
pub fn codeAt(bytes: []const u8, address: u64) executable_layout.FormatError!?[]const u8 {
    const section = (try codeSectionAt(bytes, address)) orelse return null;
    const offset: usize = @intCast(address - section.address);
    return bytes[section.offset + offset ..][0 .. section.size - offset];
}

/// Maps an instruction address to the full file-backed executable section that contains it.
pub fn codeSectionAt(bytes: []const u8, address: u64) executable_layout.FormatError!?executable_layout.Section {
    const image = try readImage(bytes);
    const stride = @sizeOf(SectionHeader);
    for (0..image.sections.len / stride) |index| {
        const entry = try executable_layout.read(SectionHeader, image.sections, index * stride);
        if (!isCode(entry) or address < entry.addr or address - entry.addr >= entry.size) continue;
        const code = try codeBytes(bytes, entry);
        return .{ .offset = @intCast(entry.offset), .size = code.len, .address = entry.addr };
    }
    return null;
}

/// Resolves the `[begin, end)` virtual address bounds of an ELF function containing `address`.
pub fn functionBoundsAt(
    bytes: []const u8,
    address: u64,
) executable_layout.FormatError!?struct { begin: u64, end: u64 } {
    const image = try readImage(bytes);
    const stride = @sizeOf(SectionHeader);
    const Symbol = std.elf.Elf64.Sym;
    for (0..image.sections.len / stride) |index| {
        const entry = try executable_layout.read(SectionHeader, image.sections, index * stride);
        if ((entry.type != .SYMTAB and entry.type != .DYNSYM) or entry.entsize != @sizeOf(Symbol)) continue;
        const symbols = try executable_layout.region(bytes, entry.offset, entry.size);
        for (0..symbols.len / @sizeOf(Symbol)) |i| {
            const sym = try executable_layout.read(Symbol, symbols, i * @sizeOf(Symbol));
            if (sym.info.type != .FUNC or sym.size == 0) continue;
            const sym_end = std.math.add(u64, sym.value, sym.size) catch continue;
            if (address >= sym.value and address < sym_end) {
                return .{ .begin = sym.value, .end = sym_end };
            }
        }
    }

    const section = (try codeSectionAt(bytes, address)) orelse return null;
    const code = try executable_layout.region(bytes, section.offset, section.size);
    const start_offset: usize = @intCast(address - section.address);
    const limit = @min(code.len, start_offset + 4096);
    var cursor = start_offset;
    var max_target = address;
    while (cursor < limit) {
        if (cursor + 1 < limit and code[cursor] == 0 and code[cursor + 1] == 0) break;
        const insn = decoder.decode(code[cursor..limit], section.address + cursor) catch break;
        const insn_addr = section.address + cursor;
        cursor += insn.length;
        if (insn.flow == .conditional or insn.flow == .jump) {
            if (insn.branch_target) |target| {
                if (target > insn_addr and target < section.address + limit) {
                    max_target = @max(max_target, target);
                }
            }
        }
        const outside_jump = insn.flow == .jump and
            (insn.branch_target == null or
                insn.branch_target.? < address or
                insn.branch_target.? >= section.address + limit);
        if ((insn.flow == .ret or insn.flow == .stop or outside_jump) and insn_addr >= max_target) break;
    }
    const end_addr = section.address + cursor;
    return .{ .begin = address, .end = if (end_addr > address) end_addr else address + 1 };
}

/// Redirects a decoded RIP-relative LEA without changing its size or destination register.
pub fn redirectStringReference(bytes: []u8, reference: CrossReference, target_address: u64) !void {
    if (reference.instruction_length != x86_constants.RIP_LEA_SIZE) return error.UnsupportedStringReference;
    const mapped = (try codeAt(bytes, reference.source_address)) orelse return error.InvalidStringReference;
    try encoder.redirectRipLea(
        bytes,
        mapped,
        reference.source_address,
        reference.source_file_offset,
        reference.target_address,
        target_address,
    );
}

test "elf: redirects one confirmed LEA and rejects an out-of-range target before writing" {
    const elf_fixture = @import("elf_fixture.zig");
    var bytes: [768]u8 = undefined;
    try elf_fixture.buildWithReferences(&bytes);
    const ref: CrossReference = .{
        .source_address = 0x1000,
        .source_file_offset = 544,
        .instruction_length = 7,
        .target_address = 0x2000,
        .offset_in_string = 0,
    };
    const original = bytes;
    try std.testing.expectError(error.StringReferenceOutOfRange, redirectStringReference(&bytes, ref, 0x1_0000_0000));
    try std.testing.expectEqualSlices(u8, &original, &bytes);
    try redirectStringReference(&bytes, ref, 0x3000);
    const code = (try codeAt(&bytes, ref.source_address)).?;
    const decoded = try decoder.decode(code, ref.source_address);
    try std.testing.expectEqual(@as(?u64, 0x3000), decoded.rip_relative_address);
    try std.testing.expectEqualSlices(u8, original[0..547], bytes[0..547]);
    try std.testing.expectEqualSlices(u8, original[551..], bytes[551..]);
    try std.testing.expectError(error.InvalidStringReference, redirectStringReference(&bytes, ref, 0x4000));
}

/// Finds an allocated, executable file-backed section by name.
pub fn namedCodeSection(bytes: []const u8, name: []const u8) executable_layout.FormatError!?executable_layout.Section {
    const image = try readImage(bytes);
    const stride = @sizeOf(SectionHeader);
    for (0..image.sections.len / stride) |index| {
        const entry = try executable_layout.read(SectionHeader, image.sections, index * stride);
        if (!isCode(entry)) continue;
        if (entry.name == 0) continue;
        if (entry.name >= image.names.len) return error.InvalidExecutable;
        if (!std.mem.eql(u8, std.mem.sliceTo(image.names[entry.name..], 0), name)) continue;
        const code = try codeBytes(bytes, entry);
        return .{ .offset = @intCast(entry.offset), .size = code.len, .address = entry.addr };
    }
    return null;
}

/// Resolves a named dynamic import to the GOT slot used by its PLT entry.
pub fn findImportSlot(bytes: []const u8, name: []const u8) !?u64 {
    const image = try readImage(bytes);
    const stride = @sizeOf(SectionHeader);
    const Rela = std.elf.Elf64.Rela;
    const Symbol = std.elf.Elf64.Sym;
    for (0..image.sections.len / stride) |index| {
        const entry = try executable_layout.read(SectionHeader, image.sections, index * stride);
        if (entry.type != .RELA or entry.entsize != @sizeOf(Rela)) continue;
        const symbols = try executable_layout.read(SectionHeader, image.sections, @as(u64, entry.link) * stride);
        if (symbols.type != .DYNSYM or symbols.entsize != @sizeOf(Symbol)) continue;
        const names = try executable_layout.read(SectionHeader, image.sections, @as(u64, symbols.link) * stride);
        if (names.type != .STRTAB) continue;
        const symbol_data = try executable_layout.region(bytes, symbols.offset, symbols.size);
        const name_data = try executable_layout.region(bytes, names.offset, names.size);
        const relocations = try executable_layout.region(bytes, entry.offset, entry.size);
        for (0..relocations.len / @sizeOf(Rela)) |i| {
            const relocation = try executable_layout.read(Rela, relocations, i * @sizeOf(Rela));
            if (relocation.info.type != @backingInt(std.elf.R_X86_64.JUMP_SLOT)) continue;
            const symbol = try executable_layout.read(Symbol, symbol_data, @as(u64, relocation.info.sym) *
                @sizeOf(Symbol));
            if (symbol.name >= name_data.len) return error.InvalidExecutable;
            if (std.mem.eql(u8, std.mem.sliceTo(name_data[symbol.name..], 0), name)) return relocation.offset;
        }
    }
    return null;
}

/// Checks that a direct target is a PLT jump through the expected GOT slot.
pub fn isImportThunk(bytes: []const u8, address: u64, slot: u64) !bool {
    var code = (try codeAt(bytes, address)) orelse return false;
    const endbr = x86_constants.ENDBR64;
    const skip = if (std.mem.startsWith(u8, code, endbr)) endbr.len else 0;
    code = code[skip..];
    if (!std.mem.startsWith(u8, code, x86_constants.JMP_INDIRECT_RIP_PREFIX) and
        !std.mem.startsWith(u8, code, x86_constants.BND_PREFIX ++ x86_constants.JMP_INDIRECT_RIP_PREFIX)) return false;
    const jump = decoder.decode(code, address + skip) catch return false;
    return jump.flow == .jump and jump.rip_relative_address == slot;
}

/// Collects direct branches from ELF executable sections.
pub fn collectBranches(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    branches: *std.ArrayList(branch_index.DirectBranch),
) !void {
    const image = try readImage(bytes);
    const stride = @sizeOf(SectionHeader);
    for (0..image.sections.len / stride) |index| {
        const entry = try executable_layout.read(SectionHeader, image.sections, index * stride);
        if (!isCode(entry)) continue;
        const code = try codeBytes(bytes, entry);
        try branch_index.scan(allocator, branches, code, entry.addr);
    }
}

/// A 64-bit pointer slot in an ELF data section and its resolved target virtual address.
pub const DataPointer = struct {
    slot_address: u64,
    target: u64,

    /// Orders pointer slots by virtual address for binary search.
    fn lessThan(_: void, left: DataPointer, right: DataPointer) bool {
        return left.slot_address < right.slot_address;
    }
};

/// Maps a virtual address inside a non-executable allocated `PROGBITS` section to a file offset.
pub fn dataOffsetAt(bytes: []const u8, address: u64) executable_layout.FormatError!?usize {
    const image = try readImage(bytes);
    const stride = @sizeOf(SectionHeader);
    for (0..image.sections.len / stride) |index| {
        const entry = try executable_layout.read(SectionHeader, image.sections, index * stride);
        const flags = entry.flags.shf;
        if (entry.type != .PROGBITS or !flags.ALLOC or flags.EXECINSTR) continue;
        if (address < entry.addr or address - entry.addr >= entry.size) continue;
        const rel = address - entry.addr;
        const data = try executable_layout.region(bytes, entry.offset, entry.size);
        if (rel + @sizeOf(u64) > data.len) return null;
        return @intCast(entry.offset + rel);
    }
    return null;
}

/// Collects sorted 64-bit data pointers from ELF `R_X86_64_RELATIVE` relocations and non-executable data sections.
pub fn collectDataPointers(allocator: std.mem.Allocator, bytes: []const u8) ![]DataPointer {
    const image = try readImage(bytes);
    const stride = @sizeOf(SectionHeader);
    const Rela = std.elf.Elf64.Rela;
    var pointers: std.ArrayList(DataPointer) = .empty;
    errdefer pointers.deinit(allocator);
    var seen_slots: std.AutoHashMapUnmanaged(u64, void) = .empty;
    defer seen_slots.deinit(allocator);

    for (0..image.sections.len / stride) |index| {
        const entry = try executable_layout.read(SectionHeader, image.sections, index * stride);
        if (entry.type != .RELA or entry.entsize != @sizeOf(Rela)) continue;
        const relocations = try executable_layout.region(bytes, entry.offset, entry.size);
        for (0..relocations.len / @sizeOf(Rela)) |i| {
            const relocation = try executable_layout.read(Rela, relocations, i * @sizeOf(Rela));
            if (relocation.info.type != @backingInt(std.elf.R_X86_64.RELATIVE) or
                relocation.addend <= 0) continue;
            try pointers.append(allocator, .{
                .slot_address = relocation.offset,
                .target = @intCast(relocation.addend),
            });
            try seen_slots.put(allocator, relocation.offset, {});
        }
    }

    for (0..image.sections.len / stride) |index| {
        const entry = try executable_layout.read(SectionHeader, image.sections, index * stride);
        const flags = entry.flags.shf;
        if (entry.type != .PROGBITS or !flags.ALLOC or flags.EXECINSTR) continue;
        const data = try executable_layout.region(bytes, entry.offset, entry.size);
        if (entry.size > std.math.maxInt(u64) - entry.addr) return error.InvalidExecutable;
        var offset: usize = 0;
        while (offset + @sizeOf(u64) <= data.len) : (offset += @sizeOf(u64)) {
            const slot_address = entry.addr + offset;
            if (seen_slots.contains(slot_address)) continue;
            const target = std.mem.readInt(u64, data[offset..][0..@sizeOf(u64)], .little);
            if (target != 0) {
                try pointers.append(allocator, .{
                    .slot_address = slot_address,
                    .target = target,
                });
            }
        }
    }

    std.mem.sort(DataPointer, pointers.items, {}, DataPointer.lessThan);
    return pointers.toOwnedSlice(allocator);
}

test "elf: scans executable sections with an empty name table" {
    const fixture = @import("elf_fixture.zig");
    const allocator = std.testing.allocator;
    var bytes: [768]u8 = undefined;
    try fixture.buildWithReferences(&bytes);
    const header = try executable_layout.read(Header, &bytes, 0);
    const section_stride = @sizeOf(SectionHeader);
    for (0..header.shnum) |index| {
        const offset = header.shoff + index * section_stride;
        var entry = try executable_layout.read(SectionHeader, &bytes, offset);
        entry.name = 0;
        if (index == header.shstrndx) entry.size = 0;
        executable_layout.writeFixture(SectionHeader, &bytes, offset, entry);
    }
    // Put a direct jump at the start of the unnamed executable section.
    @memcpy(bytes[544..549], "\xe9\x00\x00\x00\x00");
    var branches: std.ArrayList(branch_index.DirectBranch) = .empty;
    defer branches.deinit(allocator);
    try collectBranches(allocator, &bytes, &branches);
    try std.testing.expectEqual(@as(u64, 0x1005), branches.items[0].target);
    try std.testing.expect((try namedCodeSection(&bytes, ".text")) == null);

    const offset = header.shoff + 3 * section_stride;
    var entry = try executable_layout.read(SectionHeader, &bytes, offset);
    entry.name = 1;
    executable_layout.writeFixture(SectionHeader, &bytes, offset, entry);
    try std.testing.expectError(error.InvalidExecutable, collectBranches(allocator, &bytes, &branches));
}

test "elf: functionBoundsAt uses FUNC symbols and skips overflowing extents" {
    const Symbol = std.elf.Elf64.Sym;
    var bytes: [1024]u8 = @splat(0);
    const table_offset = @sizeOf(Header);
    const shstrtab_offset: u64 = 512;
    const text_offset: u64 = 640;
    const symtab_offset: u64 = 768;

    var header = std.mem.zeroes(Header);
    header.ident.magic = std.elf.MAGIC.*;
    header.ident.class = .@"64";
    header.ident.data = .@"2LSB";
    header.ident.version = spec.IDENT_VERSION;
    header.type = .DYN;
    header.machine = .X86_64;
    header.shoff = table_offset;
    header.shentsize = @sizeOf(SectionHeader);
    header.shnum = 4;
    header.shstrndx = 1;
    executable_layout.writeFixture(Header, &bytes, 0, header);

    const shstrtab = "\x00.shstrtab\x00.text\x00.symtab\x00";
    @memcpy(bytes[shstrtab_offset..][0..shstrtab.len], shstrtab);

    var sh_names = std.mem.zeroes(SectionHeader);
    sh_names.name = 1;
    sh_names.type = .STRTAB;
    sh_names.offset = shstrtab_offset;
    sh_names.size = shstrtab.len;
    executable_layout.writeFixture(SectionHeader, &bytes, table_offset + @sizeOf(SectionHeader), sh_names);

    var sh_text = std.mem.zeroes(SectionHeader);
    sh_text.name = 11;
    sh_text.type = .PROGBITS;
    sh_text.flags.shf.ALLOC = true;
    sh_text.flags.shf.EXECINSTR = true;
    sh_text.addr = 0x1000;
    sh_text.offset = text_offset;
    sh_text.size = 64;
    executable_layout.writeFixture(SectionHeader, &bytes, table_offset + 2 * @sizeOf(SectionHeader), sh_text);

    // Symbol 0: overflowing extent (must be skipped safely); Symbol 1: valid FUNC [0x1000, 0x1030).
    var overflow_sym = std.mem.zeroes(Symbol);
    overflow_sym.info.type = .FUNC;
    overflow_sym.value = std.math.maxInt(u64) - 8;
    overflow_sym.size = 32;
    executable_layout.writeFixture(Symbol, &bytes, symtab_offset, overflow_sym);

    var valid_sym = std.mem.zeroes(Symbol);
    valid_sym.info.type = .FUNC;
    valid_sym.value = 0x1000;
    valid_sym.size = 0x30;
    executable_layout.writeFixture(Symbol, &bytes, symtab_offset + @sizeOf(Symbol), valid_sym);

    var sh_symtab = std.mem.zeroes(SectionHeader);
    sh_symtab.name = 17;
    sh_symtab.type = .SYMTAB;
    sh_symtab.offset = symtab_offset;
    sh_symtab.size = 2 * @sizeOf(Symbol);
    sh_symtab.entsize = @sizeOf(Symbol);
    executable_layout.writeFixture(SectionHeader, &bytes, table_offset + 3 * @sizeOf(SectionHeader), sh_symtab);

    const bounds = (try functionBoundsAt(&bytes, 0x1018)).?;
    try std.testing.expectEqual(@as(u64, 0x1000), bounds.begin);
    try std.testing.expectEqual(@as(u64, 0x1030), bounds.end);
}
