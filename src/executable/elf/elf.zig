//! ELF64 section lookup.

const std = @import("std");
const Dictionary = @import("../../dictionary/Dictionary.zig");
const assembled_strings = @import("../common/assembled_strings.zig");
const branch_index = @import("../common/branch_index.zig");
const executable_layout = @import("../common/executable_layout.zig");
const x86_constants = @import("../x86/x86_constants.zig");
const decoder = @import("../x86/x86_decoder.zig");
const encoder = @import("../x86/x86_encoder.zig");
const registers = @import("../x86/x86_registers.zig");
const Gpr = registers.Gpr;
const immediate_strings = @import("elf_immediate_strings.zig");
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

/// RIP-relative reference into an ELF string section with nearby register-length hints.
pub const CrossReference = struct {
    source_address: u64,
    source_file_offset: usize,
    code_bytes_remaining: usize = 0,
    instruction_length: u8,
    target_address: u64,
    offset_in_string: u64,
    previous_instruction_length: u8 = 0,
    preceding_r8d_distance: u8 = 0,
    preceding_edx_distance: u8 = 0,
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
    return findCrossReferencesBranchesAndStarts(
        allocator,
        bytes,
        string_address,
        string_size,
        branches,
        null,
    );
}

/// Collects string references, direct branches, and optionally `.text` instruction-start bits.
pub fn findCrossReferencesBranchesAndStarts(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    string_address: u64,
    string_size: u64,
    branches: ?*std.ArrayList(branch_index.DirectBranch),
    text_starts: ?*?std.DynamicBitSetUnmanaged,
) ![]CrossReference {
    const image = try readImage(bytes);
    var refs: std.ArrayList(CrossReference) = .empty;
    defer refs.deinit(allocator);
    const text_section = if (text_starts != null) try namedCodeSection(bytes, ".text") else null;
    var local_starts: ?std.DynamicBitSetUnmanaged = null;
    errdefer if (local_starts) |*starts| starts.deinit(allocator);

    const stride = @sizeOf(SectionHeader);
    for (0..image.sections.len / stride) |index| {
        const entry = try executable_layout.read(SectionHeader, image.sections, index * stride);
        if (!isCode(entry)) continue;
        const code = try codeBytes(bytes, entry);
        const record_starts = if (text_section) |text|
            entry.offset == text.offset and entry.size == text.size and local_starts == null
        else
            false;
        if (record_starts) {
            local_starts = try std.DynamicBitSetUnmanaged.initEmpty(allocator, code.len);
        }
        var offset: usize = 0;
        var previous_length: u8 = 0;
        var last_r8d_offset: ?usize = null;
        var last_edx_offset: ?usize = null;
        while (offset < code.len) {
            const address = entry.addr + offset;
            const instruction = decoder.scanAddresses(code[offset..], address) catch {
                previous_length = 0;
                last_r8d_offset = null;
                last_edx_offset = null;
                offset += 1;
                continue;
            };
            if (record_starts) local_starts.?.set(offset);
            defer {
                previous_length = instruction.length;
                if (instruction.length == 6 and
                    std.mem.startsWith(u8, code[offset..], encoder.movImm32Prefix(.r8)))
                {
                    last_r8d_offset = offset;
                } else if (last_r8d_offset) |r8d| {
                    if (offset + instruction.length - r8d > 32) last_r8d_offset = null;
                }
                if (instruction.length == 5 and code[offset] == x86_constants.MOV_EDX_IMM32_OPCODE) {
                    last_edx_offset = offset;
                } else if (last_edx_offset) |edx| {
                    if (offset + instruction.length - edx > 32) last_edx_offset = null;
                }
                offset += instruction.length;
            }
            if (branches) |edges| {
                if (instruction.branch_target) |target|
                    try edges.append(allocator, .{ .source = address, .target = target });
            }
            const target = instruction.rip_relative_address orelse continue;
            if (target < string_address or target - string_address >= string_size) continue;
            const r8d_distance: u8 = if (last_r8d_offset) |r8d|
                if (offset > r8d and offset - r8d <= 32) @intCast(offset - r8d) else 0
            else
                0;
            const edx_distance: u8 = if (last_edx_offset) |edx|
                if (offset > edx and offset - edx <= 32) @intCast(offset - edx) else 0
            else
                0;
            try refs.append(allocator, .{
                .source_address = address,
                .source_file_offset = @as(usize, @intCast(entry.offset)) + offset,
                .code_bytes_remaining = code.len - offset,
                .instruction_length = instruction.length,
                .previous_instruction_length = previous_length,
                .preceding_r8d_distance = r8d_distance,
                .preceding_edx_distance = edx_distance,
                .target_address = target,
                .offset_in_string = target - string_address,
            });
        }
    }
    const slice = try refs.toOwnedSlice(allocator);
    if (text_starts) |out| out.* = local_starts;
    return slice;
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
        start = 0;
        while (std.mem.indexOfPos(u8, code, start, x86_constants.MOV_QWORD_IMM32_OPCODE_PREFIX)) |offset| {
            start = offset + 1;
            const match = immediate_strings.matchSsoTail(
                code,
                offset,
                entry.addr,
                @intCast(entry.offset),
            ) orelse continue;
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
    try std.testing.expectEqualStrings("flying-loop", match.textSlice());
    try std.testing.expectEqual(@as(u64, 0x1015), match.code_address);
    for (match.fragmentSlice()) |fragment| {
        try std.testing.expectEqualSlices(
            u8,
            match.textSlice()[fragment.string_offset..][0..fragment.size],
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

/// Half-open `[begin, end)` virtual address bounds of an ELF function.
pub const FunctionBounds = struct {
    begin: u64,
    end: u64,
};

/// Resolves the `[begin, end)` virtual address bounds of an ELF function containing `address`.
pub fn functionBoundsAt(
    bytes: []const u8,
    address: u64,
    is_entry: bool,
) executable_layout.FormatError!?FunctionBounds {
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

    const eh_bounds = try ehFrameFunctionBounds(bytes, image, address);
    if (eh_bounds) |bounds| return bounds;
    if (!is_entry) return null;

    const section = (try codeSectionAt(bytes, address)) orelse return null;
    const code = try executable_layout.region(bytes, section.offset, section.size);
    const bounds = branch_index.scanForwardFunctionBounds(code, section.address, address);
    return .{ .begin = bounds.begin, .end = bounds.end };
}

/// Finds a named ELF section header.
fn namedSection(image: Image, target_name: []const u8) executable_layout.FormatError!?SectionHeader {
    const stride = @sizeOf(SectionHeader);
    for (0..image.sections.len / stride) |index| {
        const entry = try executable_layout.read(SectionHeader, image.sections, index * stride);
        if (entry.name == 0) continue;
        if (entry.name >= image.names.len) return error.InvalidExecutable;
        const name = std.mem.sliceTo(image.names[entry.name..], 0);
        if (std.mem.eql(u8, name, target_name)) return entry;
    }
    return null;
}

/// Adds a signed 32-bit offset to a base virtual address with overflow checking.
fn addSignedOffset(base: u64, delta: i32) ?u64 {
    if (delta >= 0) return std.math.add(u64, base, @intCast(delta)) catch null;
    const mag: u64 = @intCast(-@as(i64, delta));
    return std.math.sub(u64, base, mag) catch null;
}

/// Reads an unsigned LEB128 integer and advances `cursor`.
fn readUleb128(data: []const u8, cursor: *usize) ?u64 {
    var result: u64 = 0;
    var shift: u6 = 0;
    while (cursor.* < data.len) {
        const byte = data[cursor.*];
        cursor.* += 1;
        const payload = byte & 0x7f;
        if (shift == 63 and payload > 1) return null;
        result |= @as(u64, payload) << shift;
        if ((byte & 0x80) == 0) return result;
        if (shift >= 63) return null;
        shift += 7;
    }
    return null;
}

/// Skips an unsigned or signed LEB128 integer and advances `cursor`.
fn skipLeb128(data: []const u8, cursor: *usize) bool {
    while (cursor.* < data.len) {
        const byte = data[cursor.*];
        cursor.* += 1;
        if ((byte & 0x80) == 0) return true;
    }
    return false;
}

/// Returns the byte width of a DWARF EH pointer encoding's value format, or null if unsupported.
fn ehValueSize(encoding: u8) ?usize {
    return switch (encoding & 0x0f) {
        0x00, 0x04, 0x0c => 8,
        0x02, 0x0a => 2,
        0x03, 0x0b => 4,
        else => null,
    };
}

/// Decodes a DWARF EH pointer or size at `data[cursor.*..]` relative to `field_addr`.
fn readEhValue(data: []const u8, cursor: *usize, encoding: u8, field_addr: u64) ?u64 {
    if ((encoding & 0x80) != 0) return null;
    const size = ehValueSize(encoding) orelse return null;
    if (cursor.* + size > data.len) return null;
    const slice = data[cursor.*..][0..size];
    cursor.* += size;

    const is_signed = (encoding & 0x08) != 0;
    const app = encoding & 0x70;
    if (app == 0x00) {
        return switch (size) {
            2 => std.mem.readInt(u16, slice[0..2], .little),
            4 => std.mem.readInt(u32, slice[0..4], .little),
            8 => std.mem.readInt(u64, slice[0..8], .little),
            else => null,
        };
    }
    if (app == 0x10 and size == 4 and is_signed) {
        return addSignedOffset(field_addr, std.mem.readInt(i32, slice[0..4], .little));
    }
    if (app == 0x10 and size == 8 and is_signed) {
        const delta = std.mem.readInt(i64, slice[0..8], .little);
        if (delta >= 0) return std.math.add(u64, field_addr, @intCast(delta)) catch null;
        if (delta == std.math.minInt(i64)) return null;
        return std.math.sub(u64, field_addr, @intCast(-delta)) catch null;
    }
    return null;
}

/// Reads the FDE pointer encoding from a DWARF CIE record at `cie_offset` in `eh_frame`.
fn readCieFdeEncoding(eh_frame: []const u8, cie_offset: usize) ?u8 {
    if (cie_offset + 9 > eh_frame.len) return null;
    const cie_len = std.mem.readInt(u32, eh_frame[cie_offset..][0..4], .little);
    if (cie_len < 5 or cie_len == 0xffffffff) return null;
    const cie_end = std.math.add(usize, cie_offset + 4, cie_len) catch return null;
    if (cie_end > eh_frame.len) return null;
    const cie_id = std.mem.readInt(u32, eh_frame[cie_offset + 4 ..][0..4], .little);
    if (cie_id != 0) return null;

    var cursor: usize = cie_offset + 8;
    const version = eh_frame[cursor];
    cursor += 1;
    if (version != 1 and version != 3) return null;
    const aug_start = cursor;
    const aug_nul = std.mem.indexOfScalarPos(u8, eh_frame[0..cie_end], cursor, 0) orelse return null;
    const aug = eh_frame[aug_start..aug_nul];
    cursor = aug_nul + 1;

    if (!skipLeb128(eh_frame[0..cie_end], &cursor)) return null; // code_alignment_factor
    if (!skipLeb128(eh_frame[0..cie_end], &cursor)) return null; // data_alignment_factor
    if (version == 1) {
        if (cursor >= cie_end) return null;
        cursor += 1;
    } else if (!skipLeb128(eh_frame[0..cie_end], &cursor)) return null;

    if (aug.len == 0 or aug[0] != 'z') return 0x00;
    const aug_len = readUleb128(eh_frame[0..cie_end], &cursor) orelse return null;
    const aug_size = std.math.cast(usize, aug_len) orelse return null;
    const aug_end = std.math.add(usize, cursor, aug_size) catch return null;
    if (aug_end > cie_end) return null;
    for (aug[1..]) |ch| {
        switch (ch) {
            'L' => {
                if (cursor >= aug_end) return null;
                cursor += 1;
            },
            'P' => {
                if (cursor >= aug_end) return null;
                const pers_enc = eh_frame[cursor];
                cursor += 1;
                const pers_size = ehValueSize(pers_enc) orelse return null;
                if (cursor + pers_size > aug_end) return null;
                cursor += pers_size;
            },
            'R' => {
                if (cursor >= aug_end) return null;
                return eh_frame[cursor];
            },
            else => return null,
        }
    }
    return 0x00;
}

/// Resolves `[begin, end)` function bounds using `.eh_frame_hdr` and `.eh_frame` when present.
fn ehFrameFunctionBounds(
    bytes: []const u8,
    image: Image,
    address: u64,
) executable_layout.FormatError!?FunctionBounds {
    const hdr_sec = (try namedSection(image, ".eh_frame_hdr")) orelse return null;
    const frame_sec = (try namedSection(image, ".eh_frame")) orelse return null;
    const hdr = try executable_layout.region(bytes, hdr_sec.offset, hdr_sec.size);
    const frame = try executable_layout.region(bytes, frame_sec.offset, frame_sec.size);
    if (frame_sec.size > std.math.maxInt(u64) - frame_sec.addr) return error.InvalidExecutable;
    if (hdr.len < 4 or hdr[0] != 1) return null;

    const ptr_size = ehValueSize(hdr[1]) orelse return null;
    if (hdr[2] != 0x03 or hdr[3] != 0x3b) return null;
    const count_offset = 4 + ptr_size;
    const table_offset = count_offset + 4;
    if (table_offset > hdr.len) return null;

    const fde_count = std.mem.readInt(u32, hdr[count_offset..][0..4], .little);
    if (fde_count == 0) return null;
    const table_bytes = std.math.mul(usize, fde_count, 8) catch return null;
    if (table_offset + table_bytes > hdr.len) return null;
    const table = hdr[table_offset..][0..table_bytes];

    var low: usize = 0;
    var high: usize = fde_count;
    while (low < high) {
        const mid = low + (high - low) / 2;
        const func_rel = std.mem.readInt(i32, table[mid * 8 ..][0..4], .little);
        const func_addr = addSignedOffset(hdr_sec.addr, func_rel) orelse return null;
        if (func_addr <= address) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    if (low == 0) return null;

    const fde_rel = std.mem.readInt(i32, table[(low - 1) * 8 + 4 ..][0..4], .little);
    const fde_addr = addSignedOffset(hdr_sec.addr, fde_rel) orelse return null;
    if (fde_addr < frame_sec.addr or fde_addr - frame_sec.addr >= frame.len) return null;
    const fde_offset: usize = @intCast(fde_addr - frame_sec.addr);
    if (fde_offset + 8 > frame.len) return null;

    const fde_len = std.mem.readInt(u32, frame[fde_offset..][0..4], .little);
    if (fde_len < 4 or fde_len == 0xffffffff) return null;
    const fde_end = std.math.add(usize, fde_offset + 4, fde_len) catch return null;
    if (fde_end > frame.len) return null;

    const cie_back = std.mem.readInt(u32, frame[fde_offset + 4 ..][0..4], .little);
    if (cie_back == 0 or cie_back > fde_offset + 4) return null;
    const cie_offset = (fde_offset + 4) - cie_back;
    const fde_enc = readCieFdeEncoding(frame, cie_offset) orelse return null;

    var cursor: usize = fde_offset + 8;
    const begin = readEhValue(frame[0..fde_end], &cursor, fde_enc, fde_addr + 8) orelse return null;
    const range = readEhValue(frame[0..fde_end], &cursor, fde_enc & 0x0f, 0) orelse return null;
    if (range == 0) return null;
    const end = std.math.add(u64, begin, range) catch return null;
    if (address >= begin and address < end) return .{ .begin = begin, .end = end };
    return null;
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

/// Returns whether `address` falls within any `[begin, end)` range in `ranges`.
fn isInTargetRanges(ranges: []const FunctionBounds, address: u64) bool {
    for (ranges) |range| {
        if (address >= range.begin and address < range.end) return true;
    }
    return false;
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
    var target_ranges: std.ArrayList(FunctionBounds) = .empty;
    defer target_ranges.deinit(allocator);

    for (0..image.sections.len / stride) |index| {
        const entry = try executable_layout.read(SectionHeader, image.sections, index * stride);
        const flags = entry.flags.shf;
        if (entry.type == .PROGBITS and flags.ALLOC and (flags.EXECINSTR or !flags.WRITE) and entry.size > 0) {
            if (entry.size > std.math.maxInt(u64) - entry.addr) return error.InvalidExecutable;
            try target_ranges.append(allocator, .{ .begin = entry.addr, .end = entry.addr + entry.size });
        }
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
            if (target != 0 and isInTargetRanges(target_ranges.items, target)) {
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

    const bounds = (try functionBoundsAt(&bytes, 0x1018, false)).?;
    try std.testing.expectEqual(@as(u64, 0x1000), bounds.begin);
    try std.testing.expectEqual(@as(u64, 0x1030), bounds.end);
}

test "elf: functionBoundsAt resolves stripped function bounds from .eh_frame_hdr" {
    var bytes: [1024]u8 = @splat(0);
    const table_offset = @sizeOf(Header);
    const shstrtab_offset: u64 = 512;
    const hdr_offset: u64 = 640;
    const frame_offset: u64 = 768;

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

    const shstrtab = "\x00.shstrtab\x00.eh_frame_hdr\x00.eh_frame\x00";
    @memcpy(bytes[shstrtab_offset..][0..shstrtab.len], shstrtab);

    var sh_names = std.mem.zeroes(SectionHeader);
    sh_names.name = 1;
    sh_names.type = .STRTAB;
    sh_names.offset = shstrtab_offset;
    sh_names.size = shstrtab.len;
    executable_layout.writeFixture(SectionHeader, &bytes, table_offset + @sizeOf(SectionHeader), sh_names);

    // .eh_frame at 0x3000: CIE (20 bytes total) + FDE (16 bytes total) for [0x1000, 0x2500).
    // CIE: len=16, id=0, ver=1, aug="zR\0", code_align=1, data_align=-8(0x78), ret_reg=16, aug_len=1, fde_enc=0x1b.
    const cie = [_]u8{
        16,   0,    0,   0,
        0,    0,    0,   0,
        1,    'z',  'R', 0,
        1,    0x78, 16,  1,
        0x1b, 0,    0,   0,
    };
    @memcpy(bytes[frame_offset..][0..cie.len], &cie);
    // FDE at frame_offset + 20 (vaddr 0x3014): len=16, cie_back=24, init_loc = 0x1000 - 0x301c = -0x201c, range=0x1500.
    std.mem.writeInt(u32, bytes[frame_offset + 20 ..][0..4], 16, .little);
    std.mem.writeInt(u32, bytes[frame_offset + 24 ..][0..4], 24, .little);
    std.mem.writeInt(i32, bytes[frame_offset + 28 ..][0..4], @as(i32, 0x1000) - @as(i32, 0x301c), .little);
    std.mem.writeInt(u32, bytes[frame_offset + 32 ..][0..4], 0x1500, .little);

    var sh_frame = std.mem.zeroes(SectionHeader);
    sh_frame.name = 25;
    sh_frame.type = .PROGBITS;
    sh_frame.flags.shf.ALLOC = true;
    sh_frame.addr = 0x3000;
    sh_frame.offset = frame_offset;
    sh_frame.size = 40;
    executable_layout.writeFixture(SectionHeader, &bytes, table_offset + 2 * @sizeOf(SectionHeader), sh_frame);

    // .eh_frame_hdr at 0x2000: ver=1, eh_ptr_enc=0x1b, count_enc=0x03, table_enc=0x3b, count=1.
    bytes[hdr_offset..][0..4].* = .{ 1, 0x1b, 0x03, 0x3b };
    std.mem.writeInt(i32, bytes[hdr_offset + 4 ..][0..4], 0x3000 - 0x2004, .little);
    std.mem.writeInt(u32, bytes[hdr_offset + 8 ..][0..4], 1, .little);
    std.mem.writeInt(i32, bytes[hdr_offset + 12 ..][0..4], 0x1000 - 0x2000, .little);
    std.mem.writeInt(i32, bytes[hdr_offset + 16 ..][0..4], 0x3014 - 0x2000, .little);

    var sh_hdr = std.mem.zeroes(SectionHeader);
    sh_hdr.name = 11;
    sh_hdr.type = .PROGBITS;
    sh_hdr.flags.shf.ALLOC = true;
    sh_hdr.addr = 0x2000;
    sh_hdr.offset = hdr_offset;
    sh_hdr.size = 20;
    executable_layout.writeFixture(SectionHeader, &bytes, table_offset + 3 * @sizeOf(SectionHeader), sh_hdr);

    // Querying an address in the middle of the >4096-byte function returns its full [0x1000, 0x2500) bounds.
    const bounds = (try functionBoundsAt(&bytes, 0x2100, false)).?;
    try std.testing.expectEqual(@as(u64, 0x1000), bounds.begin);
    try std.testing.expectEqual(@as(u64, 0x2500), bounds.end);

    // A zR CIE declaring 0 augmentation bytes must be rejected rather than reading into CFI bytes.
    bytes[frame_offset + 15] = 0;
    try std.testing.expect((try ehFrameFunctionBounds(&bytes, try readImage(&bytes), 0x2100)) == null);

    // ULEB128 rejects a 10th byte with payload > 1 while accepting maxInt(u64).
    const max_u64_leb = [_]u8{ 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01 };
    const overflow_leb = [_]u8{ 0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02 };
    var leb_cursor: usize = 0;
    try std.testing.expectEqual(@as(?u64, std.math.maxInt(u64)), readUleb128(&max_u64_leb, &leb_cursor));
    leb_cursor = 0;
    try std.testing.expectEqual(@as(?u64, null), readUleb128(&overflow_leb, &leb_cursor));

    var eh_cursor: usize = 0;
    const sample_rel = [_]u8{ 0x10, 0x00, 0x00, 0x00 };
    try std.testing.expectEqual(@as(?u64, 0x2010), readEhValue(&sample_rel, &eh_cursor, 0x1b, 0x2000));
    eh_cursor = 0;
    try std.testing.expectEqual(@as(?u64, null), readEhValue(&sample_rel, &eh_cursor, 0x9b, 0x2000));
}

const MutateValue = enum {
    unknown,
    this_ptr,
    pos,
    len1,
    len2,
    old_len,
    sso_buf,
    pos_plus_len1,
    len2_minus_len1,
    len2_plus_old_len,
    old_len_minus_len1,
    new_len,
};

fn evalMutateAdd(lhs: MutateValue, rhs: MutateValue) MutateValue {
    if ((lhs == .pos and rhs == .len1) or (lhs == .len1 and rhs == .pos)) return .pos_plus_len1;
    if ((lhs == .len2 and rhs == .old_len) or (lhs == .old_len and rhs == .len2)) return .len2_plus_old_len;
    if ((lhs == .len2_minus_len1 and rhs == .old_len) or (lhs == .old_len and rhs == .len2_minus_len1)) return .new_len;
    if ((lhs == .old_len_minus_len1 and rhs == .len2) or (lhs == .len2 and rhs == .old_len_minus_len1)) return .new_len;
    return .unknown;
}

fn evalMutateSub(lhs: MutateValue, rhs: MutateValue) MutateValue {
    if (lhs == .len2 and rhs == .len1) return .len2_minus_len1;
    if (lhs == .old_len and rhs == .len1) return .old_len_minus_len1;
    if (lhs == .len2_plus_old_len and rhs == .len1) return .new_len;
    return .unknown;
}

/// Recognizes SysV `std::__cxx11::basic_string<char>::_M_mutate(pos, len1, s, len2)` prologues
/// by tracking `this`, `[this+0x8]`, `[this+0x10]`, `pos + len1`, and `old_len + len2 - len1`.
pub fn isMutatePrologue(code: []const u8, address: u64) bool {
    var regs: [17]MutateValue = @splat(.unknown);
    regs[Gpr.rdi.slot()] = .this_ptr;
    regs[Gpr.rsi.slot()] = .pos;
    regs[Gpr.rdx.slot()] = .len1;
    regs[Gpr.r8.slot()] = .len2;

    var saw_old_len = false;
    var saw_sso_buf = false;
    var saw_pos_plus_len1 = false;
    var saw_new_len = false;

    var offset: usize = 0;
    for (0..32) |_| {
        if (offset >= code.len) break;
        const step = decoder.decode(code[offset..], address + offset) catch break;
        if (step.flow != .next) break;
        const effects = step.effects;

        var next_tag: MutateValue = .unknown;
        const dst = effects.destination_register;
        if (dst != 0 and !effects.writes_memory) {
            if (effects.source_register != 0 and effects.source_size == 8 and effects.memory_base == 0) {
                next_tag = regs[effects.source_register];
            } else if (effects.base_address) |base| {
                if (base.displacement == 0) {
                    next_tag = regs[base.register];
                } else if (base.displacement == 0x10 and regs[base.register] == .this_ptr) {
                    next_tag = .sso_buf;
                    saw_sso_buf = true;
                }
            } else if (effects.source_memory) |mem| {
                if (mem.width == 8 and mem.displacement == 8 and regs[mem.base] == .this_ptr) {
                    next_tag = .old_len;
                    saw_old_len = true;
                }
            } else if (effects.alu) |alu| {
                const lhs = regs[dst];
                const rhs = regs[alu.source_register];
                next_tag = switch (alu.kind) {
                    .add => evalMutateAdd(lhs, rhs),
                    .sub => evalMutateSub(lhs, rhs),
                };
                if (next_tag == .pos_plus_len1) saw_pos_plus_len1 = true;
                if (next_tag == .new_len) saw_new_len = true;
            }
        }

        var written = effects.registers_written;
        while (written != 0) {
            const bit = @ctz(written);
            regs[bit + 1] = .unknown;
            written &= written - 1;
        }
        if (dst != 0 and next_tag != .unknown) {
            regs[dst] = next_tag;
        }

        if (saw_old_len and saw_sso_buf and saw_pos_plus_len1 and saw_new_len) return true;
        offset += step.length;
    }

    return saw_old_len and saw_sso_buf and saw_pos_plus_len1 and saw_new_len;
}

test "elf: isMutatePrologue recognizes standard and reordered SysV _M_mutate prologues" {
    const standard =
        x86_constants.ENDBR64 ++
        "\x41\x57\x41\x56\x4d\x89\xc6\x41\x55\x41\x54\x49\x89\xf4\x48\x01\xd6" ++
        "\x55\x4c\x89\xc5\x53\x48\x89\xfb\x48\x29\xd5\x4c\x8d\x6b\x10\x48\x83\xec\x28" ++
        "\x48\x8b\x47\x08\x48\x89\x74\x24\x18\x48\x89\xc7\x48\x01\xc5";
    try std.testing.expect(isMutatePrologue(standard, 0x1000));

    // Different registers, no endbr64, and alternative arithmetic order (old_len + len2 - len1).
    const variant =
        "\x53" ++ // push rbx
        "\x48\x89\xfb" ++ // mov rbx, rdi (this)
        "\x48\x8b\x43\x08" ++ // mov rax, [rbx+0x8] (old_len)
        "\x4c\x8d\x63\x10" ++ // lea r12, [rbx+0x10] (sso_buf)
        "\x48\x01\xd6" ++ // add rsi, rdx (pos + len1)
        "\x4c\x01\xc0" ++ // add rax, r8 (old_len + len2)
        "\x48\x29\xd0"; // sub rax, rdx (new_len)
    try std.testing.expect(isMutatePrologue(variant, 0x2000));

    // Missing SSO buffer address computation [this+0x10] must be rejected.
    const missing_sso =
        "\x48\x8b\x47\x08" ++ // mov rax, [rdi+0x8]
        "\x48\x01\xd6" ++ // add rsi, rdx
        "\x4c\x01\xc0" ++ // add rax, r8
        "\x48\x29\xd0"; // sub rax, rdx
    try std.testing.expect(!isMutatePrologue(missing_sso, 0x3000));

    // 32-bit add esi, edx must be rejected (Effects.alu requires 64-bit operands).
    const narrow_alu =
        "\x53" ++ // push rbx
        "\x48\x89\xfb" ++ // mov rbx, rdi (this)
        "\x48\x8b\x43\x08" ++ // mov rax, [rbx+0x8] (old_len)
        "\x4c\x8d\x63\x10" ++ // lea r12, [rbx+0x10] (sso_buf)
        "\x01\xd6" ++ // add esi, edx (32-bit pos + len1)
        "\x4c\x01\xc0" ++ // add rax, r8 (old_len + len2)
        "\x48\x29\xd0"; // sub rax, rdx (new_len)
    try std.testing.expect(!isMutatePrologue(narrow_alu, 0x4000));
}
