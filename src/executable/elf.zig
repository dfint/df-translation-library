//! ELF64 section lookup.

const x86_constants = @import("x86_constants.zig");
const std = @import("std");
const format = @import("format.zig");
const decoder = @import("x86_decoder.zig");
const immediate_strings = @import("elf_immediate_strings.zig");
const assembled_strings = @import("elf_assembled_strings.zig");
const Dictionary = @import("../Dictionary.zig");
pub const addTranslationSection = @import("elf_translation_section.zig").add;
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
fn readImage(bytes: []const u8) format.FormatError!Image {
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

    return .{ .sections = table, .names = names, .table_offset = header.shoff };
}

/// Finds the file-backed, allocated ELF string section.
pub fn stringSection(bytes: []const u8) format.FormatError!format.Section {
    const image = try readImage(bytes);
    const table = image.sections;
    const names = image.names;
    var found: ?format.Section = null;
    for (0..table.len / @sizeOf(SectionHeader)) |index| {
        const entry = try format.read(SectionHeader, table, @as(u64, index) * @sizeOf(SectionHeader));
        if (entry.name >= names.len) return error.InvalidExecutable;
        const name = std.mem.sliceTo(names[entry.name..], 0);
        if (!std.mem.eql(u8, name, spec.STRING_SECTION_NAME)) continue;
        const flags = entry.flags.shf;
        if (found != null or entry.type != .PROGBITS or !flags.ALLOC or flags.WRITE or flags.EXECINSTR)
            return error.InvalidExecutable;
        const data = try format.region(bytes, entry.offset, entry.size);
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
};

/// Finds RIP-relative candidates into a file-backed ELF string range.
/// The range excludes the terminator. A linear sweep does not establish control flow.
/// The caller owns the returned slice.
pub fn findCrossReferences(allocator: std.mem.Allocator, bytes: []const u8, string_address: u64, string_size: u64) ![]CrossReference {
    const image = try readImage(bytes);
    var refs: std.ArrayList(CrossReference) = .empty;
    defer refs.deinit(allocator);

    const stride = @sizeOf(SectionHeader);
    for (0..image.sections.len / stride) |index| {
        const entry = try format.read(SectionHeader, image.sections, index * stride);
        if (!isCode(entry)) continue;
        const code = try codeBytes(bytes, entry);
        var offset: usize = 0;
        while (offset < code.len) {
            const address = entry.addr + offset;
            const instruction = decoder.decode(code[offset..], address) catch {
                offset += 1;
                continue;
            };
            defer offset += instruction.length;
            const target = instruction.rip_relative_address orelse continue;
            if (target < string_address or target - string_address >= string_size) continue;
            try refs.append(allocator, .{
                .source_address = address,
                .source_file_offset = @as(usize, @intCast(entry.offset)) + offset,
                .code_bytes_remaining = code.len - offset,
                .instruction_length = instruction.length,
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
pub fn findAssembledStrings(allocator: std.mem.Allocator, bytes: []const u8, dictionary: *const Dictionary) ![]AssembledString {
    const image = try readImage(bytes);
    const data = try stringSection(bytes);
    var matches: std.ArrayList(AssembledString) = .empty;
    defer matches.deinit(allocator);

    const stride = @sizeOf(SectionHeader);
    for (0..image.sections.len / stride) |index| {
        const entry = try format.read(SectionHeader, image.sections, index * stride);
        if (!isCode(entry)) continue;
        try assembled_strings.scanCode(allocator, try codeBytes(bytes, entry), entry.addr, bytes[data.offset..][0..data.size], data.address, dictionary, &matches);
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
        const entry = try format.read(SectionHeader, image.sections, index * stride);
        if (!isCode(entry)) continue;
        const code = try codeBytes(bytes, entry);
        var start: usize = 0;
        while (std.mem.indexOfPos(u8, code, start, immediate_strings.prefix)) |offset| {
            start = offset + 1;
            const match = immediate_strings.matchAt(code[offset..], entry.addr + offset, @as(usize, @intCast(entry.offset)) + offset) orelse continue;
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
fn codeBytes(bytes: []const u8, section: SectionHeader) format.FormatError![]const u8 {
    _ = std.math.add(u64, section.addr, section.size) catch return error.InvalidExecutable;
    return format.region(bytes, section.offset, section.size);
}

test "elf: finds references to the start and interior of a string" {
    const allocator = std.testing.allocator;
    var bytes: [768]u8 = undefined;
    try @import("elf_fixture.zig").buildWithReferences(&bytes);
    const refs = try findCrossReferences(allocator, &bytes, 0x2000, 5);
    defer allocator.free(refs);
    try std.testing.expectEqualSlices(CrossReference, &.{
        .{ .source_address = 0x1000, .source_file_offset = 544, .code_bytes_remaining = 154, .instruction_length = 7, .target_address = 0x2000, .offset_in_string = 0 },
        .{ .source_address = 0x1007, .source_file_offset = 551, .code_bytes_remaining = 147, .instruction_length = 7, .target_address = 0x2003, .offset_in_string = 3 },
    }, refs);
}

test "elf: reconstructs a stack string and reports its immediate fragments" {
    const allocator = std.testing.allocator;
    var bytes: [768]u8 = undefined;
    try @import("elf_fixture.zig").buildWithReferences(&bytes);
    const matches = try findImmediateStrings(allocator, &bytes);
    defer allocator.free(matches);
    try std.testing.expectEqual(@as(usize, 1), matches.len);
    const match = matches[0];
    try std.testing.expectEqualStrings("flying-loop", &match.text);
    try std.testing.expectEqual(@as(u64, 0x1015), match.code_address);
    for (match.fragments) |fragment| {
        try std.testing.expectEqualSlices(u8, match.text[fragment.string_offset..][0..fragment.size], bytes[fragment.file_offset..][0..fragment.size]);
    }
    bytes[match.code_file_offset + match.code_size - 1] = 1;
    const damaged = try findImmediateStrings(allocator, &bytes);
    defer allocator.free(damaged);
    try std.testing.expectEqual(@as(usize, 0), damaged.len);
}

/// Returns the file-backed executable bytes starting at a virtual address.
pub fn codeAt(bytes: []const u8, address: u64) format.FormatError!?[]const u8 {
    const image = try readImage(bytes);
    const stride = @sizeOf(SectionHeader);
    for (0..image.sections.len / stride) |index| {
        const entry = try format.read(SectionHeader, image.sections, index * stride);
        if (!isCode(entry) or address < entry.addr or address - entry.addr >= entry.size) continue;
        return (try codeBytes(bytes, entry))[@intCast(address - entry.addr)..];
    }
    return null;
}

/// Redirects a decoded RIP-relative LEA without changing its size or destination register.
pub fn redirectStringReference(bytes: []u8, reference: CrossReference, target_address: u64) !void {
    if (reference.instruction_length != decoder.RIP_LEA_SIZE) return error.UnsupportedStringReference;
    const mapped = (try codeAt(bytes, reference.source_address)) orelse return error.InvalidStringReference;
    try decoder.redirectRipLea(bytes, mapped, reference.source_address, reference.source_file_offset, reference.target_address, target_address);
}

test "elf: redirects one confirmed LEA and rejects an out-of-range target before writing" {
    var bytes: [768]u8 = undefined;
    try @import("elf_fixture.zig").buildWithReferences(&bytes);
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
pub fn namedCodeSection(bytes: []const u8, name: []const u8) format.FormatError!?format.Section {
    const image = try readImage(bytes);
    const stride = @sizeOf(SectionHeader);
    for (0..image.sections.len / stride) |index| {
        const entry = try format.read(SectionHeader, image.sections, index * stride);
        if (!isCode(entry)) continue;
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
        const entry = try format.read(SectionHeader, image.sections, index * stride);
        if (entry.type != .RELA or entry.entsize != @sizeOf(Rela)) continue;
        const symbols = try format.read(SectionHeader, image.sections, @as(u64, entry.link) * stride);
        if (symbols.type != .DYNSYM or symbols.entsize != @sizeOf(Symbol)) continue;
        const names = try format.read(SectionHeader, image.sections, @as(u64, symbols.link) * stride);
        if (names.type != .STRTAB) continue;
        const symbol_data = try format.region(bytes, symbols.offset, symbols.size);
        const name_data = try format.region(bytes, names.offset, names.size);
        const relocations = try format.region(bytes, entry.offset, entry.size);
        for (0..relocations.len / @sizeOf(Rela)) |i| {
            const relocation = try format.read(Rela, relocations, i * @sizeOf(Rela));
            if (relocation.info.type != @backingInt(std.elf.R_X86_64.JUMP_SLOT)) continue;
            const symbol = try format.read(Symbol, symbol_data, @as(u64, relocation.info.sym) * @sizeOf(Symbol));
            if (symbol.name >= name_data.len) return error.InvalidExecutable;
            if (std.mem.eql(u8, std.mem.sliceTo(name_data[symbol.name..], 0), name)) return relocation.offset;
        }
    }
    return null;
}

const BND_PREFIX = "\xf2";

/// Checks that a direct target is a PLT jump through the expected GOT slot.
pub fn isImportThunk(bytes: []const u8, address: u64, slot: u64) !bool {
    var code = (try codeAt(bytes, address)) orelse return false;
    const endbr = x86_constants.ENDBR64;
    const skip = if (std.mem.startsWith(u8, code, endbr)) endbr.len else 0;
    code = code[skip..];
    if (!std.mem.startsWith(u8, code, x86_constants.JMP_INDIRECT_RIP_PREFIX) and !std.mem.startsWith(u8, code, BND_PREFIX ++ x86_constants.JMP_INDIRECT_RIP_PREFIX)) return false;
    const jump = decoder.decode(code, address + skip) catch return false;
    return jump.flow == .jump and jump.rip_relative_address == slot;
}

const DirectBranch = struct {
    source: u64,
    target: u64,

    /// Orders direct branches by destination for range and exact lookups.
    fn lessThan(_: void, lhs: DirectBranch, rhs: DirectBranch) bool {
        return lhs.target < rhs.target;
    }

    /// Compares a search destination against an indexed branch.
    fn targetOrder(target: u64, branch: DirectBranch) std.math.Order {
        return std.math.order(target, branch.target);
    }
};

pub const BranchIndex = struct {
    branches: ?[]DirectBranch = null,

    /// Releases the lazily constructed branch index.
    pub fn deinit(self: BranchIndex, allocator: std.mem.Allocator) void {
        if (self.branches) |branches| allocator.free(branches);
    }

    /// Decodes the original executable sections once and sorts direct branches.
    fn get(self: *BranchIndex, allocator: std.mem.Allocator, bytes: []const u8) ![]const DirectBranch {
        if (self.branches) |branches| return branches;
        var branches: std.ArrayList(DirectBranch) = .empty;
        defer branches.deinit(allocator);
        const image = try readImage(bytes);
        const stride = @sizeOf(SectionHeader);
        for (0..image.sections.len / stride) |index| {
            const entry = try format.read(SectionHeader, image.sections, index * stride);
            if (!isCode(entry)) continue;
            const code = try codeBytes(bytes, entry);
            var offset: usize = 0;
            while (offset < code.len) {
                const source = entry.addr + offset;
                const instruction = decoder.decode(code[offset..], source) catch {
                    offset += 1;
                    continue;
                };
                offset += instruction.length;
                if (instruction.branch_target) |target| try branches.append(allocator, .{ .source = source, .target = target });
            }
        }
        std.mem.sort(DirectBranch, branches.items, {}, DirectBranch.lessThan);
        self.branches = try branches.toOwnedSlice(allocator);
        return self.branches.?;
    }

    /// Marks inline patches with conflicting direct entries.
    pub fn markInlineBranchEntries(self: *BranchIndex, allocator: std.mem.Allocator, bytes: []const u8, comptime Candidate: type, candidates: []Candidate) !void {
        if (candidates.len == 0) return;
        const branches = try self.get(allocator, bytes);
        for (candidates) |*candidate| {
            if (@hasDecl(Candidate, "blocksBranch")) {
                for (branches) |branch| {
                    if (candidate.blocksBranch(branch.source, branch.target)) {
                        candidate.blocked = true;
                        break;
                    }
                }
            } else {
                const first = std.sort.upperBound(DirectBranch, branches, candidate.block, DirectBranch.targetOrder);
                candidate.blocked = candidate.blocked or
                    (first < branches.len and branches[first].target < candidate.address + candidate.span);
            }
        }
    }

    /// Checks whether a branch enters a traced region from outside or lands mid-instruction.
    pub fn hasExternalBranchEntry(self: *BranchIndex, allocator: std.mem.Allocator, bytes: []const u8, region: *const std.AutoHashMap(u64, bool)) !bool {
        const branches = try self.get(allocator, bytes);
        var keys = region.iterator();
        while (keys.next()) |entry| {
            const target = entry.key_ptr.*;
            const first = std.sort.lowerBound(DirectBranch, branches, target, DirectBranch.targetOrder);
            for (branches[first..]) |branch| {
                if (branch.target != target) break;
                if (!entry.value_ptr.* or !region.contains(branch.source)) return true;
            }
        }
        return false;
    }
};

test "elf: branch index checks all sources at the same destination" {
    const allocator = std.testing.allocator;
    var edges = [_]DirectBranch{
        .{ .source = 10, .target = 20 },
        .{ .source = 30, .target = 20 },
    };
    var branches: BranchIndex = .{ .branches = &edges };
    var region = std.AutoHashMap(u64, bool).init(allocator);
    defer region.deinit();
    try region.put(10, true);
    try region.put(20, true);
    try std.testing.expect(try branches.hasExternalBranchEntry(allocator, "", &region));
    try region.put(30, true);
    try std.testing.expect(!try branches.hasExternalBranchEntry(allocator, "", &region));
    try region.put(20, false);
    try std.testing.expect(try branches.hasExternalBranchEntry(allocator, "", &region));
}
