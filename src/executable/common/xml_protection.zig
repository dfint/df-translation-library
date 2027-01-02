//! Detects XML tags and XML-export-only string literals so they are excluded from extraction and patching.

const std = @import("std");
const pe = @import("../pe/pe.zig");
const pe_fixture = @import("../pe/pe_fixture.zig");
const code_ranges = @import("code_ranges.zig");
const executable_layout = @import("executable_layout.zig");
const padding_patch = @import("padding_patch.zig");

/// Holds detected XML-export function ranges and protected string addresses.
pub const Protected = struct {
    addresses: std.AutoHashMapUnmanaged(u64, void) = .empty,
    unresolved_sources: std.AutoHashMapUnmanaged(u64, void) = .empty,
    sorted_addresses: []u64 = &.{},
    code_ranges: []code_ranges.CodeRange = &.{},

    /// Releases allocated address map, sorted address slice, and code-range memory.
    pub fn deinit(self: *Protected, allocator: std.mem.Allocator) void {
        if (self.sorted_addresses.len != 0) allocator.free(self.sorted_addresses);
        if (self.code_ranges.len != 0) allocator.free(self.code_ranges);
        self.unresolved_sources.deinit(allocator);
        self.addresses.deinit(allocator);
    }

    /// Returns whether `address` is an XML tag or a literal referenced by XML-export code.
    pub fn isProtectedAddress(self: *const Protected, address: ?u64) bool {
        const addr = address orelse return false;
        return self.addresses.contains(addr);
    }

    /// Returns whether any protected XML target falls within `[start, start + length)`.
    pub fn hasProtectedAddressInSpan(self: *const Protected, start: u64, length: usize) bool {
        if (length == 0) return false;
        if (self.sorted_addresses.len == 0) return self.isProtectedAddress(start);
        return code_ranges.hasAddressInSortedSpan(self.sorted_addresses, start, length);
    }

    /// Returns whether `source` falls within a detected XML-export function range or anchor instruction.
    pub fn isXmlCode(self: *const Protected, source: u64) bool {
        return code_ranges.isAddressInCodeRanges(self.code_ranges, &self.unresolved_sources, source);
    }
};

/// Returns whether `byte` can start an XML element identifier (`[A-Za-z_]`).
fn isXmlIdentifierStart(byte: u8) bool {
    return std.ascii.isAlphabetic(byte) or byte == '_';
}

/// Returns whether `byte` can continue an XML element identifier (`[A-Za-z0-9_]`).
fn isXmlIdentifierChar(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or byte == '_';
}

/// Returns whether `name` is a non-empty `[A-Za-z_][A-Za-z0-9_]*` identifier.
fn isValidXmlIdentifier(name: []const u8) bool {
    if (name.len == 0 or !isXmlIdentifierStart(name[0])) return false;
    for (name[1..]) |byte| {
        if (!isXmlIdentifierChar(byte)) return false;
    }
    return true;
}

const XML_PLACEHOLDER_EXCLUSIONS = [_][]const u8{
    "<pro_obj>",
    "<pro_pos>",
    "<pro_sub>",
};

/// Returns whether `text` is an XML opening/closing/self-closing tag or matching `<tag>...</tag>` pair.
pub fn isXmlTag(text: []const u8) bool {
    if (text.len < 3 or text[0] != '<' or text[text.len - 1] != '>') return false;
    for (XML_PLACEHOLDER_EXCLUSIONS) |excluded| {
        if (std.mem.eql(u8, text, excluded)) return false;
    }
    if (text.len >= 4 and text[1] == '/') {
        return isValidXmlIdentifier(text[2 .. text.len - 1]);
    }
    if (text.len >= 4 and text[text.len - 2] == '/') {
        return isValidXmlIdentifier(text[1 .. text.len - 2]);
    }
    if (isValidXmlIdentifier(text[1 .. text.len - 1])) return true;

    const open_end = std.mem.findScalar(u8, text, '>') orelse return false;
    if (open_end <= 1) return false;
    const tag_name = text[1..open_end];
    if (!isValidXmlIdentifier(tag_name)) return false;

    const min_len = open_end + 1 + 3 + tag_name.len;
    if (text.len < min_len) return false;
    const close_prefix_start = text.len - 3 - tag_name.len;
    const close_name_start = close_prefix_start + 2;
    return std.mem.eql(u8, text[close_prefix_start..close_name_start], "</") and std.mem.eql(
        u8,
        text[close_name_start .. text.len - 1],
        tag_name,
    );
}

/// Returns whether `text` is an XML processing declaration (`<?xml ...?>`).
pub fn isXmlDeclaration(text: []const u8) bool {
    return std.mem.startsWith(u8, text, "<?xml") and std.mem.endsWith(u8, text, "?>");
}

/// Returns whether `text` is explicitly an XML tag or XML declaration.
pub fn isExplicitXml(text: []const u8) bool {
    return isXmlTag(text) or isXmlDeclaration(text);
}

/// Reads a NUL-terminated C string at `address` inside `section`, or `null` if out of bounds.
fn readCStringAtAddress(
    executable: []const u8,
    section: executable_layout.Section,
    address: u64,
) ?[]const u8 {
    if (address < section.address) return null;
    const rel = address - section.address;
    if (rel >= section.size) return null;
    const file_start = section.offset + @as(usize, @intCast(rel));
    const section_end = section.offset + section.size;
    if (file_start >= executable.len or section_end > executable.len) return null;
    const slice = executable[file_start..section_end];
    const nul = std.mem.findScalar(u8, slice, 0) orelse return null;
    return slice[0..nul];
}

/// Scans RIP-relative references for XML tags, identifies enclosing XML-export functions,
/// and marks all string literals referenced inside those functions as XML-protected.
pub fn findProtected(
    allocator: std.mem.Allocator,
    executable: []const u8,
    section: executable_layout.Section,
    is_elf: bool,
    refs: []const padding_patch.Reference,
) !Protected {
    var result = Protected{};
    errdefer result.deinit(allocator);

    var ranges: std.ArrayList(code_ranges.CodeRange) = .empty;
    defer ranges.deinit(allocator);
    var seen_sources: std.AutoHashMapUnmanaged(u64, void) = .empty;
    defer seen_sources.deinit(allocator);

    for (refs) |ref| {
        if (ref.kind != .rip_relative) continue;
        const text = readCStringAtAddress(executable, section, ref.target) orelse continue;
        if (!isExplicitXml(text)) continue;

        try result.addresses.put(allocator, ref.target, {});
        const gop = try seen_sources.getOrPut(allocator, ref.source);
        if (!gop.found_existing) {
            try code_ranges.appendCodeRangeForAddress(
                allocator,
                executable,
                ref.source,
                is_elf,
                false,
                &ranges,
                &result.unresolved_sources,
            );
        }
    }

    result.code_ranges = try code_ranges.mergeCodeRanges(allocator, ranges.items);

    if (result.code_ranges.len != 0 or result.unresolved_sources.count() != 0) {
        for (refs) |ref| {
            if (ref.kind != .rip_relative) continue;
            if (!result.isXmlCode(ref.source)) continue;
            if (ref.target < section.address or ref.target - section.address >= section.size) continue;
            try result.addresses.put(allocator, ref.target, {});
        }
    }

    const count = result.addresses.count();
    if (count != 0) {
        const sorted = try allocator.alloc(u64, count);
        var index: usize = 0;
        var it = result.addresses.keyIterator();
        while (it.next()) |addr| {
            sorted[index] = addr.*;
            index += 1;
        }
        std.mem.sort(u64, sorted, {}, std.sort.asc(u64));
        result.sorted_addresses = sorted;
    }

    return result;
}

test "xml_protection: isXmlTag matches XML tags and rejects non-XML UI or Lua strings" {
    try std.testing.expect(isXmlTag("<structure>"));
    try std.testing.expect(isXmlTag("</local_id>"));
    try std.testing.expect(isXmlTag("<took_items/>"));
    try std.testing.expect(isXmlTag("<type>counting house</type>"));
    try std.testing.expect(isXmlTag("<a/>"));
    try std.testing.expect(isXmlDeclaration("<?xml version=\"1.0\" encoding='CP437'?>"));

    try std.testing.expect(!isXmlTag("Overshares    <->     Private"));
    try std.testing.expect(!isXmlTag("Inattentive <-> Perfectionist"));
    try std.testing.expect(!isXmlTag("<->"));
    try std.testing.expect(!isXmlTag("vector<bool> too long"));
    try std.testing.expect(!isXmlTag("<goto %s> at line %d jumps into the scope of local '%s'"));
    try std.testing.expect(!isXmlTag("<name> or '...' expected"));
    try std.testing.expect(!isXmlTag("</tag/>"));
    try std.testing.expect(!isXmlTag("<123>"));
    try std.testing.expect(!isXmlTag("<>"));
    try std.testing.expect(!isXmlTag("<open>text</other>"));
    try std.testing.expect(!isXmlTag("<pro_pos>"));
    try std.testing.expect(!isXmlTag("<pro_obj>"));
    try std.testing.expect(!isXmlTag("<pro_sub>"));
}

test "xml_protection: findProtected marks XML-only strings and preserves pooled non-XML strings" {
    const allocator = std.testing.allocator;
    const coff = std.coff;
    const OptionalHeader = coff.OptionalHeader.@"PE32+";
    const pe_offset: usize = 64;
    const coff_offset: usize = pe_offset + coff.pe_signature.len;
    const optional_offset: usize = coff_offset + @sizeOf(coff.Header);
    const directory_offset: usize = optional_offset + @sizeOf(OptionalHeader);
    const section_table_offset: usize = directory_offset + 6 * @sizeOf(coff.ImageDataDirectory);
    const rdata_offset: u32 = 512;
    const text_offset: u32 = 768;
    const pdata_offset: u32 = 1024;
    const text_rva: u32 = 0x1000;
    const rdata_rva: u32 = 0x2000;
    const pdata_rva: u32 = 0x3000;

    var rdata_bytes = std.mem.zeroes([0x40]u8);
    @memcpy(rdata_bytes[0x00 .. 0x00 + "<structure>".len], "<structure>");
    @memcpy(rdata_bytes[0x10 .. 0x10 + "xml_only_text".len], "xml_only_text");
    @memcpy(rdata_bytes[0x20 .. 0x20 + "Autumn".len], "Autumn");
    @memcpy(rdata_bytes[0x30 .. 0x30 + "ui_only".len], "ui_only");

    var bytes: [1536]u8 = @splat(0);
    pe_fixture.build(&bytes, rdata_offset, &rdata_bytes);

    var header = try executable_layout.read(coff.Header, &bytes, coff_offset);
    header.number_of_sections = 3;
    header.size_of_optional_header = @sizeOf(OptionalHeader) + 6 * @sizeOf(coff.ImageDataDirectory);
    executable_layout.writeFixture(coff.Header, &bytes, coff_offset, header);

    var optional = try executable_layout.read(OptionalHeader, &bytes, optional_offset);
    optional.size_of_headers = rdata_offset;
    optional.number_of_rva_and_sizes = 6;
    executable_layout.writeFixture(OptionalHeader, &bytes, optional_offset, optional);

    executable_layout.writeFixture(
        coff.ImageDataDirectory,
        &bytes,
        directory_offset + 3 * @sizeOf(coff.ImageDataDirectory),
        .{ .virtual_address = pdata_rva, .size = 24 },
    );

    var rdata_header = try executable_layout.read(
        coff.SectionHeader,
        &bytes,
        optional_offset + @sizeOf(OptionalHeader),
    );
    rdata_header.virtual_address = rdata_rva;
    executable_layout.writeFixture(coff.SectionHeader, &bytes, section_table_offset, rdata_header);

    var text_bytes: [0x40]u8 = undefined;
    @memset(&text_bytes, 0xCC);
    const lea_0 = @as(i32, @intCast(rdata_rva + 0x00)) - @as(i32, @intCast(text_rva + 0x00 + 7));
    const lea_1 = @as(i32, @intCast(rdata_rva + 0x10)) - @as(i32, @intCast(text_rva + 0x07 + 7));
    const lea_2 = @as(i32, @intCast(rdata_rva + 0x20)) - @as(i32, @intCast(text_rva + 0x0E + 7));
    const lea_3 = @as(i32, @intCast(rdata_rva + 0x20)) - @as(i32, @intCast(text_rva + 0x20 + 7));
    const lea_4 = @as(i32, @intCast(rdata_rva + 0x30)) - @as(i32, @intCast(text_rva + 0x27 + 7));

    text_bytes[0x00..0x03].* = .{ 0x48, 0x8D, 0x0D };
    std.mem.writeInt(i32, text_bytes[0x03..0x07], lea_0, .little);
    text_bytes[0x07..0x0A].* = .{ 0x48, 0x8D, 0x15 };
    std.mem.writeInt(i32, text_bytes[0x0A..0x0E], lea_1, .little);
    text_bytes[0x0E..0x11].* = .{ 0x4C, 0x8D, 0x05 };
    std.mem.writeInt(i32, text_bytes[0x11..0x15], lea_2, .little);

    text_bytes[0x20..0x23].* = .{ 0x48, 0x8D, 0x0D };
    std.mem.writeInt(i32, text_bytes[0x23..0x27], lea_3, .little);
    text_bytes[0x27..0x2A].* = .{ 0x48, 0x8D, 0x15 };
    std.mem.writeInt(i32, text_bytes[0x2A..0x2E], lea_4, .little);

    var text_header = std.mem.zeroes(coff.SectionHeader);
    text_header.name = ".text\x00\x00\x00".*;
    text_header.virtual_size = text_bytes.len;
    text_header.virtual_address = text_rva;
    text_header.size_of_raw_data = text_bytes.len;
    text_header.pointer_to_raw_data = text_offset;
    text_header.flags.CNT_CODE = true;
    text_header.flags.MEM_EXECUTE = true;
    text_header.flags.MEM_READ = true;
    executable_layout.writeFixture(
        coff.SectionHeader,
        &bytes,
        section_table_offset + @sizeOf(coff.SectionHeader),
        text_header,
    );
    @memcpy(bytes[text_offset..][0..text_bytes.len], &text_bytes);

    var pdata_bytes = std.mem.zeroes([24]u8);
    std.mem.writeInt(u32, pdata_bytes[0..4], text_rva + 0x00, .little);
    std.mem.writeInt(u32, pdata_bytes[4..8], text_rva + 0x20, .little);
    std.mem.writeInt(u32, pdata_bytes[12..16], text_rva + 0x20, .little);
    std.mem.writeInt(u32, pdata_bytes[16..20], text_rva + 0x40, .little);

    var pdata_header = std.mem.zeroes(coff.SectionHeader);
    pdata_header.name = ".pdata\x00\x00".*;
    pdata_header.virtual_size = pdata_bytes.len;
    pdata_header.virtual_address = pdata_rva;
    pdata_header.size_of_raw_data = pdata_bytes.len;
    pdata_header.pointer_to_raw_data = pdata_offset;
    pdata_header.flags.CNT_INITIALIZED_DATA = true;
    pdata_header.flags.MEM_READ = true;
    executable_layout.writeFixture(
        coff.SectionHeader,
        &bytes,
        section_table_offset + 2 * @sizeOf(coff.SectionHeader),
        pdata_header,
    );
    @memcpy(bytes[pdata_offset..][0..pdata_bytes.len], &pdata_bytes);

    const section = try pe.stringSection(&bytes);
    const refs = try padding_patch.collectReferences(allocator, &bytes, section, false);
    defer allocator.free(refs);

    var protected = try findProtected(
        allocator,
        &bytes,
        section,
        false,
        refs,
    );
    defer protected.deinit(allocator);

    try std.testing.expect(protected.isProtectedAddress(rdata_rva + 0x00)); // <structure>
    try std.testing.expect(protected.isProtectedAddress(rdata_rva + 0x10)); // xml_only_text
    try std.testing.expect(protected.isProtectedAddress(rdata_rva + 0x20)); // Autumn (shared)
    try std.testing.expect(!protected.isProtectedAddress(rdata_rva + 0x30)); // ui_only

    try std.testing.expect(protected.isXmlCode(text_rva + 0x00));
    try std.testing.expect(protected.isXmlCode(text_rva + 0x0E));
    try std.testing.expect(!protected.isXmlCode(text_rva + 0x20));
}
