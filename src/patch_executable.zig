//! Same-length localization of null-delimited literals in ELF64 and PE32+ files.

const std = @import("std");
const CsvParser = @import("parse_csv.zig").CsvParser;

const Section = struct {
    offset: usize,
    size: usize,
};

const FormatError = error{ InvalidExecutable, UnsupportedExecutable, MissingStringSection };

/// Reads a little-endian executable field with bounds checking.
fn read(comptime T: type, bytes: []const u8, offset: usize) FormatError!T {
    const field = try region(bytes, offset, @sizeOf(T));
    return std.mem.readInt(T, field[0..@sizeOf(T)], .little);
}

/// Returns a file-backed region if its full extent exists.
fn region(bytes: []const u8, offset: u64, size: u64) FormatError![]const u8 {
    if (offset > bytes.len or size > bytes.len - offset) return error.InvalidExecutable;
    return bytes[@intCast(offset)..][0..@intCast(size)];
}

/// Finds the file-backed, allocated ELF string section.
fn elfStrings(bytes: []const u8) FormatError!Section {
    const header = try region(bytes, 0, 64);
    const kind = try read(u16, header, 16);
    if (header[4] != 2 or header[5] != 1 or header[6] != 1 or
        (kind != 2 and kind != 3) or try read(u16, header, 18) != 62)
        return error.UnsupportedExecutable;

    const count = try read(u16, header, 60);
    const names_index = try read(u16, header, 62);
    if (count == 0 or names_index >= count or try read(u16, header, 58) != 64)
        return error.UnsupportedExecutable;
    const table_offset = try read(u64, header, 40);
    if (table_offset < header.len) return error.InvalidExecutable;
    const table = try region(bytes, table_offset, @as(u64, count) * 64);
    const names_header = table[@as(usize, names_index) * 64 ..][0..64];
    if (try read(u32, names_header, 4) != 3) return error.InvalidExecutable;
    const names = try region(bytes, try read(u64, names_header, 24), try read(u64, names_header, 32));

    var found: ?Section = null;
    for (0..count) |index| {
        const entry = table[index * 64 ..][0..64];
        const name_offset = try read(u32, entry, 0);
        if (name_offset >= names.len) return error.InvalidExecutable;
        const name = std.mem.sliceTo(names[name_offset..], 0);
        if (!std.mem.eql(u8, name, ".rodata")) continue;
        if (found != null or try read(u32, entry, 4) != 1 or try read(u64, entry, 8) & 7 != 2)
            return error.InvalidExecutable;
        const offset = try read(u64, entry, 24);
        const data = try region(bytes, offset, try read(u64, entry, 32));
        if (offset < header.len or
            (offset < table_offset + table.len and table_offset < offset + data.len))
            return error.InvalidExecutable;
        found = .{ .offset = @intCast(offset), .size = data.len };
    }
    return found orelse error.MissingStringSection;
}

/// Finds the initialized, read-only PE string section, excluding file alignment padding.
fn peStrings(bytes: []const u8) FormatError!Section {
    const pe_offset = try read(u32, bytes, 60);
    const pe = try region(bytes, pe_offset, bytes.len -| pe_offset);
    if (!std.mem.startsWith(u8, pe, "PE\x00\x00")) return error.InvalidExecutable;
    if (try read(u16, pe, 4) != 0x8664 or try read(u16, pe, 22) & 0x2002 != 2)
        return error.UnsupportedExecutable;
    const count = try read(u16, pe, 6);
    const optional_size = try read(u16, pe, 20);
    if (optional_size < 112 or try read(u16, pe, 24) != 0x20b) return error.UnsupportedExecutable;
    const table = try region(pe, 24 + @as(u64, optional_size), @as(u64, count) * 40);
    const headers_size = try read(u32, pe, 24 + 60);
    if (headers_size < @as(u64, pe_offset) + 24 + optional_size + table.len or headers_size > bytes.len)
        return error.InvalidExecutable;

    var found: ?Section = null;
    for (0..count) |index| {
        const entry = table[index * 40 ..][0..40];
        if (!std.mem.eql(u8, entry[0..8], ".rdata\x00\x00")) continue;
        if (found != null or try read(u32, entry, 36) & 0xe0000040 != 0x40000040)
            return error.InvalidExecutable;
        const offset = try read(u32, entry, 20);
        if (offset < headers_size) return error.InvalidExecutable;
        const raw = try region(bytes, offset, try read(u32, entry, 16));
        found = .{ .offset = offset, .size = @min(raw.len, try read(u32, entry, 8)) };
    }
    return found orelse error.MissingStringSection;
}

/// Locates the string section from the format headers.
fn stringSection(bytes: []const u8) FormatError!Section {
    if (std.mem.startsWith(u8, bytes, "\x7fELF")) return elfStrings(bytes);
    if (std.mem.startsWith(u8, bytes, "MZ")) return peStrings(bytes);
    return error.UnsupportedExecutable;
}

pub const Stats = struct {
    patched: usize = 0,
    too_long: usize = 0,
    ambiguous: usize = 0,
};

const Entry = struct {
    translation: []const u8,
    offset: ?usize = null,
    ambiguous: bool = false,
};

const Entries = std.StringHashMap(Entry);

/// Loads the binary dictionary as bytes, marking conflicting translations as ambiguous.
fn readDictionary(allocator: std.mem.Allocator, csv: []const u8) !Entries {
    var entries = Entries.init(allocator);
    errdefer entries.deinit();
    var parser: CsvParser = .{ .allocator = allocator, .input = csv };
    while (try parser.next()) |row| {
        if (row.values.len != 2) return error.InvalidExecutableDictionaryRow;
        const original = row.values[0];
        const translation = row.values[1];
        if (original.len == 0 or translation.len == 0) continue;
        if (std.mem.indexOfScalar(u8, original, 0) != null or
            std.mem.indexOfScalar(u8, translation, 0) != null)
            return error.InvalidExecutableDictionaryRow;
        const item = try entries.getOrPut(original);
        if (item.found_existing) {
            if (!std.mem.eql(u8, item.value_ptr.translation, translation)) item.value_ptr.ambiguous = true;
        } else {
            item.value_ptr.* = .{ .translation = translation };
        }
    }
    return entries;
}

/// Searches complete null-delimited literals and records duplicate occurrences.
fn findLiterals(data: []const u8, entries: *Entries) void {
    var start: usize = 0;
    while (std.mem.indexOfScalarPos(u8, data, start, 0)) |end| {
        if (entries.getPtr(data[start..end])) |entry| {
            if (entry.offset == null) {
                entry.offset = start;
            } else {
                entry.ambiguous = true;
            }
        }
        start = end + 1;
    }
}

/// Patches unique, complete literals that fit, leaving the terminators and file length intact.
pub fn patch(allocator: std.mem.Allocator, executable: []u8, csv: []const u8) !Stats {
    const section = try stringSection(executable);
    const data = executable[section.offset..][0..section.size];
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    var entries = try readDictionary(arena.allocator(), csv);
    findLiterals(data, &entries);

    var stats: Stats = .{};
    var iterator = entries.iterator();
    while (iterator.next()) |item| {
        const entry = item.value_ptr.*;
        const offset = entry.offset orelse continue;
        const size = item.key_ptr.len;
        if (entry.ambiguous) {
            stats.ambiguous += 1;
        } else if (entry.translation.len > size) {
            stats.too_long += 1;
        } else {
            const destination = data[offset..][0..size];
            @memcpy(destination[0..entry.translation.len], entry.translation);
            @memset(destination[entry.translation.len..], ' ');
            stats.patched += 1;
        }
    }
    return stats;
}

/// Builds an executable image with a string section at a caller-selected offset.
fn peFixture(bytes: []u8, offset: u32, data: []const u8) void {
    @memset(bytes, 0);
    @memcpy(bytes[0..2], "MZ");
    bytes[60] = 64;
    const pe = bytes[64..];
    @memcpy(pe[0..4], "PE\x00\x00");
    std.mem.writeInt(u16, pe[4..6], 0x8664, .little);
    pe[6] = 1;
    pe[20] = 112;
    pe[22] = 2;
    std.mem.writeInt(u16, pe[24..26], 0x20b, .little);
    std.mem.writeInt(u32, pe[84..88], 256, .little);
    const entry = pe[136..176];
    @memcpy(entry[0..8], ".rdata\x00\x00");
    std.mem.writeInt(u32, entry[8..12], @intCast(data.len), .little);
    std.mem.writeInt(u32, entry[16..20], @intCast(data.len), .little);
    std.mem.writeInt(u32, entry[20..24], offset, .little);
    std.mem.writeInt(u32, entry[36..40], 0x40000040, .little);
    @memcpy(bytes[offset..][0..data.len], data);
}

test "patch_executable: patches unique literals in a moved section without changing terminators" {
    const originals = "Hello\x00Game\x00No\x00Dup\x00Dup\x00conflict\x00prefixSuffix\x00";
    const csv = "Hello,\x91\x92\r\nGame,Play\r\nNo,Long\r\nDup,OK\r\nconflict,foo\r\nconflict,bar\r\nSuffix,Text";
    for ([_]usize{ 256, 289 }) |offset| {
        var bytes: [384]u8 = undefined;
        peFixture(&bytes, @intCast(offset), originals);
        const before = bytes;
        const stats = try patch(std.testing.allocator, &bytes, csv);
        try std.testing.expectEqualDeep(Stats{ .patched = 2, .too_long = 1, .ambiguous = 2 }, stats);
        try std.testing.expectEqualSlices(u8, before[0..offset], bytes[0..offset]);
        try std.testing.expectEqualSlices(u8, "\x91\x92   \x00Play\x00No\x00Dup\x00Dup\x00conflict\x00prefixSuffix\x00", bytes[offset..][0..originals.len]);
        try std.testing.expectEqualSlices(u8, before[offset + originals.len ..], bytes[offset + originals.len ..]);
    }
}

test "patch_executable: rejects a truncated string section before altering the image" {
    var bytes: [264]u8 = undefined;
    peFixture(&bytes, 256, "Hello\x00");
    const before = bytes;
    try std.testing.expectError(error.InvalidExecutable, patch(std.testing.allocator, bytes[0..260], "Hello,Hi"));
    try std.testing.expectEqualSlices(u8, &before, &bytes);
}

test "patch_executable: finds an unaligned ELF literal using the section name table" {
    var bytes: [336]u8 = @splat(0);
    @memcpy(bytes[0..7], "\x7fELF\x02\x01\x01");
    bytes[16] = 2;
    bytes[18] = 62;
    bytes[40] = 64;
    bytes[58] = 64;
    bytes[60] = 3;
    bytes[62] = 1;

    const names = "\x00.shstrtab\x00.rodata\x00";
    const names_header = bytes[128..192];
    names_header[0] = 1;
    names_header[4] = 3;
    std.mem.writeInt(u64, names_header[24..32], 264, .little);
    names_header[32] = names.len;
    @memcpy(bytes[264..][0..names.len], names);

    const strings_header = bytes[192..256];
    strings_header[0] = 11;
    strings_header[4] = 1;
    strings_header[8] = 2;
    std.mem.writeInt(u64, strings_header[24..32], 288, .little);
    const strings = "\x00Hello\x00Game\x00";
    strings_header[32] = strings.len;
    @memcpy(bytes[288..][0..strings.len], strings);

    const stats = try patch(std.testing.allocator, &bytes, "Hello,Hi");
    try std.testing.expectEqualDeep(Stats{ .patched = 1 }, stats);
    try std.testing.expectEqualSlices(u8, "\x00Hi   \x00Game\x00", bytes[288..][0..strings.len]);
}
