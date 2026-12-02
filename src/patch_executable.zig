//! Same-length localization of null-delimited literals in ELF64 and PE32+ files.

const std = @import("std");
const CsvParser = @import("parse_csv.zig").CsvParser;

const elf = @import("executable/elf.zig");
const pe = @import("executable/pe.zig");
const format = @import("executable/format.zig");
const elf_spec = @import("executable/elf_constants.zig");
const pe_spec = @import("executable/pe_constants.zig");

/// Locates the string section from the format headers.
fn stringSection(bytes: []const u8) format.FormatError!format.Section {
    if (std.mem.startsWith(u8, bytes, elf_spec.ELF_MAGIC)) return elf.stringSection(bytes);
    if (std.mem.startsWith(u8, bytes, pe_spec.DOS_MAGIC)) return pe.stringSection(bytes);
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

test "patch_executable: patches unique literals in a moved section without changing terminators" {
    const originals = "Hello\x00Game\x00No\x00Dup\x00Dup\x00conflict\x00prefixSuffix\x00";
    const csv = "Hello,\x91\x92\r\nGame,Play\r\nNo,Long\r\nDup,OK\r\nconflict,foo\r\nconflict,bar\r\nSuffix,Text";
    for ([_]usize{ 256, 289 }) |offset| {
        var bytes: [384]u8 = undefined;
        @import("executable/pe_fixture.zig").build(&bytes, @intCast(offset), originals);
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
    @import("executable/pe_fixture.zig").build(&bytes, 256, "Hello\x00");
    const before = bytes;
    try std.testing.expectError(error.InvalidExecutable, patch(std.testing.allocator, bytes[0..260], "Hello,Hi"));
    try std.testing.expectEqualSlices(u8, &before, &bytes);
}

test "patch_executable: finds an unaligned ELF literal using the section name table" {
    const fixture = @import("executable/elf_fixture.zig");
    const offset = 288;
    const strings = "\x00Hello\x00Game\x00";
    var bytes: [336]u8 = undefined;
    fixture.build(&bytes, offset, strings);

    const stats = try patch(std.testing.allocator, &bytes, "Hello,Hi");
    try std.testing.expectEqualDeep(Stats{ .patched = 1 }, stats);
    try std.testing.expectEqualSlices(u8, "\x00Hi   \x00Game\x00", bytes[offset..][0..strings.len]);
}
