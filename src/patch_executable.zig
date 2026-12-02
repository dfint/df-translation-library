//! In-place localization of null-delimited literals in ELF64 and PE32+ files.

const std = @import("std");
const Dictionary = @import("Dictionary.zig");
const load_csv_dictionary = @import("load_csv_dictionary.zig");

const elf = @import("executable/elf.zig");
const pe = @import("executable/pe.zig");
const trace_intersections = @import("executable/trace_intersections.zig");
const format = @import("executable/format.zig");
pub const padding_patch = @import("executable/padding_patch.zig");
const pe_spec = @import("executable/pe_constants.zig");

/// Locates the string section from the format headers.
fn stringSection(bytes: []const u8) format.FormatError!format.Section {
    if (std.mem.startsWith(u8, bytes, std.elf.MAGIC)) return elf.stringSection(bytes);
    if (std.mem.startsWith(u8, bytes, pe_spec.DOS_MAGIC)) return pe.stringSection(bytes);
    return error.UnsupportedExecutable;
}

pub const Stats = struct {
    patched: usize = 0,
    patched_with_padding: usize = 0,
    too_long: usize = 0,
    ambiguous: usize = 0,

    /// Returns the number of matched originals that were skipped.
    pub fn skipped(self: Stats) usize {
        return self.too_long + self.ambiguous;
    }

    /// Returns the number of distinct dictionary originals found in the executable.
    pub fn total(self: Stats) usize {
        return self.patched + self.skipped();
    }
};

const Entry = struct {
    translation: []const u8,
    offset: usize,
    ambiguous: bool = false,
    length_operand: ?usize = null,
};

const Entries = std.StringHashMap(Entry);

/// Searches complete null-delimited literals and records duplicate occurrences.
fn findLiterals(data: []const u8, alignment: usize, dictionary: *const Dictionary, entries: *Entries) !void {
    var start: usize = 0;
    while (std.mem.indexOfScalarPos(u8, data, start, 0)) |end| {
        defer start = end + 1;
        if (start % alignment != 0) continue;
        if (dictionary.entries.getEntry(.{ .original_string = data[start..end] })) |translation| {
            const item = try entries.getOrPut(translation.key_ptr.original_string);
            if (item.found_existing) {
                item.value_ptr.ambiguous = true;
            } else {
                item.value_ptr.* = .{ .translation = translation.value_ptr.*, .offset = start };
            }
        }
    }
}

/// Patches unique, complete literals that fit, preserving the file length and using padding at verified sites.
pub fn patch(allocator: std.mem.Allocator, executable: []u8, csv: []const u8) !Stats {
    const section = try stringSection(executable);
    const data = executable[section.offset..][0..section.size];
    var dictionary = try load_csv_dictionary.loadFromBytes(allocator, csv, .context_free);
    defer dictionary.deinit();
    var entries = Entries.init(allocator);
    defer entries.deinit();
    try findLiterals(data, section.literal_alignment, &dictionary, &entries);

    try planPadding(allocator, executable, section, &entries);

    return applyTranslations(executable, data, &entries);
}

/// Writes planned translations and records each outcome.
fn applyTranslations(executable: []u8, data: []u8, entries: *const Entries) Stats {
    var stats: Stats = .{};
    var iterator = entries.iterator();
    while (iterator.next()) |item| {
        const entry = item.value_ptr.*;
        const offset = entry.offset;
        const size = item.key_ptr.len;
        if (entry.ambiguous) {
            stats.ambiguous += 1;
        } else if (entry.translation.len > size) {
            if (entry.length_operand) |length_operand| {
                const translated = data[offset..][0 .. entry.translation.len + 1];
                @memcpy(translated[0..entry.translation.len], entry.translation);
                translated[entry.translation.len] = 0;
                std.mem.writeInt(u32, executable[length_operand..][0..4], @intCast(entry.translation.len), .little);
                stats.patched += 1;
                stats.patched_with_padding += 1;
            } else {
                stats.too_long += 1;
            }
        } else {
            const destination = data[offset..][0..size];
            @memcpy(destination[0..entry.translation.len], entry.translation);
            @memset(destination[entry.translation.len..], ' ');
            stats.patched += 1;
        }
    }
    return stats;
}

/// Plans code and data edits against the original bytes before any writes.
fn planPadding(allocator: std.mem.Allocator, executable: []const u8, section: format.Section, entries: *Entries) !void {
    const data = executable[section.offset..][0..section.size];
    if (!hasPaddingCandidates(data, entries)) return;

    const is_elf = std.mem.startsWith(u8, executable, std.elf.MAGIC);
    const refs = try padding_patch.collectReferences(allocator, executable, section, is_elf);
    defer allocator.free(refs);
    var index: trace_intersections.Index = .{};
    defer index.deinit(allocator);
    try collectPaddingTraces(allocator, executable, section, is_elf, refs, &index);
    var shared = try collectSharedAddresses(allocator, &index);
    defer shared.deinit();

    var iterator = entries.iterator();
    while (iterator.next()) |item| {
        const entry = item.value_ptr;
        const address = section.address + entry.offset;
        if (entry.ambiguous or shared.contains(address)) continue;
        const edit = try padding_patch.lengthOperand(executable, is_elf, section, refs, entry.offset, item.key_ptr.len, entry.translation.len) orelse continue;
        if (!index.touchesOtherOwner(edit.address, 4, address)) entry.length_operand = edit.file_offset;
    }
}

/// Checks whether any unique translation can use the literal's zero-filled padding.
fn hasPaddingCandidates(data: []const u8, entries: *const Entries) bool {
    var iterator = entries.iterator();
    while (iterator.next()) |item| {
        const entry = item.value_ptr.*;
        if (!entry.ambiguous and padding_patch.fits(data, entry.offset, item.key_ptr.len, entry.translation.len)) return true;
    }
    return false;
}

/// Collects instruction ranges reached from data literals and known ELF stack strings.
fn collectPaddingTraces(
    allocator: std.mem.Allocator,
    executable: []const u8,
    section: format.Section,
    is_elf: bool,
    refs: []const padding_patch.Reference,
    index: *trace_intersections.Index,
) !void {
    const data = executable[section.offset..][0..section.size];
    var literals = std.mem.splitScalar(u8, data, 0);
    var offset: usize = 0;
    var cursor: usize = 0;
    while (literals.next()) |text| {
        if (text.len == data.len - offset) break;
        defer offset += text.len + 1;
        const address = section.address + offset;
        for (padding_patch.referencesFor(refs, &cursor, address, text.len)) |ref| {
            if (ref.kind == .rip_relative)
                try index.collect(allocator, executable[ref.file_offset..][0..ref.code_remaining], ref.source, .{ .address = address, .text = text });
        }
    }
    if (is_elf) {
        const matches = try elf.findImmediateStrings(allocator, executable);
        defer allocator.free(matches);
        for (matches) |*match| {
            try index.collect(allocator, executable[match.code_file_offset..][0..match.code_bytes_remaining], match.code_address, .{ .address = match.code_address, .text = &.{} });
        }
    }
}

/// Returns the string addresses whose traces share instruction bytes.
fn collectSharedAddresses(allocator: std.mem.Allocator, index: *trace_intersections.Index) !std.AutoHashMap(u64, void) {
    var shared = std.AutoHashMap(u64, void).init(allocator);
    errdefer shared.deinit();
    var overlaps = try index.intersections(allocator);
    defer overlaps.deinit();
    while (try overlaps.next()) |overlap| {
        for (overlap.owners) |owner| try shared.put(owner.address, {});
    }
    return shared;
}

test "patch_executable: patches unique literals in a moved section without changing terminators" {
    const originals = "Hello\x00\x00\x00Game\x00\x00\x00\x00No\x00\x00Dup\x00Dup\x00empty\x00\x00\x00prefixSuffix\x00Game\x00";
    const csv = "Hello,\x91\x92\r\nGame,Play\r\nNo,Long\r\nDup,OK\r\nempty,\r\nSuffix,Text";
    for ([_]usize{ 256, 289 }) |offset| {
        var bytes: [384]u8 = undefined;
        @import("executable/pe_fixture.zig").build(&bytes, @intCast(offset), originals);
        const before = bytes;
        const stats = try patch(std.testing.allocator, &bytes, csv);
        try std.testing.expectEqualDeep(Stats{ .patched = 2, .too_long = 1, .ambiguous = 1 }, stats);
        try std.testing.expectEqual(@as(usize, 4), stats.total());
        try std.testing.expectEqual(@as(usize, 2), stats.skipped());
        try std.testing.expectEqualSlices(u8, before[0..offset], bytes[0..offset]);
        try std.testing.expectEqualSlices(u8, "\x91\x92   \x00\x00\x00Play\x00\x00\x00\x00No\x00\x00Dup\x00Dup\x00empty\x00\x00\x00prefixSuffix\x00Game\x00", bytes[offset..][0..originals.len]);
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

test {
    _ = padding_patch;
}

test "patch_executable: applies both replacement types within their planned byte ranges" {
    var executable = "Other\x00Long\x00\x00\x00\x00!\x04\x00\x00\x00!".*;
    var entries = Entries.init(std.testing.allocator);
    defer entries.deinit();
    try entries.put("Other", .{ .translation = "OK", .offset = 0 });
    try entries.put("Long", .{ .translation = "Longer", .offset = 6, .length_operand = 15 });

    const stats = applyTranslations(&executable, executable[0..14], &entries);
    try std.testing.expectEqualDeep(Stats{ .patched = 2, .patched_with_padding = 1 }, stats);
    try std.testing.expectEqualSlices(u8, "OK   \x00Longer\x00\x00!\x06\x00\x00\x00!", &executable);
}
