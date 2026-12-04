//! In-place localization of null-delimited literals in ELF64 and PE32+ files.

const std = @import("std");
const BackupManager = @import("BackupManager.zig");
const Dictionary = @import("Dictionary.zig");
const load_csv_dictionary = @import("load_csv_dictionary.zig");
const patch_planning = @import("executable/patch_planning.zig");
const branch_index = @import("executable/common/branch_index.zig");
const executable_layout = @import("executable/common/executable_layout.zig");
const relocation = @import("executable/common/relocation_patch.zig");
const elf = @import("executable/elf/elf.zig");
const pe = @import("executable/pe/pe.zig");
const pe_spec = @import("executable/pe/pe_constants.zig");

const Entries = patch_planning.Entries;

pub const assessPeReference = relocation.assessPeReference;
pub const padding_patch = @import("executable/common/padding_patch.zig");
pub const Timings = patch_planning.Timings;
pub const CStringImports = patch_planning.CStringImports;
pub const findCStringImports = patch_planning.findCStringImports;
pub const canShortenCString = patch_planning.canShortenCString;

/// Restores or recreates the executable at the given path, retaining its adjacent backup.
pub fn restoreExecutable(io: std.Io, allocator: std.mem.Allocator, source_path: []const u8) !void {
    try BackupManager.restoreAdjacent(io, allocator, .cwd(), source_path);
}

/// Locates the string section from the format headers.
fn stringSection(bytes: []const u8) executable_layout.FormatError!executable_layout.Section {
    if (std.mem.startsWith(u8, bytes, std.elf.MAGIC)) return elf.stringSection(bytes);
    if (std.mem.startsWith(u8, bytes, pe_spec.DOS_MAGIC)) return pe.stringSection(bytes);
    return error.UnsupportedExecutable;
}

pub const Stats = struct {
    patched: usize = 0,
    patched_with_padding: usize = 0,
    relocated: usize = 0,
    inline_copies: usize = 0,
    out_of_line_copies: usize = 0,
    shortened_with_spaces: usize = 0,
    shortened_without_spaces: usize = 0,
    too_long: usize = 0,
    ambiguous: usize = 0,
    pointer_table: usize = 0,
    protected_interior: usize = 0,

    /// Returns the number of matched originals that were skipped.
    pub fn skipped(self: Stats) usize {
        return self.too_long + self.ambiguous + self.pointer_table + self.protected_interior;
    }

    /// Returns the total number of patched and skipped positions.
    pub fn total(self: Stats) usize {
        return self.patched + self.skipped();
    }
};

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
                item.value_ptr.occurrences += 1;
            } else {
                item.value_ptr.* = .{ .translation = translation.value_ptr.*, .offset = start };
            }
        }
    }
}

/// Patches unique, complete literals that fit, preserving the file length and using padding at verified sites.
pub fn patch(allocator: std.mem.Allocator, executable: []u8, csv: []const u8) !Stats {
    return (try patchImage(
        allocator,
        executable,
        csv,
        false,
        null,
        null,
    )).stats;
}

pub const PatchResult = struct {
    stats: Stats,
    expanded_image: ?[]u8 = null,
};

/// Applies translations and returns an owned expanded executable image when strings are moved.
pub fn patchWithRelocation(allocator: std.mem.Allocator, executable: []u8, csv: []const u8) !PatchResult {
    return patchImage(
        allocator,
        executable,
        csv,
        true,
        null,
        null,
    );
}

/// Applies relocations and optionally measures the reference and trace passes.
pub fn patchWithRelocationTimed(
    allocator: std.mem.Allocator,
    executable: []u8,
    csv: []const u8,
    timings: *Timings,
) !PatchResult {
    timings.* = .{ .io = timings.io };
    return patchImage(
        allocator,
        executable,
        csv,
        true,
        timings,
        null,
    );
}

/// Applies relocations and writes a JSON Lines report of dictionary key coverage.
pub fn patchWithCoverage(
    allocator: std.mem.Allocator,
    executable: []u8,
    csv: []const u8,
    timings: ?*Timings,
    writer: *std.Io.Writer,
) !PatchResult {
    if (timings) |profile| profile.* = .{ .io = profile.io };
    return patchImage(
        allocator,
        executable,
        csv,
        true,
        timings,
        writer,
    );
}

/// Writes counts and every dictionary original without an accepted replacement.
fn writeCoverage(writer: *std.Io.Writer, coverage: *const relocation.Coverage) !void {
    const count = coverage.dictionary.entries.count();
    const covered = coverage.keys.count();
    const covered_percent = 100 * @as(f64, @floatFromInt(covered));
    const percent: ?f64 = if (count == 0) null else covered_percent / @as(f64, @floatFromInt(count));
    try std.json.Stringify.value(.{
        .kind = "summary",
        .dictionary_keys = count,
        .covered_keys = covered,
        .uncovered_keys = count - covered,
        .coverage_percent = percent,
    }, .{}, writer);
    try writer.writeByte('\n');
    var iterator = coverage.dictionary.entries.keyIterator();
    while (iterator.next()) |key| {
        if (coverage.keys.contains(key.original_string)) continue;
        try std.json.Stringify.value(.{ .kind = "uncovered_key", .original = key.original_string }, .{}, writer);
        try writer.writeByte('\n');
    }
}

/// Patches the executable by planning edits against the original image, then applying them.
fn patchImage(
    allocator: std.mem.Allocator,
    executable: []u8,
    csv: []const u8,
    allow_relocation: bool,
    timings: ?*Timings,
    coverage_writer: ?*std.Io.Writer,
) !PatchResult {
    const section = try stringSection(executable);
    const data = executable[section.offset..][0..section.size];
    var dictionary = try load_csv_dictionary.loadFromBytes(allocator, csv, .context_free);
    defer dictionary.deinit();
    var entries = Entries.init(allocator);
    defer entries.deinit();
    try findLiterals(data, section.literal_alignment, &dictionary, &entries);

    const is_elf = std.mem.startsWith(u8, executable, std.elf.MAGIC);
    var coverage: relocation.Coverage = .{ .dictionary = &dictionary };
    defer coverage.keys.deinit(allocator);
    var plan: relocation.Plan = .{
        .allocator = allocator,
        .coverage = if (coverage_writer != null) &coverage else null,
    };
    defer plan.deinit();
    if (allow_relocation) {
        if (is_elf) {
            plan.setElfPayload(executable);
        } else {
            plan.pe_layout = try pe.translationLayout(executable);
            plan.pe_source = executable;
        }
    }
    var branches: branch_index.BranchIndex = .{ .collect = if (is_elf) elf.collectBranches else pe.collectBranches };
    defer branches.deinit(allocator);
    var short_edits: std.ArrayList(patch_planning.ShorteningEdit) = .empty;
    defer short_edits.deinit(allocator);
    const context: patch_planning.PatchPlanningContext = .{
        .branches = &branches,
        .executable = executable,
        .section = section,
        .dictionary = &dictionary,
    };
    const edits = try patch_planning.planEdits(
        allocator,
        &context,
        &entries,
        &plan,
        allow_relocation,
        timings,
        &short_edits,
    );
    defer allocator.free(edits.append_edits);
    if (coverage_writer != null) {
        var iterator = entries.iterator();
        while (iterator.next()) |item| {
            const entry = item.value_ptr;
            if (entry.ambiguous or entry.pointer_table) continue;
            if (entry.relocated or entry.length_operand != null or entry.shorten_at_nul or
                (!entry.protected_interior and entry.translation.len <= item.key_ptr.len))
            {
                try plan.recordKey(item.key_ptr.*);
            }
        }
    }
    const expanded = try plan.apply(executable);
    errdefer if (expanded) |image| allocator.free(image);
    if (coverage_writer) |writer| try writeCoverage(writer, &coverage);
    const destination = expanded orelse executable;
    for (edits.append_edits) |edit| {
        if (!edit.needsStub())
            @memcpy(destination[edit.offset..][0..edit.span], edit.code[0..edit.span]);
    }

    for (short_edits.items) |edit|
        edit.fields.apply(destination, edit.length);

    var stats = applyTranslations(destination, destination[section.offset..][0..section.size], &entries);
    stats.out_of_line_copies = plan.stub_count + plan.pe_append_stubs.items.len;
    const copied = plan.inline_copies.items.len + plan.allocated_copies.items.len +
        plan.pe_inline_copies.items.len + plan.pe_menu_copies.items.len + plan.pe_heap_copies.items.len;
    stats.inline_copies = copied + plan.mutation_copies.items.len + edits.append_edits.len - stats.out_of_line_copies;
    stats.patched += edits.extra_relocations + copied + edits.append_edits.len;
    stats.relocated += edits.extra_relocations + copied;
    return .{ .stats = stats, .expanded_image = expanded };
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
            stats.ambiguous += entry.occurrences;
        } else if (entry.pointer_table) {
            stats.pointer_table += 1;
        } else if (entry.relocated) {
            stats.patched += 1;
            stats.relocated += 1;
        } else if (entry.protected_interior) {
            stats.protected_interior += 1;
        } else if (entry.length_operand != null or entry.shorten_at_nul) {
            const destination = data[offset..][0 .. @max(size, entry.translation.len) + 1];
            @memcpy(destination[0..entry.translation.len], entry.translation);
            @memset(destination[entry.translation.len..], 0);
            if (entry.length_operand) |length_operand|
                std.mem.writeInt(u32, executable[length_operand..][0..4], @intCast(entry.translation.len), .little);
            stats.patched += 1;
            if (entry.translation.len > size) {
                stats.patched_with_padding += 1;
            } else if (entry.translation.len < size) {
                stats.shortened_without_spaces += 1;
            }
        } else if (entry.translation.len > size) {
            stats.too_long += 1;
        } else {
            const destination = data[offset..][0..size];
            @memcpy(destination[0..entry.translation.len], entry.translation);
            @memset(destination[entry.translation.len..], ' ');
            if (entry.translation.len < size) stats.shortened_with_spaces += 1;
            stats.patched += 1;
        }
    }
    return stats;
}

test "patch_executable: patches unique literals in a moved section without changing terminators" {
    const pe_fixture = @import("executable/pe/pe_fixture.zig");
    const originals = "Hello\x00\x00\x00Game\x00\x00\x00\x00No\x00\x00Dup\x00Dup\x00empty\x00\x00\x00pr" ++
        "efixSuffix\x00Game\x00";
    const csv = "Hello,\x91\x92\r\nGame,Play\r\nNo,Long\r\nDup,OK\r\nempty,\r\nSuffix,Text";
    for ([_]usize{ 256, 289 }) |offset| {
        var bytes: [384]u8 = undefined;
        pe_fixture.build(&bytes, @intCast(offset), originals);
        const before = bytes;
        const stats = try patch(std.testing.allocator, &bytes, csv);
        try std.testing.expectEqualDeep(
            Stats{ .patched = 2, .shortened_with_spaces = 1, .too_long = 1, .ambiguous = 2 },
            stats,
        );
        try std.testing.expectEqual(@as(usize, 5), stats.total());
        try std.testing.expectEqual(@as(usize, 3), stats.skipped());
        try std.testing.expectEqualSlices(u8, before[0..offset], bytes[0..offset]);
        try std.testing.expectEqualSlices(
            u8,
            "\x91\x92   \x00\x00\x00Play\x00\x00\x00\x00No\x00\x00Dup\x00Dup\x00" ++
                "empty\x00\x00\x00prefixSuffix\x00Game\x00",
            bytes[offset..][0..originals.len],
        );
        try std.testing.expectEqualSlices(u8, before[offset + originals.len ..], bytes[offset + originals.len ..]);
    }
}

test "patch_executable: rejects a truncated string section before altering the image" {
    const pe_fixture = @import("executable/pe/pe_fixture.zig");
    var bytes: [264]u8 = undefined;
    pe_fixture.build(&bytes, 256, "Hello\x00");
    const before = bytes;
    try std.testing.expectError(error.InvalidExecutable, patch(std.testing.allocator, bytes[0..260], "Hello,Hi"));
    try std.testing.expectEqualSlices(u8, &before, &bytes);
}

test "patch_executable: finds an unaligned ELF literal using the section name table" {
    const elf_fixture = @import("executable/elf/elf_fixture.zig");
    const offset = 288;
    const strings = "\x00Hello\x00Game\x00";
    var bytes: [336]u8 = undefined;
    elf_fixture.build(&bytes, offset, strings);

    const stats = try patch(std.testing.allocator, &bytes, "Hello,Hi");
    try std.testing.expectEqualDeep(Stats{ .patched = 1, .shortened_with_spaces = 1 }, stats);
    try std.testing.expectEqualSlices(u8, "\x00Hi   \x00Game\x00", bytes[offset..][0..strings.len]);
}

test "patch_executable: applies both replacement types within their planned byte ranges" {
    var executable = "Other\x00Long\x00\x00\x00\x00!\x04\x00\x00\x00!".*;
    var entries = Entries.init(std.testing.allocator);
    defer entries.deinit();
    try entries.put("Other", .{ .translation = "OK", .offset = 0 });
    try entries.put("Long", .{ .translation = "Longer", .offset = 6, .length_operand = 15 });

    const stats = applyTranslations(&executable, executable[0..14], &entries);
    try std.testing.expectEqualDeep(
        Stats{ .patched = 2, .patched_with_padding = 1, .shortened_with_spaces = 1 },
        stats,
    );
    try std.testing.expectEqualSlices(u8, "OK   \x00Longer\x00\x00!\x06\x00\x00\x00!", &executable);
}

test "patch_executable: protects every PE table target while translating an isolated pointer target" {
    const pe_fixture = @import("executable/pe/pe_fixture.zig");
    var bytes: [768]u8 = undefined;
    try pe_fixture.buildPointerTable(&bytes);

    const stats = try patch(std.testing.allocator, &bytes, "One,Uno\nTwo,Dos\nThree,Third\nFour,Cinq");
    try std.testing.expectEqualDeep(Stats{ .patched = 1, .pointer_table = 3 }, stats);
    try std.testing.expectEqualSlices(u8, "One\x00Two\x00Three\x00\x00\x00Cinq\x00", bytes[512..533]);
}

test "patch_executable: coverage counts original keys with identical translations separately" {
    const pe_fixture = @import("executable/pe/pe_fixture.zig");
    var bytes: [384]u8 = undefined;
    pe_fixture.build(&bytes, 256, "One\x00Two\x00Dup\x00Dup\x00");
    var buffer: [1024]u8 = undefined;
    var report = std.Io.Writer.fixed(&buffer);
    const allocator = std.testing.allocator;
    const result = try patchImage(
        allocator,
        &bytes,
        "One,Uno\nTwo,Uno\nDup,Yes\nMissing,Lost",
        false,
        null,
        &report,
    );
    defer if (result.expanded_image) |image| allocator.free(image);
    try std.testing.expectEqual(@as(usize, 2), result.stats.patched);
    const json = report.buffered();
    try std.testing.expect(std.mem.indexOf(u8, json, "\"covered_keys\":2") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"original\":\"Dup\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"original\":\"Missing\"") != null);
}
