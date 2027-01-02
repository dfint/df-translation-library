//! In-place localization of null-delimited literals in ELF64 and PE32+ files.

const std = @import("std");
const BackupManager = @import("../common/BackupManager.zig");
const load_csv_dictionary = @import("../dictionary/load_csv_dictionary.zig");
const analyze_executable = @import("analyze_executable.zig");
const executable_layout = @import("common/executable_layout.zig");
const relocation = @import("common/relocation_patch.zig");
const elf = @import("elf/elf.zig");
const patch_planning = @import("patch_planning.zig");
const pe = @import("pe/pe.zig");
const pe_spec = @import("pe/pe_constants.zig");

const Entries = patch_planning.Entries;

pub const assessPeReference = relocation.assessPeReference;
pub const assessPeTarget = relocation.assessPeTarget;
pub const padding_patch = @import("common/padding_patch.zig");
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

pub const Stats = patch_planning.Stats;

/// Patches unique, complete literals that fit, preserving the file length and using padding at verified sites.
pub fn patch(allocator: std.mem.Allocator, executable: []u8, csv: []const u8) !Stats {
    return (try patchImage(
        allocator,
        executable,
        csv,
        false,
        null,
        .{},
    )).stats;
}

const PatchResult = struct {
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
        .{},
    );
}

/// Options for patching an executable with optional diagnostic reports and dry-run mode.
pub const ReportOptions = struct {
    timings: ?*Timings = null,
    coverage_writer: ?*std.Io.Writer = null,
    analysis_writer: ?*std.Io.Writer = null,
    skip_untranslated: bool = false,
    apply_edits: bool = true,
};

/// Applies relocations and writes the requested reports from the final plan.
pub fn patchWithReports(
    allocator: std.mem.Allocator,
    executable: []u8,
    csv: []const u8,
    timings: ?*Timings,
    coverage_writer: ?*std.Io.Writer,
    untranslated_writer: anytype,
) !PatchResult {
    return patchWithOptions(
        allocator,
        executable,
        csv,
        untranslated_writer,
        .{
            .timings = timings,
            .coverage_writer = coverage_writer,
        },
    );
}

/// Plans (and optionally applies) relocations and writes all requested reports in one pass.
pub fn patchWithOptions(
    allocator: std.mem.Allocator,
    executable: []u8,
    csv: []const u8,
    untranslated_writer: anytype,
    options: ReportOptions,
) !PatchResult {
    if (options.timings) |profile| profile.* = .{ .io = profile.io };
    return patchImage(
        allocator,
        executable,
        csv,
        true,
        untranslated_writer,
        options,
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
    for (coverage.rejections.items) |rej| {
        if (coverage.keys.contains(rej.original)) continue;
        try std.json.Stringify.value(.{
            .kind = "rejection",
            .original = rej.original,
            .source = rej.source,
            .stage = rej.stage,
            .reason = rej.reason,
        }, .{}, writer);
        try writer.writeByte('\n');
    }
}

/// Patches the executable by planning edits against the original image, then applying them.
fn patchImage(
    allocator: std.mem.Allocator,
    executable: []u8,
    csv: []const u8,
    allow_relocation: bool,
    untranslated_writer: anytype,
    options: ReportOptions,
) !PatchResult {
    const timings = options.timings;
    const coverage_writer = options.coverage_writer;
    const section = try stringSection(executable);
    const dict_started = patch_planning.timestamp(timings);
    var dictionary = try load_csv_dictionary.loadFromBytes(allocator, csv, .context_free);
    defer dictionary.deinit();
    if (timings) |profile| profile.dictionary = dict_started.durationTo(patch_planning.timestamp(timings));
    var coverage: relocation.Coverage = .{ .dictionary = &dictionary };
    defer coverage.deinit(allocator);
    var analysis_data: patch_planning.AnalysisData = .{};
    defer analysis_data.deinit(allocator);
    var prepared = try patch_planning.PreparedPlan.initWithAnalysis(
        allocator,
        executable,
        section,
        &dictionary,
        allow_relocation,
        timings,
        if (coverage_writer != null) &coverage else null,
        if (options.analysis_writer != null) &analysis_data else null,
    );
    defer prepared.deinit();
    const plan = &prepared.relocation_plan;
    const edits = prepared.edits;
    if (coverage_writer != null or untranslated_writer != null) {
        var iterator = prepared.entries.iterator();
        while (iterator.next()) |item| {
            const entry = item.value_ptr.*;
            switch (entry.decision(item.key_ptr.len)) {
                .relocated, .resized, .in_place => try plan.recordKey(item.key_ptr.*),
                .ambiguous,
                .pointer_table,
                .protected_interior,
                .protected_lua,
                .protected_path,
                .protected_xml,
                .protected_import,
                .protected_comparison,
                .protected_consumer,
                .too_long,
                => {},
            }
            if (untranslated_writer) |writer| {
                if (entry.shouldReportUntranslated(item.key_ptr.len)) {
                    try writer.writeRow(&.{ item.key_ptr.*, entry.translation });
                }
            }
        }
    }
    if (coverage_writer) |writer| try writeCoverage(writer, &coverage);
    if (options.analysis_writer) |writer| try analyze_executable.writeReport(
        allocator,
        executable,
        section,
        &dictionary,
        &prepared,
        &analysis_data,
        options.skip_untranslated,
        writer,
    );
    const stats = prepared.stats();
    if (!options.apply_edits) return .{ .stats = stats, .expanded_image = null };
    const apply_started = patch_planning.timestamp(timings);
    const expanded = try plan.apply(executable);
    errdefer if (expanded) |image| allocator.free(image);
    const destination = expanded orelse executable;
    for (edits.append_edits) |edit| {
        if (!edit.needsStub())
            @memcpy(destination[edit.offset..][0..edit.span], edit.code[0..edit.span]);
    }

    for (prepared.short_edits.items) |edit|
        edit.fields.apply(destination, edit.length);

    for (prepared.immediate_edits.items) |edit|
        @memcpy(destination[edit.file_offset..][0..2], &edit.bytes);

    applyTranslations(destination, destination[section.offset..][0..section.size], &prepared.entries);
    if (timings) |profile| profile.apply = apply_started.durationTo(patch_planning.timestamp(timings));
    return .{ .stats = stats, .expanded_image = expanded };
}

/// Writes the full literals that the plan selected for in-place replacement.
fn applyTranslations(executable: []u8, data: []u8, entries: *const Entries) void {
    var iterator = entries.iterator();
    while (iterator.next()) |item| {
        const entry = item.value_ptr.*;
        const offset = entry.offset;
        const size = item.key_ptr.len;
        switch (entry.decision(size)) {
            .ambiguous,
            .pointer_table,
            .protected_interior,
            .protected_lua,
            .protected_path,
            .protected_xml,
            .protected_import,
            .protected_comparison,
            .protected_consumer,
            .too_long,
            .relocated,
            => {},
            .resized => {
                const destination = data[offset..][0 .. @max(size, entry.translation.len) + 1];
                @memcpy(destination[0..entry.translation.len], entry.translation);
                @memset(destination[entry.translation.len..], 0);
                if (entry.length_operand) |length_operand|
                    std.mem.writeInt(u32, executable[length_operand..][0..4], @intCast(entry.translation.len), .little);
            },
            .in_place => {
                const destination = data[offset..][0..size];
                @memcpy(destination[0..entry.translation.len], entry.translation);
                @memset(destination[entry.translation.len..], ' ');
            },
        }
    }
}

test "patch_executable: patches unique literals in a moved section without changing terminators" {
    const pe_fixture = @import("pe/pe_fixture.zig");
    const originals = "Hello\x00\x00\x00Game\x00\x00\x00\x00No\x00\x00Dup\x00Dup\x00empty\x00\x00\x00" ++
        "prefixSuffix\x00Game\x00";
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
            "\x91\x92   \x00\x00\x00Play\x00\x00\x00\x00No\x00\x00Dup\x00Dup\x00empty\x00\x00\x00" ++
                "prefixSuffix\x00Game\x00",
            bytes[offset..][0..originals.len],
        );
        try std.testing.expectEqualSlices(u8, before[offset + originals.len ..], bytes[offset + originals.len ..]);
    }
}

test "patch_executable: rejects a truncated string section before altering the image" {
    const pe_fixture = @import("pe/pe_fixture.zig");
    var bytes: [264]u8 = undefined;
    pe_fixture.build(&bytes, 256, "Hello\x00");
    const before = bytes;
    try std.testing.expectError(error.InvalidExecutable, patch(std.testing.allocator, bytes[0..260], "Hello,Hi"));
    try std.testing.expectEqualSlices(u8, &before, &bytes);
}

test "patch_executable: finds an unaligned ELF literal using the section name table" {
    const elf_fixture = @import("elf/elf_fixture.zig");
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

    applyTranslations(&executable, executable[0..14], &entries);
    try std.testing.expectEqualDeep(
        Stats{ .patched = 2, .patched_with_padding = 1, .shortened_with_spaces = 1 },
        Stats.fromLiterals(&entries),
    );
    try std.testing.expectEqualSlices(u8, "OK   \x00Longer\x00\x00!\x06\x00\x00\x00!", &executable);
}

test "patch_executable: translates PE table targets in place when they fit and protects longer ones" {
    const pe_fixture = @import("pe/pe_fixture.zig");
    var bytes: [768]u8 = undefined;
    try pe_fixture.buildPointerTable(&bytes);

    const stats = try patch(std.testing.allocator, &bytes, "One,Ones\nTwo,Do\nThree,Threes\nFour,Cinq");
    try std.testing.expectEqualDeep(
        Stats{ .patched = 1, .pointer_table = 1, .protected_interior = 2 },
        stats,
    );
    try std.testing.expectEqualSlices(u8, "One\x00Two\x00Three\x00\x00\x00Cinq\x00", bytes[512..533]);
}

test "patch_executable: protects PE interior table targets even when translation fits in place" {
    const pe_fixture = @import("pe/pe_fixture.zig");
    var bytes: [768]u8 = undefined;
    try pe_fixture.buildPointerTable(&bytes);

    const stats = try patch(std.testing.allocator, &bytes, "One,One\nTwo,Do\nThree,Thr\nFour,Cinq");
    try std.testing.expectEqualDeep(
        Stats{ .patched = 2, .protected_interior = 2 },
        stats,
    );
    try std.testing.expectEqualSlices(u8, "One\x00Two\x00Three\x00\x00\x00Cinq\x00", bytes[512..533]);
}

test "patch_executable: translates PE table target in place when all references target start" {
    const pe_fixture = @import("pe/pe_fixture.zig");
    var bytes: [768]u8 = undefined;
    try pe_fixture.buildPointerTable(&bytes);
    @memset(bytes[647..661], 0x90);

    const stats = try patch(std.testing.allocator, &bytes, "One,Ones\nTwo,Do\nThree,Thr\nFour,Cinq");
    try std.testing.expectEqualDeep(
        Stats{ .patched = 2, .shortened_with_spaces = 1, .pointer_table = 1, .protected_interior = 1 },
        stats,
    );
    try std.testing.expectEqualSlices(u8, "One\x00Do \x00Three\x00\x00\x00Cinq\x00", bytes[512..533]);
}

test "patch_executable: coverage counts original keys with identical translations separately" {
    const pe_fixture = @import("pe/pe_fixture.zig");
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
        .{ .coverage_writer = &report },
    );
    defer if (result.expanded_image) |image| allocator.free(image);
    try std.testing.expectEqual(@as(usize, 2), result.stats.patched);
    const json = report.buffered();
    try std.testing.expect(std.mem.indexOf(u8, json, "\"covered_keys\":2") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"original\":\"Dup\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, json, "\"original\":\"Missing\"") != null);
}

test "patch_executable: passes skipped originals and translations once on ELF and PE" {
    const elf_fixture = @import("elf/elf_fixture.zig");
    const pe_fixture = @import("pe/pe_fixture.zig");
    const MockRowWriter = @import("../testing/testing_utils.zig").MockRowWriter;
    const originals = "A,\"\x00A,\"\x00Yes\x00";
    const csv = "\"A,\"\"\",\"line\n\"\"quoted\"\"\"\nYes,Oui\nAbsent,Ignored";
    for ([_]bool{ true, false }) |is_elf| {
        var bytes: [384]u8 = undefined;
        if (is_elf) elf_fixture.build(&bytes, 288, originals) else pe_fixture.build(&bytes, 288, originals);
        var writer = MockRowWriter{ .expected = &.{&.{ "A,\"", "line\n\"quoted\"" }} };
        const result = try patchWithReports(
            std.testing.allocator,
            &bytes,
            csv,
            null,
            null,
            @as(?*MockRowWriter, &writer),
        );
        defer if (result.expanded_image) |image| std.testing.allocator.free(image);
        try std.testing.expectEqual(2, result.stats.ambiguous);
        try writer.expectComplete();
    }
}

test "patch_executable: reports a skipped literal even when its SETcc use is relocated" {
    const pe_fixture = @import("pe/pe_fixture.zig");
    const MockRowWriter = @import("../testing/testing_utils.zig").MockRowWriter;
    var bytes: [768]u8 = undefined;
    try pe_fixture.buildSetccLengthCall(&bytes, pe.STRING_APPEND_PREFIX);
    var writer = MockRowWriter{ .expected = &.{&.{ "Hello", "Good morning" }} };
    const allocator = std.testing.allocator;
    const result = try patchWithReports(
        allocator,
        &bytes,
        "Hello,Good morning",
        null,
        null,
        @as(?*MockRowWriter, &writer),
    );
    defer if (result.expanded_image) |image| allocator.free(image);
    try std.testing.expectEqual(1, result.stats.relocated);
    try writer.expectComplete();
}

test "patch_executable: omits technical pointer tables from untranslated report unless externally referenced" {
    const pe_fixture = @import("pe/pe_fixture.zig");
    const MockRowWriter = @import("../testing/testing_utils.zig").MockRowWriter;
    const allocator = std.testing.allocator;

    var bytes: [768]u8 = undefined;
    try pe_fixture.buildPointerTable(&bytes);
    @memcpy(bytes[512..][0..21], "a_b\x00two\x00three\x00\x00\x00Four\x00");
    @memset(bytes[640..661], 0x90);
    var pure_writer = MockRowWriter{ .expected = &.{&.{ "Four", "Fourty" }} };
    const pure_result = try patchWithReports(
        allocator,
        &bytes,
        "a_b,a_b_long\ntwo,two_long\nthree,three_long\nFour,Fourty",
        null,
        null,
        @as(?*MockRowWriter, &pure_writer),
    );
    defer if (pure_result.expanded_image) |image| allocator.free(image);
    try std.testing.expectEqual(3, pure_result.stats.pointer_table);
    try std.testing.expectEqual(1, pure_result.stats.too_long);
    try pure_writer.expectComplete();

    var ref_bytes: [768]u8 = undefined;
    try pe_fixture.buildPointerTable(&ref_bytes);
    @memcpy(ref_bytes[512..][0..21], "a_b\x00two\x00three\x00\x00\x00Four\x00");
    @memset(ref_bytes[647..661], 0x90);
    var ref_writer = MockRowWriter{ .expected = &.{&.{ "a_b", "a_b_long" }} };
    const ref_result = try patchWithReports(
        allocator,
        &ref_bytes,
        "a_b,a_b_long\ntwo,two_long\nthree,three_long\nFour,Cinq",
        null,
        null,
        @as(?*MockRowWriter, &ref_writer),
    );
    defer if (ref_result.expanded_image) |image| allocator.free(image);
    try std.testing.expectEqual(3, ref_result.stats.pointer_table);
    try std.testing.expectEqual(1, ref_result.stats.patched);
    try ref_writer.expectComplete();
}

test "patch_executable: partially relocates verified PE references on pointer_table literals" {
    const pe_fixture = @import("pe/pe_fixture.zig");
    const coff = std.coff;
    const MockRowWriter = @import("../testing/testing_utils.zig").MockRowWriter;
    const allocator = std.testing.allocator;

    var bytes: [768]u8 = undefined;
    try pe_fixture.buildPointerTable(&bytes);
    try pe_fixture.setImageAlignments(&bytes);
    const optional_offset = 64 + coff.pe_signature.len + @sizeOf(coff.Header);
    const directory_offset = optional_offset + @sizeOf(coff.OptionalHeader.@"PE32+");
    const text_offset = directory_offset + 6 * @sizeOf(coff.ImageDataDirectory) + @sizeOf(coff.SectionHeader);
    var text = try executable_layout.read(coff.SectionHeader, &bytes, text_offset);
    const code =
        "\x48\x8d\x15\xf9\x0f\x00\x00" ++ // lea rdx, [rip + 0xff9] -> "One"
        "\x41\xb8\x03\x00\x00\x00" ++ // mov r8d, 3
        "\xe8\x01\x00\x00\x00" ++ // call +1
        "\xc3" ++ // ret
        pe.STRING_APPEND_PREFIX;
    text.virtual_size = code.len;
    text.size_of_raw_data = code.len;
    executable_layout.writeFixture(coff.SectionHeader, &bytes, text_offset, text);
    @memcpy(bytes[text.pointer_to_raw_data..][0..code.len], code);

    var writer = MockRowWriter{ .expected = &.{&.{ "Two", "Two_long" }} };
    const result = try patchWithReports(
        allocator,
        &bytes,
        "One,One_long\nTwo,Two_long",
        null,
        null,
        @as(?*MockRowWriter, &writer),
    );
    defer if (result.expanded_image) |image| allocator.free(image);
    try std.testing.expectEqual(1, result.stats.patched);
    try std.testing.expectEqual(1, result.stats.relocated);
    try std.testing.expectEqual(1, result.stats.pointer_table);
    try std.testing.expect(result.expanded_image != null);
    try std.testing.expectEqualStrings("One\x00", result.expanded_image.?[512..516]);
    try writer.expectComplete();
}

test "patch_executable: partially relocates shorter and equal ELF protected_interior literals" {
    const elf_fixture = @import("elf/elf_fixture.zig");
    const allocator = std.testing.allocator;

    for ([_][]const u8{ "Hello,Hi", "Hello,World" }) |csv| {
        var bytes: [1280]u8 = undefined;
        try elf_fixture.buildReferenceImage(&bytes, 0);
        const code =
            "\x41\xb8\x05\x00\x00\x00" ++ // mov r8d, 5
            "\x31\xd2" ++ // xor edx, edx
            "\x31\xf6" ++ // xor esi, esi
            "\x48\x89\xef" ++ // mov rdi, rbp
            "\x48\x8d\x0d\xec\xef\xff\xff" ++ // lea rcx, [rip - 0x1014] -> "Hello"
            "\xe8\x08\x00\x00\x00" ++ // call +8
            "\xc3" ++ // ret
            "\x48\x8d\x05\xe1\xef\xff\xff" ++ // lea rax, [rip - 0x101f] -> "llo"
            padding_patch.ELF_REPLACE_PREFIX;
        @memset(bytes[544..], 0x90);
        @memcpy(bytes[544..][0..code.len], code);
        const text_offset = @sizeOf(std.elf.Elf64.Ehdr) + 3 * @sizeOf(std.elf.Elf64.Shdr);
        var text = try executable_layout.read(std.elf.Elf64.Shdr, &bytes, text_offset);
        text.size = code.len;
        executable_layout.writeFixture(std.elf.Elf64.Shdr, &bytes, text_offset, text);

        var header = try executable_layout.read(std.elf.Elf64.Ehdr, &bytes, 0);
        header.ehsize = @sizeOf(std.elf.Elf64.Ehdr);
        header.phoff = 896;
        header.phentsize = @sizeOf(std.elf.Elf64.Phdr);
        header.phnum = 2;
        executable_layout.writeFixture(std.elf.Elf64.Ehdr, &bytes, 0, header);
        executable_layout.writeFixture(std.elf.Elf64.Phdr, &bytes, 896, .{
            .type = .PHDR,
            .flags = .{ .R = true },
            .offset = 896,
            .vaddr = 896,
            .paddr = 896,
            .filesz = 2 * @sizeOf(std.elf.Elf64.Phdr),
            .memsz = 2 * @sizeOf(std.elf.Elf64.Phdr),
            .@"align" = 8,
        });
        executable_layout.writeFixture(std.elf.Elf64.Phdr, &bytes, 896 + @sizeOf(std.elf.Elf64.Phdr), .{
            .type = .LOAD,
            .flags = .{ .R = true, .X = true },
            .offset = 0,
            .vaddr = 0,
            .paddr = 0,
            .filesz = bytes.len,
            .memsz = 0x2000,
            .@"align" = 0x1000,
        });

        const result = try patchWithRelocation(allocator, &bytes, csv);
        defer if (result.expanded_image) |image| allocator.free(image);
        try std.testing.expectEqual(1, result.stats.patched);
        try std.testing.expectEqual(1, result.stats.relocated);
        try std.testing.expectEqual(0, result.stats.protected_interior);
        try std.testing.expect(result.expanded_image != null);
        try std.testing.expectEqualStrings("Hello\x00", result.expanded_image.?[512..518]);
    }
}
