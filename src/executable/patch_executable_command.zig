const std = @import("std");

const BackupManager = @import("../common/BackupManager.zig");
const error_log = @import("../common/error_log.zig");
const CsvRowWriter = @import("../dictionary/CsvRowWriter.zig");
const patch_executable = @import("patch_executable.zig");

/// Options for the executable patching command.
pub const Options = struct {
    source_path: []const u8,
    dictionary_path: []const u8,
    output_path: ?[]const u8 = null,
    untranslated_path: ?[]const u8 = null,
    show_timings: bool = false,
    coverage_path: ?[]const u8 = null,
    analysis_path: ?[]const u8 = null,
    skip_untranslated: bool = false,
    dry_run: bool = false,
    print_summary: bool = true,
};

/// Patches an executable in place with a backup, or writes a separate copy.
pub fn patchExecutable(
    io: std.Io,
    allocator: std.mem.Allocator,
    source_path: []const u8,
    dictionary_path: []const u8,
    output_path: ?[]const u8,
    untranslated_path: ?[]const u8,
    show_timings: bool,
    coverage_path: ?[]const u8,
    print_summary: bool,
) !void {
    return patchExecutableWithOptions(io, allocator, .{
        .source_path = source_path,
        .dictionary_path = dictionary_path,
        .output_path = output_path,
        .untranslated_path = untranslated_path,
        .show_timings = show_timings,
        .coverage_path = coverage_path,
        .print_summary = print_summary,
    });
}

/// Plans or applies executable patches and writes any requested diagnostic reports.
pub fn patchExecutableWithOptions(
    io: std.Io,
    allocator: std.mem.Allocator,
    options: Options,
) !void {
    const cwd = std.Io.Dir.cwd();
    const source_path = options.source_path;
    const dictionary_path = options.dictionary_path;
    const output_path = options.output_path;
    const untranslated_path = options.untranslated_path;
    const coverage_path = options.coverage_path;
    const analysis_path = options.analysis_path;
    if (options.dry_run and output_path != null) return error.ConflictingOutputPath;
    const effective_output = if (options.dry_run) null else output_path;
    for ([_]?[]const u8{ untranslated_path, coverage_path, analysis_path }) |maybe_path| {
        const path = maybe_path orelse continue;
        try checkReportPath(
            io,
            allocator,
            path,
            source_path,
            dictionary_path,
            effective_output,
            &.{ untranslated_path, coverage_path, analysis_path },
        );
    }
    const in_place = !options.dry_run and output_path == null;
    var backup = try BackupManager.initKeepingExtension(io, allocator, cwd, source_path);
    defer backup.deinit();
    const lock = if (in_place) try backup.lock() else null;
    defer if (lock) |file| file.close(io);
    const stat = try cwd.statFile(io, source_path, .{ .follow_symlinks = !in_place });
    if (stat.kind != .file) return error.InvalidExecutableFile;
    const csv = try cwd.readFileAlloc(io, dictionary_path, allocator, .unlimited);
    defer allocator.free(csv);

    const executable = if (in_place) original: {
        try backup.createTranslationBackup();
        break :original try backup.readBackup();
    } else if (options.dry_run and output_path == null and try backup.isBackupCurrent())
        try backup.readBackup()
    else
        try cwd.readFileAlloc(io, source_path, allocator, .unlimited);
    defer allocator.free(executable);
    const identity = if (in_place) try backup.identify(executable) else null;

    var timings: patch_executable.Timings = .{ .io = io };
    var coverage = if (coverage_path) |path|
        try cwd.createFileAtomic(io, path, .{})
    else
        null;
    defer if (coverage) |*file| file.deinit(io);
    var buffer: [4096]u8 = undefined;
    var report = if (coverage) |*file| file.file.writer(io, &buffer) else null;
    var untranslated = if (untranslated_path) |path| try cwd.createFileAtomic(io, path, .{}) else null;
    defer if (untranslated) |*file| file.deinit(io);
    var csv_buffer: [4096]u8 = undefined;
    var csv_report = if (untranslated) |*file| file.file.writer(io, &csv_buffer) else null;
    const csv_writer: ?CsvRowWriter = if (csv_report) |*writer| .{ .output = &writer.interface } else null;
    var analysis = if (analysis_path) |path| try cwd.createFileAtomic(io, path, .{}) else null;
    defer if (analysis) |*file| file.deinit(io);
    var analysis_buffer: [4096]u8 = undefined;
    var analysis_report = if (analysis) |*file| file.file.writer(io, &analysis_buffer) else null;
    const result = try patch_executable.patchWithOptions(
        allocator,
        executable,
        csv,
        csv_writer,
        .{
            .timings = if (options.show_timings) &timings else null,
            .coverage_writer = if (report) |*writer| &writer.interface else null,
            .analysis_writer = if (analysis_report) |*writer| &writer.interface else null,
            .skip_untranslated = options.skip_untranslated,
            .apply_edits = !options.dry_run,
        },
    );
    defer if (result.expanded_image) |image| allocator.free(image);
    const stats = result.stats;
    if (report) |*writer| try writer.interface.flush();
    if (csv_report) |*writer| try writer.interface.flush();
    if (analysis_report) |*writer| try writer.interface.flush();
    if (!options.dry_run) {
        var output = try cwd.createFileAtomic(io, output_path orelse source_path, .{ .permissions = stat.permissions });
        defer output.deinit(io);
        const patched = result.expanded_image orelse executable;
        try output.file.writeStreamingAll(io, patched);
        try output.file.setPermissions(io, stat.permissions);
        if (identity) |before| try backup.publish(before, patched, &output) else try output.link(io);
    }
    const reports = .{
        .{ .file = &coverage, .path = coverage_path },
        .{ .file = &untranslated, .path = untranslated_path },
        .{ .file = &analysis, .path = analysis_path },
    };
    inline for (reports) |entry| {
        if (entry.file.*) |*atomic| {
            atomic.link(io) catch |err| {
                var detail_buf: [512]u8 = undefined;
                const detail = std.fmt.bufPrint(
                    &detail_buf,
                    "{s}: {s}",
                    .{
                        if (options.dry_run)
                            "Dry run completed, report publish failed"
                        else
                            "Executable written, report publish failed",
                        entry.path.?,
                    },
                ) catch entry.path.?;
                error_log.logError(io, "patch_executable", @errorName(err), detail);

                var stderr = std.Io.File.stderr().writer(io, &.{});
                if (options.dry_run) {
                    try stderr.interface.print("Dry run completed, but report {s} could not be published: {s}\n", .{
                        entry.path.?, @errorName(err),
                    });
                } else {
                    try stderr.interface.print("Executable written to {s}, but report {s} could not be published: {s}\n", .{
                        output_path orelse source_path, entry.path.?, @errorName(err),
                    });
                }
                return err;
            };
        }
    }

    if (options.print_summary) {
        var stdout = std.Io.File.stdout().writer(io, &.{});
        try stdout.interface.print(
            "Processed executable strings: total {d}, patched {d} (using padding {d}, " ++
                "relocated {d}), skipped {d} (too long {d}, ambiguous {d}, pointer table {d}, " ++
                "interior reference {d}, lua {d}, comparison {d}, consumer {d})\n",
            .{
                stats.total(),
                stats.patched,
                stats.patched_with_padding,
                stats.relocated,
                stats.skipped(),
                stats.too_long,
                stats.ambiguous,
                stats.pointer_table,
                stats.protected_interior,
                stats.protected_lua,
                stats.protected_comparison,
                stats.protected_consumer,
            },
        );
        try stdout.interface.print(
            "Shorter translations: padded with spaces {d}, without added spaces {d}\n",
            .{ stats.shortened_with_spaces, stats.shortened_without_spaces },
        );
        if (stats.inline_copies != 0) try stdout.interface.print("Inline string copies: {d}\n", .{stats.inline_copies});
        if (stats.out_of_line_copies != 0) try stdout.interface.print(
            "Out-of-line string copies: {d}\n",
            .{stats.out_of_line_copies},
        );
        if (options.show_timings) try stdout.interface.print(
            "Patch timings (ms): dictionary {d}, literals {d}, references {d}, protection {d}, " ++
                "branches {d}, checked_append {d}, traces {d}, intersections {d}, planning {d}, " ++
                "extra_copies {d}, apply {d}\n",
            .{
                timings.dictionary.toMilliseconds(),
                timings.literals.toMilliseconds(),
                timings.references.toMilliseconds(),
                timings.protection.toMilliseconds(),
                timings.branches.toMilliseconds(),
                timings.checked_append.toMilliseconds(),
                timings.traces.toMilliseconds(),
                timings.intersections.toMilliseconds(),
                timings.planning.toMilliseconds(),
                timings.extra_copies.toMilliseconds(),
                timings.apply.toMilliseconds(),
            },
        );
    }
}

/// Rejects occupied report paths and paths shared with inputs, outputs, or backup sidecars.
fn checkReportPath(
    io: std.Io,
    allocator: std.mem.Allocator,
    path: []const u8,
    source_path: []const u8,
    dictionary_path: []const u8,
    output_path: ?[]const u8,
    report_paths: []const ?[]const u8,
) !void {
    const cwd = std.Io.Dir.cwd();
    if (cwd.statFile(io, path, .{ .follow_symlinks = false })) |_| {
        return error.PathAlreadyExists;
    } else |err| switch (err) {
        error.FileNotFound => {},
        else => return err,
    }
    const parent = try cwd.realPathFileAlloc(io, std.fs.path.dirname(path) orelse ".", allocator);
    defer allocator.free(parent);
    const base = std.fs.path.basename(path);
    for ([_]?[]const u8{ source_path, dictionary_path, output_path }) |other_path| {
        const other = other_path orelse continue;
        if (!std.mem.eql(u8, base, std.fs.path.basename(other))) continue;
        const other_parent = try cwd.realPathFileAlloc(io, std.fs.path.dirname(other) orelse ".", allocator);
        defer allocator.free(other_parent);
        if (std.mem.eql(u8, parent, other_parent)) return error.ConflictingReportPath;
    }
    var self_matches: usize = 0;
    for (report_paths) |other_path| {
        const other = other_path orelse continue;
        if (!std.mem.eql(u8, base, std.fs.path.basename(other))) continue;
        const other_parent = try cwd.realPathFileAlloc(io, std.fs.path.dirname(other) orelse ".", allocator);
        defer allocator.free(other_parent);
        if (std.mem.eql(u8, parent, other_parent)) {
            self_matches += 1;
            if (self_matches > 1) return error.ConflictingReportPath;
        }
    }

    if (output_path == null) {
        const source_name = std.fs.path.basename(source_path);
        if (std.mem.startsWith(u8, base, source_name)) {
            const suffix = base[source_name.len..];
            const sidecar_suffixes = [_][]const u8{ ".bak", ".bak.lock", ".bak.patch-id", ".patch-recovery" };
            for (sidecar_suffixes) |reserved| {
                if (!std.mem.eql(u8, suffix, reserved)) continue;
                const source_dir = std.fs.path.dirname(source_path) orelse ".";
                const source_parent = try cwd.realPathFileAlloc(io, source_dir, allocator);
                defer allocator.free(source_parent);
                if (std.mem.eql(u8, parent, source_parent)) return error.ConflictingReportPath;
                break;
            }
        }
    }
}

test "patch_executable_command: rejects occupied and aliased untranslated paths before creating a backup" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    try temp.dir.writeFile(io, .{ .sub_path = "game", .data = "original" });
    const source = try temp.dir.realPathFileAlloc(io, "game", allocator);
    defer allocator.free(source);
    const parent = std.fs.path.dirname(source).?;
    const report = try std.fs.path.join(allocator, &.{ parent, "report.csv" });
    defer allocator.free(report);
    const alias = try std.fs.path.join(allocator, &.{ parent, ".", "report.csv" });
    defer allocator.free(alias);

    try std.testing.expectError(error.PathAlreadyExists, patchExecutable(
        io,
        allocator,
        source,
        "unused.csv",
        null,
        source,
        false,
        null,
        false,
    ));
    try std.testing.expectError(error.ConflictingReportPath, patchExecutable(
        io,
        allocator,
        source,
        "unused.csv",
        report,
        alias,
        false,
        null,
        false,
    ));
    const reserved_names = [_][]const u8{ "game.bak", "game.bak.lock", "game.bak.patch-id", "game.patch-recovery" };
    for (reserved_names) |name| {
        const sidecar = try std.fs.path.join(allocator, &.{ parent, ".", name });
        defer allocator.free(sidecar);
        try std.testing.expectError(error.ConflictingReportPath, patchExecutable(
            io,
            allocator,
            source,
            "unused.csv",
            null,
            sidecar,
            false,
            null,
            false,
        ));
        try std.testing.expectError(error.FileNotFound, temp.dir.statFile(io, name, .{}));
    }
    try std.testing.expectError(error.FileNotFound, temp.dir.statFile(io, "game.bak", .{}));
    try std.testing.expectError(error.FileNotFound, temp.dir.statFile(io, "report.csv", .{}));
}

test "patch_executable_command: clean restores the original after the first patch fails" {
    const clean_game = @import("../external_files/clean_game.zig");
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const original = "invalid executable";
    try temp.dir.writeFile(io, .{ .sub_path = "game", .data = original });
    try temp.dir.writeFile(io, .{ .sub_path = "dict.csv", .data = "" });
    const source = try temp.dir.realPathFileAlloc(io, "game", allocator);
    defer allocator.free(source);
    const dictionary = try temp.dir.realPathFileAlloc(io, "dict.csv", allocator);
    defer allocator.free(dictionary);
    try std.testing.expectError(error.UnsupportedExecutable, patchExecutable(
        io,
        allocator,
        source,
        dictionary,
        null,
        null,
        false,
        null,
        false,
    ));
    try clean_game.cleanGame(io, allocator, std.fs.path.dirname(source).?);
    const restored = try temp.dir.readFileAlloc(io, "game", allocator, .unlimited);
    defer allocator.free(restored);
    try std.testing.expectEqualStrings(original, restored);
    try std.testing.expectError(error.FileNotFound, temp.dir.statFile(io, "game.bak", .{}));
    try std.testing.expectError(error.FileNotFound, temp.dir.statFile(io, "game.bak.patch-id", .{}));
}

test "patch_executable_command: dry run writes reports without modifying source or creating a backup" {
    const elf_fixture = @import("elf/elf_fixture.zig");
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();

    var image: [768]u8 = undefined;
    try elf_fixture.buildReferenceImage(&image, 0x2000);
    try temp.dir.writeFile(io, .{ .sub_path = "dwarfort", .data = &image });
    try temp.dir.writeFile(io, .{ .sub_path = "dict.csv", .data = "Hello,Hi\n" });

    const source = try temp.dir.realPathFileAlloc(io, "dwarfort", allocator);
    defer allocator.free(source);
    const dictionary = try temp.dir.realPathFileAlloc(io, "dict.csv", allocator);
    defer allocator.free(dictionary);
    const parent = std.fs.path.dirname(source).?;
    const coverage = try std.fs.path.join(allocator, &.{ parent, "coverage.jsonl" });
    defer allocator.free(coverage);
    const analysis = try std.fs.path.join(allocator, &.{ parent, "analysis.jsonl" });
    defer allocator.free(analysis);

    try std.testing.expectError(error.ConflictingOutputPath, patchExecutableWithOptions(io, allocator, .{
        .source_path = source,
        .dictionary_path = dictionary,
        .output_path = coverage,
        .dry_run = true,
        .print_summary = false,
    }));

    try patchExecutableWithOptions(io, allocator, .{
        .source_path = source,
        .dictionary_path = dictionary,
        .coverage_path = coverage,
        .analysis_path = analysis,
        .dry_run = true,
        .print_summary = false,
    });

    const after = try temp.dir.readFileAlloc(io, "dwarfort", allocator, .unlimited);
    defer allocator.free(after);
    try std.testing.expectEqualSlices(u8, &image, after);
    try std.testing.expectError(error.FileNotFound, temp.dir.statFile(io, "dwarfort.bak", .{}));

    const cov_bytes = try temp.dir.readFileAlloc(io, "coverage.jsonl", allocator, .unlimited);
    defer allocator.free(cov_bytes);
    try std.testing.expect(std.mem.indexOf(u8, cov_bytes, "\"kind\":\"summary\"") != null);

    const ana_bytes = try temp.dir.readFileAlloc(io, "analysis.jsonl", allocator, .unlimited);
    defer allocator.free(ana_bytes);
    try std.testing.expect(std.mem.indexOf(u8, ana_bytes, "\"kind\":\"header\"") != null);
    try std.testing.expect(std.mem.indexOf(u8, ana_bytes, "\"kind\":\"summary\"") != null);
}
