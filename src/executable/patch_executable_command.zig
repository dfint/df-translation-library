const std = @import("std");

const BackupManager = @import("../common/BackupManager.zig");
const error_log = @import("../common/error_log.zig");
const CsvRowWriter = @import("../dictionary/CsvRowWriter.zig");
const patch_executable = @import("patch_executable.zig");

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
    const cwd = std.Io.Dir.cwd();
    if (untranslated_path) |path| {
        try checkUntranslatedPath(
            io,
            allocator,
            path,
            source_path,
            output_path,
            coverage_path,
        );
    }
    const in_place = output_path == null;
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
    } else try cwd.readFileAlloc(io, source_path, allocator, .unlimited);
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
    const result = try patch_executable.patchWithReports(
        allocator,
        executable,
        csv,
        if (show_timings) &timings else null,
        if (report) |*writer| &writer.interface else null,
        csv_writer,
    );
    defer if (result.expanded_image) |image| allocator.free(image);
    const stats = result.stats;
    var output = try cwd.createFileAtomic(io, output_path orelse source_path, .{ .permissions = stat.permissions });
    defer output.deinit(io);
    const patched = result.expanded_image orelse executable;
    try output.file.writeStreamingAll(io, patched);
    try output.file.setPermissions(io, stat.permissions);
    if (report) |*writer| try writer.interface.flush();
    if (csv_report) |*writer| try writer.interface.flush();
    if (identity) |before| try backup.publish(before, patched, &output) else try output.link(io);
    const reports = .{
        .{ .file = &coverage, .path = coverage_path },
        .{ .file = &untranslated, .path = untranslated_path },
    };
    inline for (reports) |entry| {
        if (entry.file.*) |*atomic| {
            atomic.link(io) catch |err| {
                var detail_buf: [512]u8 = undefined;
                const detail = std.fmt.bufPrint(
                    &detail_buf,
                    "Executable written, report publish failed: {s}",
                    .{entry.path.?},
                ) catch entry.path.?;
                error_log.logError(io, "patch_executable", @errorName(err), detail);

                var stderr = std.Io.File.stderr().writer(io, &.{});
                try stderr.interface.print("Executable written to {s}, but report {s} could not be published: {s}\n", .{
                    output_path orelse source_path, entry.path.?, @errorName(err),
                });
                return err;
            };
        }
    }

    if (print_summary) {
        var stdout = std.Io.File.stdout().writer(io, &.{});
        try stdout.interface.print(
            "Processed executable strings: total {d}, patched {d} (using padding {d}, " ++
                "relocated {d}), skipped {d} (too long {d}, ambiguous {d}, pointer table {d}, " ++
                "interior reference {d}, lua {d}, comparison {d})\n",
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
        if (show_timings) try stdout.interface.print(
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

/// Rejects occupied report paths and paths shared with another output before publishing the patch.
fn checkUntranslatedPath(
    io: std.Io,
    allocator: std.mem.Allocator,
    path: []const u8,
    source_path: []const u8,
    output_path: ?[]const u8,
    coverage_path: ?[]const u8,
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
    for ([_]?[]const u8{ output_path, coverage_path }) |other_path| {
        const other = other_path orelse continue;
        if (!std.mem.eql(u8, std.fs.path.basename(path), std.fs.path.basename(other))) continue;
        const other_parent = try cwd.realPathFileAlloc(io, std.fs.path.dirname(other) orelse ".", allocator);
        defer allocator.free(other_parent);
        if (std.mem.eql(u8, parent, other_parent)) return error.ConflictingReportPath;
    }

    if (output_path == null) {
        const basename = std.fs.path.basename(path);
        const source_name = std.fs.path.basename(source_path);
        if (std.mem.startsWith(u8, basename, source_name)) {
            const suffix = basename[source_name.len..];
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

test "patch_executable: rejects occupied and aliased untranslated paths before creating a backup" {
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

test "patch_executable: clean restores the original after the first patch fails" {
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
