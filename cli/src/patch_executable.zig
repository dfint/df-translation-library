const std = @import("std");

const library = @import("df_translation_library");

/// Patches an executable in place with a backup, or writes a separate copy.
pub fn patchExecutable(
    io: std.Io,
    allocator: std.mem.Allocator,
    source_path: []const u8,
    dictionary_path: []const u8,
    output_path: ?[]const u8,
    show_timings: bool,
    coverage_path: ?[]const u8,
) !void {
    const cwd = std.Io.Dir.cwd();
    const in_place = output_path == null;
    const stat = try cwd.statFile(io, source_path, .{ .follow_symlinks = !in_place });
    if (stat.kind != .file) return error.InvalidExecutableFile;
    const csv = try cwd.readFileAlloc(io, dictionary_path, allocator, .unlimited);
    defer allocator.free(csv);

    const executable = if (in_place) original: {
        var backup = try library.BackupManager.initKeepingExtension(io, allocator, cwd, source_path);
        defer backup.deinit();
        try backup.backup();
        break :original try backup.readBackup();
    } else try cwd.readFileAlloc(io, source_path, allocator, .unlimited);
    defer allocator.free(executable);

    var timings: library.patch_executable.Timings = .{ .io = io };
    var coverage = if (coverage_path) |path|
        try cwd.createFileAtomic(io, path, .{})
    else
        null;
    defer if (coverage) |*file| file.deinit(io);
    var buffer: [4096]u8 = undefined;
    var report = if (coverage) |*file| file.file.writer(io, &buffer) else null;
    const result = if (report) |*writer|
        try library.patch_executable.patchWithCoverage(
            allocator,
            executable,
            csv,
            if (show_timings) &timings else null,
            &writer.interface,
        )
    else if (show_timings)
        try library.patch_executable.patchWithRelocationTimed(allocator, executable, csv, &timings)
    else
        try library.patch_executable.patchWithRelocation(allocator, executable, csv);
    defer if (result.expanded_image) |image| allocator.free(image);
    const stats = result.stats;
    var output = try cwd.createFileAtomic(io, output_path orelse source_path, .{
        .permissions = stat.permissions,
        .replace = in_place,
    });
    defer output.deinit(io);
    try output.file.writeStreamingAll(io, result.expanded_image orelse executable);
    if (report) |*writer| try writer.interface.flush();
    if (in_place) try output.replace(io) else try output.link(io);
    if (coverage) |*file| try file.link(io);

    var stdout = std.Io.File.stdout().writer(io, &.{});
    try stdout.interface.print(
        "Processed executable strings: total {d}, patched {d} (using padding {d}, relocat" ++
            "ed {d}), skipped {d} (too long {d}, ambiguous {d}, pointer table {d})\n",
        .{
            stats.total(),
            stats.patched,
            stats.patched_with_padding,
            stats.relocated,
            stats.skipped(),
            stats.too_long,
            stats.ambiguous,
            stats.pointer_table,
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
        "Patch timings (ms): references {d}, traces {d}, intersections {d}, planning {d}\n",
        .{
            timings.references.toMilliseconds(),
            timings.traces.toMilliseconds(),
            timings.intersections.toMilliseconds(),
            timings.planning.toMilliseconds(),
        },
    );
}
