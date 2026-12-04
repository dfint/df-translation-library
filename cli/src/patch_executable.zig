const std = @import("std");

const library = @import("df_translation_library");

const Sha256 = std.crypto.hash.sha2.Sha256;
const Digest = [Sha256.digest_length]u8;
const PatchIdentity = struct {
    original: Digest,
    previous: Digest,
    next: Digest,
};

/// Computes a content identity for an executable image.
fn digest(bytes: []const u8) Digest {
    // SAFETY: Sha256.hash writes the entire digest.
    var result: Digest = undefined;
    Sha256.hash(bytes, &result, .{});
    return result;
}

/// Accepts the original image or a patched image recorded for this exact backup.
fn verifyCurrent(
    io: std.Io,
    cwd: std.Io.Dir,
    identity_path: []const u8,
    original: Digest,
    current: Digest,
) !void {
    if (std.mem.eql(u8, &current, &original)) return;
    var bytes: [@sizeOf(PatchIdentity) + 1]u8 = undefined;
    const file = cwd.openFile(io, identity_path, .{}) catch |err| switch (err) {
        error.FileNotFound => return error.ExecutableBackupMismatch,
        else => return err,
    };
    defer file.close(io);
    const size = try file.readPositionalAll(io, &bytes, 0);
    if (size != @sizeOf(PatchIdentity)) return error.ExecutableBackupMismatch;
    const saved = std.mem.bytesToValue(PatchIdentity, bytes[0..@sizeOf(PatchIdentity)]);
    if (!std.mem.eql(u8, &saved.original, &original) or
        (!std.mem.eql(u8, &current, &saved.previous) and !std.mem.eql(u8, &current, &saved.next)))
        return error.ExecutableBackupMismatch;
}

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

    const identity_path = if (in_place) try std.fmt.allocPrint(allocator, "{s}.bak.patch-id", .{source_path}) else null;
    defer if (identity_path) |path| allocator.free(path);
    const executable = if (identity_path != null) original: {
        var backup = try library.BackupManager.initKeepingExtension(io, allocator, cwd, source_path);
        defer backup.deinit();
        try backup.backup();
        break :original try backup.readBackup();
    } else try cwd.readFileAlloc(io, source_path, allocator, .unlimited);
    defer allocator.free(executable);
    // SAFETY: The in-place branch initializes each field before the identity is stored.
    var identity: PatchIdentity = undefined;
    if (identity_path) |path| {
        const current = try cwd.readFileAlloc(io, source_path, allocator, .unlimited);
        defer allocator.free(current);
        identity.original = digest(executable);
        identity.previous = digest(current);
        verifyCurrent(
            io,
            cwd,
            path,
            identity.original,
            identity.previous,
        ) catch |err| {
            if (err == error.ExecutableBackupMismatch) {
                var stderr = std.Io.File.stderr().writer(io, &.{});
                try stderr.interface.print(
                    "The executable does not match its backup or recorded patch. " ++
                        "If this is a new game build, move its old .bak aside before patching. " ++
                        "For an older patch of the same build, restore the .bak first.\n",
                    .{},
                );
            }
            return err;
        };
    }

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
    const patched = result.expanded_image orelse executable;
    try output.file.writeStreamingAll(io, patched);
    if (report) |*writer| try writer.interface.flush();
    if (identity_path) |path| {
        identity.next = digest(patched);
        // Keep both digests so a failed executable replacement can be retried.
        var state = try cwd.createFileAtomic(io, path, .{ .replace = true });
        defer state.deinit(io);
        try state.file.writeStreamingAll(io, std.mem.asBytes(&identity));
        try state.replace(io);
        try output.replace(io);
    } else try output.link(io);
    if (coverage) |*file| file.link(io) catch |err| {
        var stderr = std.Io.File.stderr().writer(io, &.{});
        try stderr.interface.print(
            "Executable written to {s}, but coverage report {s} could not be published: {s}\n",
            .{ output_path orelse source_path, coverage_path.?, @errorName(err) },
        );
        return err;
    };

    var stdout = std.Io.File.stdout().writer(io, &.{});
    try stdout.interface.print(
        "Processed executable strings: total {d}, patched {d} (using padding {d}, relocat" ++
            "ed {d}), skipped {d} (too long {d}, ambiguous {d}, pointer table {d}, interior reference {d})\n",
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

test "patch_executable: rejects invalid identity files and accepts the original without one" {
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();

    const path = "game.bak.patch-id";
    const original = digest("original");
    const patched = digest("patched");
    try verifyCurrent(
        io,
        temp.dir,
        path,
        original,
        original,
    );
    try std.testing.expectError(error.ExecutableBackupMismatch, verifyCurrent(
        io,
        temp.dir,
        path,
        original,
        patched,
    ));

    const wrong: PatchIdentity = .{ .original = digest("another build"), .previous = patched, .next = patched };
    const complete = std.mem.asBytes(&wrong);
    var oversized: [@sizeOf(PatchIdentity) + 1]u8 = @splat(0);
    @memcpy(oversized[0..complete.len], complete);
    const invalid_files = [_][]const u8{ complete[0 .. complete.len - 1], &oversized, complete };
    for (invalid_files) |data| {
        try temp.dir.writeFile(io, .{ .sub_path = path, .data = data });
        try std.testing.expectError(
            error.ExecutableBackupMismatch,
            verifyCurrent(
                io,
                temp.dir,
                path,
                original,
                patched,
            ),
        );
    }
}

test "patch_executable: published identity allows a retry before or after replacement" {
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();

    const path = "game.bak.patch-id";
    const identity: PatchIdentity = .{
        .original = digest("original"),
        .previous = digest("previous patch"),
        .next = digest("next patch"),
    };
    try temp.dir.writeFile(io, .{ .sub_path = path, .data = std.mem.asBytes(&identity) });
    // The source still has the previous digest when writing the identity succeeded but replacement failed.
    try verifyCurrent(
        io,
        temp.dir,
        path,
        identity.original,
        identity.previous,
    );
    try verifyCurrent(
        io,
        temp.dir,
        path,
        identity.original,
        identity.next,
    );
    try std.testing.expectError(
        error.ExecutableBackupMismatch,
        verifyCurrent(
            io,
            temp.dir,
            path,
            identity.original,
            digest("updated game"),
        ),
    );
}
