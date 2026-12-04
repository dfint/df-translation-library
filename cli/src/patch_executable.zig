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

/// Holds an exclusive lock shared by patch and restore until the caller closes the returned file.
pub fn lockExecutable(
    io: std.Io,
    allocator: std.mem.Allocator,
    directory: std.Io.Dir,
    source_path: []const u8,
) !std.Io.File {
    const lock_path = try std.fmt.allocPrint(allocator, "{s}.bak.lock", .{source_path});
    defer allocator.free(lock_path);
    // Keep the file in place so processes waiting for its lock use the same file as new callers.
    return directory.createFile(io, lock_path, .{ .truncate = false, .lock = .exclusive });
}

/// Streams the current executable into a digest without allocating a second executable buffer.
fn executableDigest(io: std.Io, directory: std.Io.Dir, source_path: []const u8) !Digest {
    const file = try directory.openFile(io, source_path, .{ .follow_symlinks = false, .allow_directory = false });
    defer file.close(io);
    if ((try file.stat(io)).kind != .file) return error.InvalidExecutableFile;
    var hash = Sha256.init(.{});
    var buffer: [64 * 1024]u8 = undefined;
    var offset: u64 = 0;
    while (true) {
        const count = try file.readPositionalAll(io, &buffer, offset);
        hash.update(buffer[0..count]);
        if (count < buffer.len) return hash.finalResult();
        offset += count;
    }
}

/// Rejects a source that disappeared or changed after the patch's initial verification.
fn verifyUnchanged(io: std.Io, directory: std.Io.Dir, source_path: []const u8, expected: Digest) !void {
    const actual = executableDigest(io, directory, source_path) catch |err| switch (err) {
        error.FileNotFound, error.InvalidExecutableFile => return error.ExecutableChangedDuringPatch,
        else => return err,
    };
    if (!std.mem.eql(u8, &actual, &expected)) return error.ExecutableChangedDuringPatch;
}

/// Publishes into a vacant path and retains the displaced executable if it cannot safely be restored.
fn publishExecutable(
    io: std.Io,
    directory: std.Io.Dir,
    source: []const u8,
    displaced: []const u8,
    expected: Digest,
    output: *std.Io.File.Atomic,
) !void {
    directory.createDir(io, displaced, .default_dir) catch |err| switch (err) {
        error.PathAlreadyExists => return error.ExecutableRecoveryPending,
        else => return err,
    };
    defer directory.deleteDir(io, displaced) catch |err| switch (err) {
        error.DirNotEmpty => {},
        else => std.log.warn("Could not remove recovery directory {s}: {s}", .{ displaced, @errorName(err) }),
    };
    const recovery = try directory.openDir(io, displaced, .{});
    defer recovery.close(io);
    const saved = "executable";
    // The recovery directory is newly created. A regular rename moves the source in one operation
    // even on filesystems where a non-replacing rename falls back to hard-linking and unlinking.
    directory.rename(source, recovery, saved, io) catch |err| switch (err) {
        error.FileNotFound => return error.ExecutableChangedDuringPatch,
        else => return err,
    };
    {
        errdefer restoreDisplaced(io, directory, source, recovery, saved) catch |err| {
            std.log.warn("Could not restore {s} from recovery directory {s}: {s}", .{
                source,
                displaced,
                @errorName(err),
            });
        };
        try verifyUnchanged(io, recovery, saved, expected);
        output.link(io) catch |err| switch (err) {
            error.PathAlreadyExists => return error.ExecutableChangedDuringPatch,
            else => return err,
        };
    }
    try recovery.deleteFile(io, saved);
}

/// Restores the displaced file only if the executable path still has no occupant.
fn restoreDisplaced(
    io: std.Io,
    directory: std.Io.Dir,
    source: []const u8,
    recovery: std.Io.Dir,
    saved: []const u8,
) !void {
    try recovery.hardLink(saved, directory, source, io, .{ .follow_symlinks = false });
    try recovery.deleteFile(io, saved);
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
    const lock = if (in_place) try lockExecutable(io, allocator, cwd, source_path) else null;
    defer if (lock) |file| file.close(io);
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
        identity.original = digest(executable);
        identity.previous = try executableDigest(io, cwd, source_path);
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
    var output = try cwd.createFileAtomic(io, output_path orelse source_path, .{ .permissions = stat.permissions });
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
        const displaced = try std.fmt.allocPrint(allocator, "{s}.patch-recovery", .{source_path});
        defer allocator.free(displaced);
        try verifyUnchanged(io, cwd, source_path, identity.previous);
        try state.replace(io);
        try publishExecutable(
            io,
            cwd,
            source_path,
            displaced,
            identity.previous,
            &output,
        );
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

test "patch_executable: serializes executable changes on the persistent lock file" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();

    const lock_path = "game.bak.lock";
    {
        const lock = try lockExecutable(io, allocator, temp.dir, "game");
        defer lock.close(io);
        try std.testing.expectError(error.WouldBlock, temp.dir.createFile(io, lock_path, .{
            .truncate = false,
            .lock = .exclusive,
            .lock_nonblocking = true,
        }));
    }
    const next = try lockExecutable(io, allocator, temp.dir, "game");
    defer next.close(io);
    try std.testing.expectEqual(std.Io.File.Kind.file, (try next.stat(io)).kind);
}

test "patch_executable: rejects changed or missing executables before publishing a patch" {
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();

    const before = "original executable";
    const after = "new game executable";
    const path = "game";
    try temp.dir.writeFile(io, .{ .sub_path = path, .data = before });
    try verifyUnchanged(io, temp.dir, path, digest(before));
    try temp.dir.writeFile(io, .{ .sub_path = path, .data = after });
    try std.testing.expectError(
        error.ExecutableChangedDuringPatch,
        verifyUnchanged(io, temp.dir, path, digest(before)),
    );
    try temp.dir.deleteFile(io, path);
    try std.testing.expectError(
        error.ExecutableChangedDuringPatch,
        verifyUnchanged(io, temp.dir, path, digest(before)),
    );
}

test "patch_executable: publishes only over the expected executable" {
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();

    const source = "dwarfort";
    const recovery = "dwarfort.patch-recovery";
    try temp.dir.writeFile(io, .{ .sub_path = source, .data = "new build" });
    {
        var output = try temp.dir.createFileAtomic(io, source, .{});
        defer output.deinit(io);
        try output.file.writeStreamingAll(io, "old patch");
        try std.testing.expectError(error.ExecutableChangedDuringPatch, publishExecutable(
            io,
            temp.dir,
            source,
            recovery,
            digest("old build"),
            &output,
        ));
    }
    try verifyUnchanged(io, temp.dir, source, digest("new build"));
    try std.testing.expectError(error.FileNotFound, temp.dir.statFile(io, recovery, .{}));

    var output = try temp.dir.createFileAtomic(io, source, .{});
    defer output.deinit(io);
    try output.file.writeStreamingAll(io, "new patch");
    try publishExecutable(
        io,
        temp.dir,
        source,
        recovery,
        digest("new build"),
        &output,
    );
    try verifyUnchanged(io, temp.dir, source, digest("new patch"));
    try std.testing.expectError(error.FileNotFound, temp.dir.statFile(io, recovery, .{}));
}
