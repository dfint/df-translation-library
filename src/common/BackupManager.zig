//! Backup manager: creates a backup of a file in the current directory, can restore file contents from backup.

const std = @import("std");

const testing_utils = @import("../testing/testing_utils.zig");
const TestDataEntry = testing_utils.TestDataEntry;

io: std.Io,
allocator: std.mem.Allocator,
backup_dir: std.Io.Dir,
source_filename: []const u8,
backup_filename_buffer: std.ArrayList(u8),

const Self = @This();

/// Initialize backup manager
pub fn init(io: std.Io, allocator: std.mem.Allocator, directory: std.Io.Dir, filename: []const u8) !Self {
    return initWithStem(
        io,
        allocator,
        directory,
        filename,
        getFileNameStem(filename),
    );
}

/// Initializes the manager with a backup name that retains the original extension.
pub fn initKeepingExtension(
    io: std.Io,
    allocator: std.mem.Allocator,
    directory: std.Io.Dir,
    filename: []const u8,
) !Self {
    return initWithStem(
        io,
        allocator,
        directory,
        filename,
        filename,
    );
}

/// Initializes the manager with the basename to use before the .bak suffix.
fn initWithStem(
    io: std.Io,
    allocator: std.mem.Allocator,
    directory: std.Io.Dir,
    filename: []const u8,
    stem: []const u8,
) !Self {
    return .{
        .io = io,
        .allocator = allocator,
        .source_filename = filename,
        .backup_dir = directory,
        .backup_filename_buffer = try getBackupFileName(allocator, stem),
    };
}

/// Deinitialize backup manager.
pub fn deinit(self: *Self) void {
    self.backup_filename_buffer.deinit(self.allocator);
}

/// Appends the .bak suffix to the selected backup basename.
fn getBackupFileName(allocator: std.mem.Allocator, stem: []const u8) !std.ArrayList(u8) {
    var backup_file_name = try std.ArrayList(u8).initCapacity(allocator, stem.len + ".bak".len);
    backup_file_name.appendSliceAssumeCapacity(stem);
    backup_file_name.appendSliceAssumeCapacity(".bak");
    return backup_file_name;
}

/// Remove extension from a file name. Only last extension is removed (split by the last "." character).
fn getFileNameStem(file_name: []const u8) []const u8 {
    const last_dot_index = std.mem.lastIndexOf(u8, file_name, ".") orelse file_name.len;
    return if (last_dot_index > 0) file_name[0..last_dot_index] else file_name;
}

/// Checks for an existing regular backup without following symlinks.
fn hasBackup(self: Self) !bool {
    const stat = self.backup_dir.statFile(self.io, self.backup_filename_buffer.items, .{
        .follow_symlinks = false,
    }) catch |err| switch (err) {
        error.FileNotFound => return false,
        else => return err,
    };
    if (stat.kind != .file) return error.InvalidBackupFile;
    return true;
}

/// Creates a backup without replacing an existing regular backup file.
pub fn backup(self: Self) !void {
    if (try self.hasBackup()) return;
    try self.copySourceToBackup(false);
}

const StagedBackup = struct {
    atomic: std.Io.File.Atomic,
    digest: Digest,
};

/// Stages the current source file into an atomic backup and computes its SHA-256 from the copied bytes.
fn stageSourceBackup(self: Self, replace: bool) !StagedBackup {
    const stat = try self.backup_dir.statFile(self.io, self.source_filename, .{ .follow_symlinks = false });
    if (stat.kind != .file) return error.InvalidBackupFile;
    const file = try self.backup_dir.openFile(self.io, self.source_filename, .{
        .follow_symlinks = false,
        .allow_directory = false,
    });
    defer file.close(self.io);
    const opened = try file.stat(self.io);
    if (opened.kind != .file) return error.InvalidBackupFile;
    var atomic = try self.backup_dir.createFileAtomic(self.io, self.backup_filename_buffer.items, .{
        .permissions = opened.permissions,
        .replace = replace,
    });
    errdefer atomic.deinit(self.io);
    const staged_digest = try copyAndHashToAtomic(self.io, file, &atomic, opened.permissions);
    return .{ .atomic = atomic, .digest = staged_digest };
}

/// Atomically creates or replaces the backup from the open source.
fn copySourceToBackup(self: Self, replace: bool) !void {
    var staged = try self.stageSourceBackup(replace);
    defer staged.atomic.deinit(self.io);
    if (replace) try staged.atomic.replace(self.io) else try staged.atomic.link(self.io);
}

/// Atomically writes a PatchIdentity record to the sidecar file.
fn writeIdentity(self: Self, path: []const u8, identity: PatchIdentity, replace: bool) !void {
    var state = try self.backup_dir.createFileAtomic(self.io, path, .{ .replace = replace });
    defer state.deinit(self.io);
    try state.file.writeStreamingAll(self.io, std.mem.asBytes(&identity));
    if (replace) try state.replace(self.io) else try state.link(self.io);
}

/// Returns whether the existing backup and identity still match the current target file.
pub fn isBackupCurrent(self: Self) !bool {
    if (!try self.hasBackup()) return false;
    const current = try fileDigest(self.io, self.backup_dir, self.source_filename);
    const path = try self.sidecar(".bak.patch-id");
    defer self.allocator.free(path);
    const saved = readIdentity(self.io, self.backup_dir, path) catch |err| switch (err) {
        error.FileNotFound => {
            const backup_digest = try fileDigest(self.io, self.backup_dir, self.backup_filename_buffer.items);
            return std.mem.eql(u8, &current, &backup_digest);
        },
        else => return err,
    };
    if (!matches(saved, current)) return false;
    const backup_digest = try fileDigest(self.io, self.backup_dir, self.backup_filename_buffer.items);
    return std.mem.eql(u8, &saved.original, &backup_digest);
}

/// Reuses a matching backup or creates/replaces the backup and identity from a staged source snapshot.
pub fn createTranslationBackup(self: Self) !void {
    const recovery = try self.sidecar(".patch-recovery");
    defer self.allocator.free(recovery);
    try self.ensureNoRecovery(recovery);
    const has_backup = try self.hasBackup();
    const path = try self.sidecar(".bak.patch-id");
    defer self.allocator.free(path);
    // An interrupted first backup can leave just the identity. Validate it before retrying.
    const saved = readIdentity(self.io, self.backup_dir, path) catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };
    if (has_backup) {
        const current = try fileDigest(self.io, self.backup_dir, self.source_filename);
        const backup_digest = try fileDigest(self.io, self.backup_dir, self.backup_filename_buffer.items);
        if (saved) |identity| {
            if (matches(identity, current)) {
                if (std.mem.eql(u8, &identity.original, &backup_digest)) return;
                if (std.mem.eql(u8, &current, &identity.original)) {
                    var staged = try self.stageSourceBackup(true);
                    defer staged.atomic.deinit(self.io);
                    if (!std.mem.eql(u8, &staged.digest, &identity.original)) return error.ExecutableBackupMismatch;
                    try staged.atomic.replace(self.io);
                    return;
                }
                return error.ExecutableBackupMismatch;
            }
        } else if (std.mem.eql(u8, &current, &backup_digest)) {
            return;
        }
    }
    var staged = try self.stageSourceBackup(has_backup);
    defer staged.atomic.deinit(self.io);
    if (!has_backup and saved != null) {
        if (!std.mem.eql(u8, &staged.digest, &saved.?.original)) return error.ExecutableBackupMismatch;
    } else {
        const fresh: PatchIdentity = .{
            .original = staged.digest,
            .previous = staged.digest,
            .next = staged.digest,
        };
        try self.writeIdentity(path, fresh, has_backup);
    }
    if (has_backup) try staged.atomic.replace(self.io) else try staged.atomic.link(self.io);
}

/// Reads a regular backup file into a buffer owned by the caller.
pub fn readBackup(self: Self) ![]u8 {
    const file = try self.openRegularBackup();
    defer file.close(self.io);
    var buffer: [4096]u8 = undefined;
    var reader = file.reader(self.io, &buffer);
    return reader.interface.allocRemaining(self.allocator, .unlimited) catch |err| switch (err) {
        error.ReadFailed => return reader.err.?,
        else => return err,
    };
}

/// Opens the backup without following symlinks and checks the opened file before use.
fn openRegularBackup(self: Self) !std.Io.File {
    if (!try self.hasBackup()) return error.FileNotFound;
    const file = self.backup_dir.openFile(self.io, self.backup_filename_buffer.items, .{
        .follow_symlinks = false,
        .allow_directory = false,
    }) catch |err| switch (err) {
        error.SymLinkLoop, error.IsDir => return error.InvalidBackupFile,
        else => return err,
    };
    errdefer file.close(self.io);
    if ((try file.stat(self.io)).kind != .file) return error.InvalidBackupFile;
    return file;
}

/// Restores a target from its adjacent .bak under the same lock used by in-place translation.
pub fn restoreAdjacent(io: std.Io, allocator: std.mem.Allocator, dir: std.Io.Dir, target: []const u8) !void {
    var manager = try Self.initKeepingExtension(io, allocator, dir, target);
    defer manager.deinit();
    const held = try manager.lock();
    defer held.close(io);
    try manager.restoreReplacing();
}

/// Atomically restores the original contents and permissions from an opened regular backup.
/// When a PatchIdentity sidecar exists, refuses to overwrite a target that changed outside translation.
pub fn restoreReplacing(self: Self) !void {
    const recovery = try self.sidecar(".patch-recovery");
    defer self.allocator.free(recovery);
    try self.ensureNoRecovery(recovery);
    const file = try self.openRegularBackup();
    defer file.close(self.io);
    const existing = self.backup_dir.statFile(self.io, self.source_filename, .{
        .follow_symlinks = false,
    }) catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };
    if (existing) |target| {
        if (target.kind != .file) return error.InvalidRestoreTarget;
    }
    const path = try self.sidecar(".bak.patch-id");
    defer self.allocator.free(path);
    const saved = readIdentity(self.io, self.backup_dir, path) catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };
    const expected: ?Digest = if (saved) |identity| blk: {
        if (existing != null) {
            const current = try fileDigest(self.io, self.backup_dir, self.source_filename);
            if (!matches(identity, current)) return error.ExecutableBackupMismatch;
            break :blk current;
        }
        break :blk null;
    } else null;
    if (saved == null and existing != null) {
        _ = try self.copyWithPermissions(file, self.source_filename, true);
        return;
    }
    const stat = try file.stat(self.io);
    var output = try self.backup_dir.createFileAtomic(self.io, self.source_filename, .{
        .permissions = stat.permissions,
    });
    defer output.deinit(self.io);
    const staged_digest = try copyAndHashToAtomic(self.io, file, &output, stat.permissions);
    if (saved) |identity| {
        if (!std.mem.eql(u8, &identity.original, &staged_digest)) return error.ExecutableBackupMismatch;
    }
    if (expected) |current| {
        try publishFile(
            self.io,
            self.backup_dir,
            self.source_filename,
            recovery,
            current,
            &output,
        );
    } else {
        try output.link(self.io);
    }
}

/// Copies contents and permissions from an open file into an atomic output and returns the copied SHA-256.
fn copyAndHashToAtomic(
    io: std.Io,
    file: std.Io.File,
    output: *std.Io.File.Atomic,
    permissions: std.Io.File.Permissions,
) !Digest {
    var hash = Sha256.init(.{});
    var buffer: [64 * 1024]u8 = undefined;
    var offset: u64 = 0;
    while (true) {
        const count = try file.readPositionalAll(io, &buffer, offset);
        if (count > 0) {
            hash.update(buffer[0..count]);
            try output.file.writeStreamingAll(io, buffer[0..count]);
            offset += count;
        }
        if (count < buffer.len) break;
    }
    try output.file.setPermissions(io, permissions);
    return hash.finalResult();
}

/// Copies contents and permissions from the same open file before publishing the destination.
fn copyWithPermissions(self: Self, file: std.Io.File, path: []const u8, replace: bool) !void {
    const stat = try file.stat(self.io);
    var output = try self.backup_dir.createFileAtomic(self.io, path, .{
        .permissions = stat.permissions,
        .replace = replace,
    });
    defer output.deinit(self.io);
    _ = try copyAndHashToAtomic(self.io, file, &output, stat.permissions);
    if (replace) try output.replace(self.io) else try output.link(self.io);
}

/// Restores a managed file and removes its backup and identity while holding the target lock.
pub fn clean(self: Self) !void {
    const held = try self.lock();
    defer held.close(self.io);
    const dir = self.backup_dir;
    const path = try self.sidecar(".bak.patch-id");
    defer self.allocator.free(path);
    const recovery = try self.sidecar(".patch-recovery");
    defer self.allocator.free(recovery);
    try self.ensureNoRecovery(recovery);
    const identity = readIdentity(self.io, dir, path) catch |err| switch (err) {
        error.FileNotFound => return,
        else => return err,
    };
    const current = fileDigest(self.io, dir, self.source_filename) catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };
    if (current) |value| {
        if (!matches(identity, value)) return error.ExecutableBackupMismatch;
    }
    const original = self.readBackup() catch |err| switch (err) {
        error.FileNotFound => {
            // A previous cleanup may have removed the backup after restoring the file.
            if (current == null or !std.mem.eql(u8, &identity.original, &current.?)) return err;
            return dir.deleteFile(self.io, path);
        },
        else => return err,
    };
    defer self.allocator.free(original);
    if (!std.mem.eql(u8, &identity.original, &digest(original))) return error.ExecutableBackupMismatch;
    const stat = try dir.statFile(self.io, self.backup_filename_buffer.items, .{ .follow_symlinks = false });
    var output = try dir.createFileAtomic(self.io, self.source_filename, .{
        .permissions = stat.permissions,
    });
    defer output.deinit(self.io);
    try output.file.writeStreamingAll(self.io, original);
    try output.file.setPermissions(self.io, stat.permissions);
    if (current) |expected| {
        try publishFile(
            self.io,
            dir,
            self.source_filename,
            recovery,
            expected,
            &output,
        );
    } else try output.link(self.io);
    try dir.deleteFile(self.io, self.backup_filename_buffer.items);
    try dir.deleteFile(self.io, path);
}

/// Restore file from backup.
pub fn restore(self: Self) !void {
    _ = try self.backup_dir.updateFile(
        self.io,
        self.backup_filename_buffer.items,
        self.backup_dir,
        self.source_filename,
        .{},
    );
}

test "BackupManager: getBackupFileName returns a .bak filename" {
    const allocator = std.testing.allocator;

    const data = [_]TestDataEntry([]const u8, []const u8){
        .{ .input = "test.txt", .expected = "test.bak" },
        .{ .input = "test", .expected = "test.bak" },
        .{ .input = "some.file.txt", .expected = "some.file.bak" },
        .{ .input = ".somefile", .expected = ".somefile.bak" },
    };

    for (data) |row| {
        var backup_path = try Self.getBackupFileName(allocator, getFileNameStem(row.input));
        defer backup_path.deinit(allocator);
        try std.testing.expectEqualStrings(row.expected, backup_path.items);
    }
}

test "BackupManager: getFileNameStem removes the extension" {
    const data = [_]TestDataEntry([]const u8, []const u8){
        .{ .input = "test.txt", .expected = "test" },
        .{ .input = "test", .expected = "test" },
        .{ .input = "some.file.txt", .expected = "some.file" },
        .{ .input = ".somefile", .expected = ".somefile" },
    };

    for (data) |row| {
        const backup_name = Self.getFileNameStem(row.input);
        try std.testing.expectEqualStrings(row.expected, backup_name);
    }
}

test "BackupManager: full test" {
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();

    const directory = temp.dir;
    const source_file_name = "file.txt";
    const file_contents = "Hello, world!";
    try directory.writeFile(io, .{ .sub_path = source_file_name, .data = file_contents });

    const allocator = std.testing.allocator;
    var backup_manager = try Self.init(io, allocator, directory, source_file_name);
    defer backup_manager.deinit();

    try backup_manager.backup();

    const actual_content = try backup_manager.readBackup();
    defer allocator.free(actual_content);

    try std.testing.expectEqualStrings(file_contents, actual_content);

    try directory.writeFile(io, .{ .sub_path = source_file_name, .data = "Modified" });

    try backup_manager.backup();
    try backup_manager.restore();
    const restored_content = try directory.readFileAlloc(
        io,
        source_file_name,
        allocator,
        .unlimited,
    );
    defer allocator.free(restored_content);

    try std.testing.expectEqualStrings(file_contents, restored_content);
}

test "BackupManager: preserves group-write and execute permissions in the backup and translated file" {
    const builtin = @import("builtin");
    if (builtin.os.tag != .linux) return error.SkipZigTest;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    const permissions: std.Io.File.Permissions = .fromMode(0o775);
    const file = try temp.dir.createFile(io, "game", .{});
    defer file.close(io);
    try file.setPermissions(io, permissions);
    var manager = try Self.initKeepingExtension(io, std.testing.allocator, temp.dir, "game");
    defer manager.deinit();
    try manager.backup();
    const saved = try temp.dir.statFile(io, "game.bak", .{});
    try std.testing.expectEqual(permissions.toMode(), saved.permissions.toMode() & 0o7777);

    const identity = try manager.identify("");
    try manager.publishTranslation(identity, "translated");
    const installed = try temp.dir.statFile(io, "game", .{});
    try std.testing.expectEqual(permissions.toMode(), installed.permissions.toMode() & 0o7777);
}

test "BackupManager: readBackup returns the saved file contents" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();

    try temp.dir.writeFile(io, .{ .sub_path = "file.txt.bak", .data = "Original contents" });
    var manager = try Self.initKeepingExtension(io, allocator, temp.dir, "file.txt");
    defer manager.deinit();

    const contents = try manager.readBackup();
    defer allocator.free(contents);
    try std.testing.expectEqualStrings("Original contents", contents);
}

test "BackupManager: readBackup reports a missing backup" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();

    var manager = try Self.initKeepingExtension(io, allocator, temp.dir, "file.txt");
    defer manager.deinit();

    try std.testing.expectError(error.FileNotFound, manager.readBackup());
}

test "BackupManager: readBackup rejects a backup directory" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();

    try temp.dir.createDir(io, "file.txt.bak", .default_dir);
    var manager = try Self.initKeepingExtension(io, allocator, temp.dir, "file.txt");
    defer manager.deinit();

    try std.testing.expectError(error.InvalidBackupFile, manager.readBackup());
}

test "BackupManager: restoreReplacing copies an adjacent backup and keeps it for subsequent restores" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();

    const target = "Dwarf Fortress.exe";
    const backup_path = target ++ ".bak";
    const original = "Original\x00contents";
    try temp.dir.writeFile(io, .{ .sub_path = target, .data = "Patched contents" });
    var manager = try Self.initKeepingExtension(io, allocator, temp.dir, target);
    defer manager.deinit();

    try std.testing.expectError(error.FileNotFound, manager.restoreReplacing());
    try temp.dir.writeFile(io, .{ .sub_path = backup_path, .data = original });

    for (0..2) |iteration| {
        if (iteration != 0) try temp.dir.deleteFile(io, target);
        try restoreAdjacent(io, allocator, temp.dir, target);
        const restored = try temp.dir.readFileAlloc(io, target, allocator, .unlimited);
        defer allocator.free(restored);
        try std.testing.expectEqualStrings(original, restored);
    }
    const saved = try manager.readBackup();
    defer allocator.free(saved);
    try std.testing.expectEqualStrings(original, saved);
}

test "BackupManager: executable restore rejects a backup symlink" {
    const allocator = std.testing.allocator;
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();

    try temp.dir.writeFile(io, .{ .sub_path = "dwarfort", .data = "patched" });
    try temp.dir.writeFile(io, .{ .sub_path = "other", .data = "unexpected" });
    temp.dir.symLink(io, "other", "dwarfort.bak", .{}) catch |err| switch (err) {
        error.AccessDenied => return error.SkipZigTest,
        else => return err,
    };
    var manager = try Self.initKeepingExtension(io, allocator, temp.dir, "dwarfort");
    defer manager.deinit();

    try std.testing.expectError(error.InvalidBackupFile, manager.restoreReplacing());
    const contents = try temp.dir.readFileAlloc(io, "dwarfort", allocator, .unlimited);
    defer allocator.free(contents);
    try std.testing.expectEqualStrings("patched", contents);
}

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
fn lockFile(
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

/// Streams an already opened regular file into a SHA-256 digest without allocating a second buffer.
fn fileDigestOpen(io: std.Io, file: std.Io.File) !Digest {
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

/// Streams the current executable into a digest without allocating a second executable buffer.
fn fileDigest(io: std.Io, directory: std.Io.Dir, source_path: []const u8) !Digest {
    const stat = try directory.statFile(io, source_path, .{ .follow_symlinks = false });
    if (stat.kind != .file) return error.InvalidExecutableFile;
    const file = try directory.openFile(io, source_path, .{ .follow_symlinks = false, .allow_directory = false });
    defer file.close(io);
    if ((try file.stat(io)).kind != .file) return error.InvalidExecutableFile;
    return fileDigestOpen(io, file);
}

/// Rejects a source that disappeared or changed after the patch's initial verification.
fn verifyUnchanged(io: std.Io, directory: std.Io.Dir, source_path: []const u8, expected: Digest) !void {
    const actual = fileDigest(io, directory, source_path) catch |err| switch (err) {
        error.FileNotFound, error.InvalidExecutableFile => return error.ExecutableChangedDuringPatch,
        else => return err,
    };
    if (!std.mem.eql(u8, &actual, &expected)) return error.ExecutableChangedDuringPatch;
}

/// Publishes into a vacant path and retains the displaced executable if it cannot safely be restored.
fn publishFile(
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
    const saved = readIdentity(io, cwd, identity_path) catch |err| switch (err) {
        error.FileNotFound => {
            if (std.mem.eql(u8, &current, &original)) return;
            return error.ExecutableBackupMismatch;
        },
        else => return err,
    };
    if (!std.mem.eql(u8, &saved.original, &original) or !matches(saved, current)) return error.ExecutableBackupMismatch;
}

/// Checks all installed versions recorded for one backup.
fn matches(saved: PatchIdentity, current: Digest) bool {
    return std.mem.eql(u8, &current, &saved.original) or std.mem.eql(u8, &current, &saved.previous) or
        std.mem.eql(u8, &current, &saved.next);
}

/// Reads exactly one identity record from a regular metadata file.
fn readIdentity(io: std.Io, dir: std.Io.Dir, path: []const u8) !PatchIdentity {
    const stat = try dir.statFile(io, path, .{ .follow_symlinks = false });
    if (stat.kind != .file) return error.InvalidBackupFile;
    var bytes: [@sizeOf(PatchIdentity) + 1]u8 = undefined;
    const file = try dir.openFile(io, path, .{ .follow_symlinks = false, .allow_directory = false });
    defer file.close(io);
    if ((try file.stat(io)).kind != .file) return error.InvalidBackupFile;
    const size = try file.readPositionalAll(io, &bytes, 0);
    if (size != @sizeOf(PatchIdentity)) return error.ExecutableBackupMismatch;
    return std.mem.bytesToValue(PatchIdentity, bytes[0..@sizeOf(PatchIdentity)]);
}

/// Locks this target across translation, restoration and cleanup.
pub fn lock(self: Self) !std.Io.File {
    return lockFile(self.io, self.allocator, self.backup_dir, self.source_filename);
}

/// Records the original and installed content digests before translation mutates its input.
pub fn identify(self: Self, original: []const u8) !PatchIdentity {
    const path = try self.sidecar(".bak.patch-id");
    defer self.allocator.free(path);
    const previous = try fileDigest(self.io, self.backup_dir, self.source_filename);
    const identity: PatchIdentity = .{ .original = digest(original), .previous = previous, .next = previous };
    try verifyCurrent(
        self.io,
        self.backup_dir,
        path,
        identity.original,
        previous,
    );
    return identity;
}

/// Allocates an adjacent metadata or recovery path.
fn sidecar(self: Self, suffix: []const u8) ![]u8 {
    return std.mem.concat(self.allocator, u8, &.{ self.source_filename, suffix });
}

/// Refuses to modify a file with an unresolved publication.
pub fn ensureNoRecovery(self: Self, path: []const u8) !void {
    _ = self.backup_dir.statFile(self.io, path, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => return,
        else => return err,
    };
    return error.ExecutableRecoveryPending;
}

/// Records both possible installed versions before publishing a prepared replacement.
pub fn publish(self: Self, before: PatchIdentity, bytes: []const u8, output: *std.Io.File.Atomic) !void {
    var identity = before;
    identity.next = digest(bytes);
    try self.publishPrepared(identity, output);
}

/// Publishes translated bytes, preparing a replacement only when the installed contents differ.
pub fn publishTranslation(self: Self, before: PatchIdentity, bytes: []const u8) !void {
    var identity = before;
    identity.next = digest(bytes);
    if (std.mem.eql(u8, &identity.previous, &identity.next)) {
        return self.publishPrepared(identity, null);
    }
    const stat = try self.backup_dir.statFile(self.io, self.source_filename, .{ .follow_symlinks = false });
    var output = try self.backup_dir.createFileAtomic(self.io, self.source_filename, .{
        .permissions = stat.permissions,
    });
    defer output.deinit(self.io);
    try output.file.writeStreamingAll(self.io, bytes);
    try output.file.setPermissions(self.io, stat.permissions);
    try self.publishPrepared(identity, &output);
}

/// Verifies the installed version and records the identity even when no replacement is needed.
fn publishPrepared(self: Self, identity: PatchIdentity, output: ?*std.Io.File.Atomic) !void {
    const path = try self.sidecar(".bak.patch-id");
    defer self.allocator.free(path);
    const displaced = try self.sidecar(".patch-recovery");
    defer self.allocator.free(displaced);
    try self.ensureNoRecovery(displaced);
    var state = try self.backup_dir.createFileAtomic(self.io, path, .{ .replace = true });
    defer state.deinit(self.io);
    try state.file.writeStreamingAll(self.io, std.mem.asBytes(&identity));
    try verifyUnchanged(self.io, self.backup_dir, self.source_filename, identity.previous);
    try state.replace(self.io);
    if (std.mem.eql(u8, &identity.previous, &identity.next)) return;
    try publishFile(
        self.io,
        self.backup_dir,
        self.source_filename,
        displaced,
        identity.previous,
        output.?,
    );
}
test "BackupManager: rejects invalid identity files and accepts the original without one" {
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

test "BackupManager: published identity allows a retry before or after replacement" {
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

test "BackupManager: serializes executable changes on the persistent lock file" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();

    const lock_path = "game.bak.lock";
    {
        const held = try lockFile(io, allocator, temp.dir, "game");
        defer held.close(io);
        try std.testing.expectError(error.WouldBlock, temp.dir.createFile(io, lock_path, .{
            .truncate = false,
            .lock = .exclusive,
            .lock_nonblocking = true,
        }));
    }
    const next = try lockFile(io, allocator, temp.dir, "game");
    defer next.close(io);
    try std.testing.expectEqual(std.Io.File.Kind.file, (try next.stat(io)).kind);
}

test "BackupManager: rejects changed or missing executables before publishing a patch" {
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

test "BackupManager: publishes only over the expected executable" {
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
        try std.testing.expectError(error.ExecutableChangedDuringPatch, publishFile(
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
    try publishFile(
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

test "BackupManager: cleanup preserves a conflict and finishes interrupted metadata removal" {
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    var manager = try Self.initKeepingExtension(io, std.testing.allocator, temp.dir, "game");
    defer manager.deinit();
    try temp.dir.writeFile(io, .{ .sub_path = "game", .data = "original" });
    try manager.backup();
    const identity = try manager.identify("original");
    var output = try temp.dir.createFileAtomic(io, "game", .{});
    defer output.deinit(io);
    try output.file.writeStreamingAll(io, "translated");
    try manager.publish(identity, "translated", &output);
    try temp.dir.writeFile(io, .{ .sub_path = "game", .data = "update" });
    try std.testing.expectError(error.ExecutableBackupMismatch, manager.restoreReplacing());
    try std.testing.expectError(error.ExecutableBackupMismatch, manager.clean());
    try verifyUnchanged(io, temp.dir, "game", digest("update"));
    try verifyUnchanged(io, temp.dir, "game.bak", digest("original"));

    try temp.dir.writeFile(io, .{ .sub_path = "game", .data = "original" });
    try temp.dir.deleteFile(io, "game.bak");
    try manager.clean();
    try std.testing.expectError(error.FileNotFound, temp.dir.statFile(io, "game.bak.patch-id", .{}));
    try manager.clean();
    try verifyUnchanged(io, temp.dir, "game", digest("original"));
}

test "BackupManager: createTranslationBackup replaces backup and identity when target changed" {
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    var manager = try Self.initKeepingExtension(io, std.testing.allocator, temp.dir, "game");
    defer manager.deinit();

    try temp.dir.writeFile(io, .{ .sub_path = "game", .data = "v1" });
    try manager.createTranslationBackup();
    const identity_v1 = try manager.identify("v1");
    var output = try temp.dir.createFileAtomic(io, "game", .{});
    defer output.deinit(io);
    try output.file.writeStreamingAll(io, "v1-patched");
    try manager.publish(identity_v1, "v1-patched", &output);

    try temp.dir.writeFile(io, .{ .sub_path = "game", .data = "v2" });
    try manager.createTranslationBackup();
    const saved_backup = try manager.readBackup();
    defer std.testing.allocator.free(saved_backup);
    try std.testing.expectEqualStrings("v2", saved_backup);
    const identity_v2 = try manager.identify(saved_backup);
    try std.testing.expectEqual(digest("v2"), identity_v2.original);
    try std.testing.expectEqual(digest("v2"), identity_v2.previous);
}

test "BackupManager: createTranslationBackup rejects damaged backup when target is translated and repairs original" {
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    var manager = try Self.initKeepingExtension(io, std.testing.allocator, temp.dir, "game");
    defer manager.deinit();

    try temp.dir.writeFile(io, .{ .sub_path = "game", .data = "original" });
    try manager.createTranslationBackup();
    const identity = try manager.identify("original");
    var output = try temp.dir.createFileAtomic(io, "game", .{});
    defer output.deinit(io);
    try output.file.writeStreamingAll(io, "translated");
    try manager.publish(identity, "translated", &output);

    try temp.dir.writeFile(io, .{ .sub_path = "game.bak", .data = "damaged" });
    try std.testing.expectError(error.ExecutableBackupMismatch, manager.createTranslationBackup());

    try temp.dir.writeFile(io, .{ .sub_path = "game", .data = "original" });
    try manager.createTranslationBackup();
    const repaired = try manager.readBackup();
    defer std.testing.allocator.free(repaired);
    try std.testing.expectEqualStrings("original", repaired);
}

test "BackupManager: isBackupCurrent checks missing, identityless, recorded, and damaged backups" {
    const io = std.testing.io;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    var manager = try Self.initKeepingExtension(io, std.testing.allocator, temp.dir, "game");
    defer manager.deinit();

    try temp.dir.writeFile(io, .{ .sub_path = "game", .data = "original" });
    try std.testing.expectEqual(false, try manager.isBackupCurrent());

    try temp.dir.writeFile(io, .{ .sub_path = "game.bak", .data = "original" });
    try std.testing.expectEqual(true, try manager.isBackupCurrent());
    try temp.dir.writeFile(io, .{ .sub_path = "game", .data = "updated" });
    try std.testing.expectEqual(false, try manager.isBackupCurrent());

    const identity: PatchIdentity = .{
        .original = digest("original"),
        .previous = digest("previous"),
        .next = digest("next"),
    };
    try temp.dir.writeFile(io, .{ .sub_path = "game.bak.patch-id", .data = std.mem.asBytes(&identity) });
    for ([_][]const u8{ "original", "previous", "next" }) |version| {
        try temp.dir.writeFile(io, .{ .sub_path = "game", .data = version });
        try std.testing.expectEqual(true, try manager.isBackupCurrent());
    }
    try temp.dir.writeFile(io, .{ .sub_path = "game", .data = "updated" });
    try std.testing.expectEqual(false, try manager.isBackupCurrent());

    try temp.dir.writeFile(io, .{ .sub_path = "game", .data = "original" });
    try temp.dir.writeFile(io, .{ .sub_path = "game.bak", .data = "damaged" });
    try std.testing.expectEqual(false, try manager.isBackupCurrent());
}
