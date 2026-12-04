//! Backup manager: creates a backup of a file in the current directory, can restore file contents from backup.

const std = @import("std");

const testing_utils = @import("testing_utils.zig");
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

/// Creates a backup without replacing an existing regular backup file.
pub fn backup(self: Self) !void {
    const backup_path = self.backup_filename_buffer.items;
    const existing = self.backup_dir.statFile(self.io, backup_path, .{
        .follow_symlinks = false,
    }) catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };
    if (existing) |stat| {
        if (stat.kind != .file) return error.InvalidBackupFile;
        return;
    }
    try self.backup_dir.copyFile(
        self.source_filename,
        self.backup_dir,
        backup_path,
        self.io,
        .{ .replace = false },
    );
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

/// Atomically restores the original contents and permissions from an opened regular backup.
pub fn restoreReplacing(self: Self) !void {
    const file = try self.openRegularBackup();
    defer file.close(self.io);
    const stat = try file.stat(self.io);
    const existing = self.backup_dir.statFile(self.io, self.source_filename, .{
        .follow_symlinks = false,
    }) catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };
    if (existing) |target| {
        if (target.kind != .file) return error.InvalidRestoreTarget;
    }
    var output = try self.backup_dir.createFileAtomic(self.io, self.source_filename, .{
        .permissions = stat.permissions,
        .replace = true,
    });
    defer output.deinit(self.io);
    var reader = file.reader(self.io, &.{});
    var buffer: [4096]u8 = undefined;
    var writer = output.file.writer(self.io, &buffer);
    _ = writer.interface.sendFileAll(&reader, .unlimited) catch |err| switch (err) {
        error.ReadFailed => return reader.err.?,
        error.WriteFailed => return writer.err.?,
    };
    try writer.interface.flush();
    try output.replace(self.io);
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
        try manager.restoreReplacing();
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
