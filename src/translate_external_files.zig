const std = @import("std");
const BackupManager = @import("BackupManager.zig");
const Dictionary = @import("Dictionary.zig");
const load_csv_dictionary = @import("load_csv_dictionary.zig");
const translate_external_file = @import("translate_external_file.zig");
const translate_lua = @import("translate_lua.zig");
const translate_raw = @import("translate_raw.zig");
const translate_text_set = @import("translate_text_set.zig");

pub const DictionaryPaths = struct {
    raw: []const u8,
    text_set: []const u8,
    lua: []const u8,
};

pub const TranslationStats = struct {
    raw: usize = 0,
    text_set: usize = 0,
    lua: usize = 0,
    failed: usize = 0,

    /// Counts successful files and files that failed during processing.
    pub fn total(self: TranslationStats) usize {
        return self.raw + self.text_set + self.lua + self.failed;
    }
};

const FileType = enum { raw, text_set, lua };

const Dictionaries = struct {
    raw: *const Dictionary,
    text_set: *const Dictionary,
    lua: *const Dictionary,
};

const Operation = union(enum) {
    translate: struct {
        dictionaries: Dictionaries,
        stats: ?*TranslationStats,
    },
    restore,
    clean,
};

/// Translates the game's vanilla object files and Lua scripts in place.
/// When supplied, stats is reset and counts all successfully processed eligible files,
/// including files whose contents stayed the same, and records per-file failures.
/// Counts are available on error.
pub fn translateExternalFiles(
    io: std.Io,
    allocator: std.mem.Allocator,
    game_path: []const u8,
    paths: DictionaryPaths,
    stats: ?*TranslationStats,
) !void {
    if (stats) |counts| counts.* = .{};

    var raw = try load_csv_dictionary.loadFromFile(io, allocator, paths.raw);
    defer raw.deinit();
    var text_set = try load_csv_dictionary.loadFromFile(io, allocator, paths.text_set);
    defer text_set.deinit();
    var lua = try load_csv_dictionary.loadFromFile(io, allocator, paths.lua);
    defer lua.deinit();
    const dictionaries: Dictionaries = .{ .raw = &raw, .text_set = &text_set, .lua = &lua };

    try processGame(io, allocator, game_path, .{ .translate = .{
        .dictionaries = dictionaries,
        .stats = stats,
    } });
}

/// Restores files in place from the batch translator's .txt.bak and .lua.bak files.
/// Keeps the backups and continues after individual restore failures.
pub fn restoreExternalFiles(io: std.Io, allocator: std.mem.Allocator, game_path: []const u8) !void {
    try processGame(io, allocator, game_path, .restore);
}

/// Cleans managed files in the game root and both external translation trees.
pub fn cleanGame(io: std.Io, allocator: std.mem.Allocator, game_path: []const u8) !void {
    const game = try std.Io.Dir.cwd().openDir(io, game_path, .{ .iterate = true });
    defer game.close(io);
    var first_error: ?anyerror = null;
    var entries = game.iterate();
    while (try entries.next(io)) |entry| {
        const target = identityTarget(entry.name) orelse continue;
        cleanTarget(io, allocator, game, target) catch |err| {
            std.debug.print("{s}/{s}: {s}\n", .{ game_path, target, @errorName(err) });
            first_error = first_error orelse err;
        };
    }
    const trees = [_][]const u8{ "data/vanilla", "data/init" };
    for (trees, 0..) |tree, index| {
        const dir = game.openDir(io, tree, .{ .iterate = true }) catch |err| switch (err) {
            error.FileNotFound => continue,
            else => {
                std.debug.print("{s}: {s}\n", .{ tree, @errorName(err) });
                first_error = first_error orelse err;
                continue;
            },
        };
        defer dir.close(io);
        const failure = processTree(
            io,
            allocator,
            dir,
            tree,
            index == 0,
            .clean,
        ) catch |err| {
            std.debug.print("{s}: {s}\n", .{ tree, @errorName(err) });
            first_error = first_error orelse err;
            continue;
        };
        if (failure) |err| first_error = first_error orelse err;
    }
    if (first_error) |err| return err;
}

/// Returns the filename associated with an adjacent translation identity.
fn identityTarget(name: []const u8) ?[]const u8 {
    const suffix = ".bak.patch-id";
    if (name.len <= suffix.len or !std.mem.endsWith(u8, name, suffix)) return null;
    return name[0 .. name.len - suffix.len];
}

/// Cleans one identified target relative to its containing directory.
fn cleanTarget(io: std.Io, allocator: std.mem.Allocator, dir: std.Io.Dir, target: []const u8) !void {
    var manager = try BackupManager.initKeepingExtension(io, allocator, dir, target);
    defer manager.deinit();
    try manager.clean();
}

/// Opens the game directories and applies the operation to both trees.
fn processGame(io: std.Io, allocator: std.mem.Allocator, game_path: []const u8, operation: Operation) !void {
    const game = try std.Io.Dir.cwd().openDir(io, game_path, .{});
    defer game.close(io);
    const data = try game.openDir(io, "data", .{});
    defer data.close(io);
    const vanilla = try data.openDir(io, "vanilla", .{ .iterate = true });
    defer vanilla.close(io);
    const init = data.openDir(io, "init", .{ .iterate = true }) catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };
    defer if (init) |dir| dir.close(io);

    const vanilla_error = try processTree(io, allocator, vanilla, "data/vanilla", true, operation);
    const init_error: ?anyerror = if (init) |dir|
        try processTree(io, allocator, dir, "data/init", false, operation)
    else
        null;
    if (vanilla_error) |err| return err;
    if (init_error) |err| return err;
}

/// Processes regular files, reporting per-file failures and continuing the walk.
fn processTree(
    io: std.Io,
    allocator: std.mem.Allocator,
    dir: std.Io.Dir,
    label: []const u8,
    includes_objects: bool,
    operation: Operation,
) !?anyerror {
    var walker = try dir.walk(allocator);
    defer walker.deinit();
    var first_error: ?anyerror = null;
    while (try walker.next(io)) |entry| {
        if (operation != .clean and entry.kind != .file) continue;
        const target = switch (operation) {
            .clean => identityTarget(entry.basename) orelse continue,
            .translate => entry.basename,
            .restore => backupTarget(entry.basename) orelse continue,
        };
        if (!isCandidate(target, entry.path, includes_objects)) continue;

        processFile(io, allocator, entry, target, operation) catch |err| {
            if (operation == .translate) {
                if (operation.translate.stats) |counts| counts.failed += 1;
            }
            std.debug.print("{s}/{s}: {s}\n", .{ label, entry.path, @errorName(err) });
            if (first_error == null) first_error = err;
        };
    }
    return first_error;
}

/// Returns the original filename encoded in a batch backup name.
fn backupTarget(basename: []const u8) ?[]const u8 {
    const suffix = ".bak";
    if (!std.mem.endsWith(u8, basename, suffix)) return null;
    return basename[0 .. basename.len - suffix.len];
}

/// Checks whether a filename and its location are within the batch operation's scope.
fn isCandidate(basename: []const u8, path: []const u8, includes_objects: bool) bool {
    const extension = std.fs.path.extension(basename);
    if (std.ascii.eqlIgnoreCase(extension, ".lua")) {
        return !std.ascii.eqlIgnoreCase(basename, "language.lua");
    }
    return includes_objects and std.ascii.eqlIgnoreCase(extension, ".txt") and isVanillaObjectPath(path);
}

/// Restores a backup atomically or translates an input file and updates its counters.
fn processFile(
    io: std.Io,
    allocator: std.mem.Allocator,
    entry: std.Io.Dir.Walker.Entry,
    target: []const u8,
    operation: Operation,
) !void {
    switch (operation) {
        .clean => try cleanTarget(io, allocator, entry.dir, target),
        .restore => {
            var backup = try BackupManager.initKeepingExtension(io, allocator, entry.dir, target);
            defer backup.deinit();
            const lock = try backup.lock();
            defer lock.close(io);
            try backup.restoreReplacing();
        },
        .translate => |translation| {
            const file_type = try translateFile(io, allocator, entry, translation.dictionaries) orelse return;
            if (translation.stats) |counts| {
                switch (file_type) {
                    .raw => counts.raw += 1,
                    .text_set => counts.text_set += 1,
                    .lua => counts.lua += 1,
                }
            }
        },
    }
}

/// Checks for a file inside a vanilla module's objects directory.
fn isVanillaObjectPath(path: []const u8) bool {
    var parts = std.mem.splitScalar(u8, path, std.fs.path.sep);
    const module = parts.next().?;
    const directory = parts.next() orelse return false;
    return std.mem.startsWith(u8, module, "vanilla_") and std.mem.eql(u8, directory, "objects") and parts.next() != null;
}

/// Backs up and translates an eligible file, returning its type on success.
fn translateFile(
    io: std.Io,
    allocator: std.mem.Allocator,
    entry: std.Io.Dir.Walker.Entry,
    dictionaries: Dictionaries,
) !?FileType {
    var backup = try BackupManager.initKeepingExtension(io, allocator, entry.dir, entry.basename);
    defer backup.deinit();
    const lock = try backup.lock();
    defer lock.close(io);
    const existing_original: ?[]u8 = backup.readBackup() catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };

    const is_lua = std.ascii.eqlIgnoreCase(std.fs.path.extension(entry.basename), ".lua");
    const original = existing_original orelse first_run: {
        if (!is_lua) {
            const current = try entry.dir.readFileAlloc(io, entry.basename, allocator, .unlimited);
            defer allocator.free(current);
            if (classifyObject(current) == null) return null;
        }
        try backup.backup();
        break :first_run try backup.readBackup();
    };
    defer allocator.free(original);
    const file_type: FileType = if (is_lua) .lua else classifyObject(original) orelse return null;

    const identity = try backup.identify(original);
    const translated = switch (file_type) {
        .lua => try translate_lua.translateLuaFile(allocator, original, dictionaries.lua),
        .text_set => try translate_text_set.translateTextSet(allocator, original, dictionaries.text_set),
        .raw => try translate_raw.translateRawFile(allocator, original, dictionaries.raw),
    };
    defer allocator.free(translated);

    const stat = try entry.dir.statFile(io, entry.basename, .{ .follow_symlinks = false });
    var output = try entry.dir.createFileAtomic(io, entry.basename, .{
        .permissions = stat.permissions,
    });
    defer output.deinit(io);
    try output.file.writeStreamingAll(io, translated);
    try backup.publish(identity, translated, &output);
    return file_type;
}

/// Classifies a supported RAW or TEXT_SET object file.
fn classifyObject(raw: []const u8) ?FileType {
    const object_type = translate_external_file.getObjectType(raw) orelse return null;
    if (std.mem.eql(u8, object_type, "LANGUAGE")) return null;
    if (std.mem.eql(u8, object_type, "TEXT_SET")) return .text_set;
    return .raw;
}
