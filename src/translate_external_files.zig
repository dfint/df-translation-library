const std = @import("std");
const BackupManager = @import("BackupManager.zig");
const external = @import("external_file_paths.zig");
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
    var files = try external.Iterator.init(dir, allocator, includes_objects, switch (operation) {
        .translate => .source,
        .restore => .backup,
    });
    defer files.deinit();
    var first_error: ?anyerror = null;
    while (try files.next(io)) |file| {
        const entry = file.entry;
        const target = file.target;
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

/// Restores a backup atomically or translates an input file and updates its counters.
fn processFile(
    io: std.Io,
    allocator: std.mem.Allocator,
    entry: std.Io.Dir.Walker.Entry,
    target: []const u8,
    operation: Operation,
) !void {
    switch (operation) {
        .restore => try BackupManager.restoreAdjacent(io, allocator, entry.dir, target),
        .translate => |translation| {
            const file_type = try translateFile(
                io,
                allocator,
                entry,
                target,
                translation.dictionaries,
            ) orelse return;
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

/// Backs up and translates an eligible file, returning its type on success.
fn translateFile(
    io: std.Io,
    allocator: std.mem.Allocator,
    entry: std.Io.Dir.Walker.Entry,
    target: []const u8,
    dictionaries: Dictionaries,
) !?FileType {
    var backup = try BackupManager.initKeepingExtension(io, allocator, entry.dir, target);
    defer backup.deinit();
    const lock = try backup.lock();
    defer lock.close(io);
    if (entry.kind == .directory) {
        // The regular source entry handles this target when both names are present.
        const stat: ?std.Io.File.Stat = entry.dir.statFile(io, target, .{ .follow_symlinks = false }) catch |err| switch (err) {
            error.FileNotFound => null,
            else => return err,
        };
        if (stat == null or stat.?.kind != .file) try backup.ensureNoRecovery(entry.basename);
        return null;
    }
    const recovery = try std.mem.concat(allocator, u8, &.{ target, ".patch-recovery" });
    defer allocator.free(recovery);
    try backup.ensureNoRecovery(recovery);
    const existing_original: ?[]u8 = backup.readBackup() catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };

    const is_lua = std.ascii.eqlIgnoreCase(std.fs.path.extension(target), ".lua");
    const original = existing_original orelse first_run: {
        if (!is_lua) {
            const current = try entry.dir.readFileAlloc(io, target, allocator, .unlimited);
            defer allocator.free(current);
            if (classifyObject(current) == null) return null;
        }
        try backup.createTranslationBackup();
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

    try backup.publishTranslation(identity, translated);
    return file_type;
}

/// Classifies a supported RAW or TEXT_SET object file.
fn classifyObject(raw: []const u8) ?FileType {
    const object_type = translate_external_file.getObjectType(raw) orelse return null;
    if (std.mem.eql(u8, object_type, "LANGUAGE")) return null;
    if (std.mem.eql(u8, object_type, "TEXT_SET")) return .text_set;
    return .raw;
}

test "translate_external_files: reports pending recovery once for absent, regular, and nonregular sources" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{ .iterate = true });
    defer temp.cleanup();
    try temp.dir.createDir(io, "dialog.lua.patch-recovery", .default_dir);
    var dictionary = try load_csv_dictionary.loadFromBytes(allocator, "", .context_free);
    defer dictionary.deinit();
    const dictionaries: Dictionaries = .{ .raw = &dictionary, .text_set = &dictionary, .lua = &dictionary };
    for (0..3) |iteration| {
        if (iteration == 1) try temp.dir.writeFile(io, .{ .sub_path = "dialog.lua", .data = "" });
        if (iteration == 2) {
            try temp.dir.deleteFile(io, "dialog.lua");
            try temp.dir.createDir(io, "dialog.lua", .default_dir);
        }
        var stats: TranslationStats = .{};
        const failure = try processTree(
            io,
            allocator,
            temp.dir,
            "data/init",
            false,
            .{ .translate = .{ .dictionaries = dictionaries, .stats = &stats } },
        );
        try std.testing.expect(failure != null and failure.? == error.ExecutableRecoveryPending);
        try std.testing.expectEqual(@as(usize, 1), stats.total());
        try std.testing.expectEqual(@as(usize, 1), stats.failed);
    }
}

test "translate_external_files: clean removes a managed backup after the first translation fails" {
    const clean_game = @import("clean_game.zig");
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();
    try temp.dir.createDirPath(io, "data/vanilla");
    const tree = try temp.dir.openDir(io, "data/vanilla", .{ .iterate = true });
    defer tree.close(io);
    const original = "print(\"unfinished";
    try tree.writeFile(io, .{ .sub_path = "broken.lua", .data = original });
    var dictionary = try load_csv_dictionary.loadFromBytes(allocator, "", .context_free);
    defer dictionary.deinit();
    const dictionaries: Dictionaries = .{ .raw = &dictionary, .text_set = &dictionary, .lua = &dictionary };
    const failure = try processTree(
        io,
        allocator,
        tree,
        "data/vanilla",
        true,
        .{ .translate = .{ .dictionaries = dictionaries, .stats = null } },
    );
    try std.testing.expect(failure != null and failure.? == error.UnterminatedLuaLiteral);
    const path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(path);
    try clean_game.cleanGame(io, allocator, path);
    const contents = try tree.readFileAlloc(io, "broken.lua", allocator, .unlimited);
    defer allocator.free(contents);
    try std.testing.expectEqualStrings(original, contents);
    try std.testing.expectError(error.FileNotFound, tree.statFile(io, "broken.lua.bak", .{}));
    try std.testing.expectError(error.FileNotFound, tree.statFile(io, "broken.lua.bak.patch-id", .{}));
}
