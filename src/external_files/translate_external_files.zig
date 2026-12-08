const std = @import("std");
const BackupManager = @import("../common/BackupManager.zig");
const external = @import("external_file_paths.zig");
const Dictionary = @import("../dictionary/Dictionary.zig");
const load_csv_dictionary = @import("../dictionary/load_csv_dictionary.zig");
const translate_external_file = @import("translate_external_file.zig");
const translate_lua = @import("translate_lua.zig");
const translate_raw = @import("translate_raw.zig");
const translate_text_set = @import("translate_text_set.zig");

pub const DictionaryPaths = struct {
    raw: ?[]const u8 = null,
    text_set: ?[]const u8 = null,
    lua: ?[]const u8 = null,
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

const FileType = enum { raw, text_set, lua, language };
const FileTypeDetection = union(enum) { needs_contents, unsupported, known: FileType };

const Dictionaries = struct {
    raw: ?*const Dictionary,
    text_set: ?*const Dictionary,
    lua: ?*const Dictionary,

    /// Returns the dictionary for a file type, or null when that type was not selected.
    fn forType(self: Dictionaries, file_type: FileType) ?*const Dictionary {
        return switch (file_type) {
            .raw => self.raw,
            .text_set => self.text_set,
            .lua => self.lua,
            .language => null,
        };
    }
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
    if (paths.raw == null and paths.text_set == null and paths.lua == null)
        return error.MissingDictionaries;

    var raw: ?Dictionary = if (paths.raw) |path|
        try load_csv_dictionary.loadFromFile(io, allocator, path)
    else
        null;
    defer if (raw) |*dictionary| dictionary.deinit();
    var text_set: ?Dictionary = if (paths.text_set) |path|
        try load_csv_dictionary.loadFromFile(io, allocator, path)
    else
        null;
    defer if (text_set) |*dictionary| dictionary.deinit();
    var lua: ?Dictionary = if (paths.lua) |path|
        try load_csv_dictionary.loadFromFile(io, allocator, path)
    else
        null;
    defer if (lua) |*dictionary| dictionary.deinit();
    const dictionaries: Dictionaries = .{
        .raw = if (raw) |*dictionary| dictionary else null,
        .text_set = if (text_set) |*dictionary| dictionary else null,
        .lua = if (lua) |*dictionary| dictionary else null,
    };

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
                    .language => unreachable,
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
    const path_type = getFileType(target, null);
    if (!hasSelectedDictionary(path_type, dictionaries)) return null;

    var backup = try BackupManager.initKeepingExtension(io, allocator, entry.dir, target);
    defer backup.deinit();
    const lock = try backup.lock();
    defer lock.close(io);
    if (entry.kind == .directory) {
        try processRecoveryDirectory(io, allocator, entry, target, dictionaries, &backup);
        return null;
    }
    return try translateRegularFile(io, allocator, entry, target, path_type, dictionaries, &backup);
}

/// Checks whether the detected type, or a possible RAW/TEXT_SET type, has a dictionary.
fn hasSelectedDictionary(path_type: FileTypeDetection, dictionaries: Dictionaries) bool {
    return switch (path_type) {
        .known => |file_type| dictionaries.forType(file_type) != null,
        .needs_contents => dictionaries.raw != null or dictionaries.text_set != null,
        .unsupported => false,
    };
}

/// Handles a `.patch-recovery` directory entry without treating it as a source file.
fn processRecoveryDirectory(
    io: std.Io,
    allocator: std.mem.Allocator,
    entry: std.Io.Dir.Walker.Entry,
    target: []const u8,
    dictionaries: Dictionaries,
    backup: *BackupManager,
) !void {
    // The regular source entry handles this target when both names are present.
    const stat: ?std.Io.File.Stat = entry.dir.statFile(io, target, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };
    if (stat) |source_stat| {
        if (source_stat.kind == .file) return;
    }
    const original = backup.readBackup() catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };
    defer if (original) |contents| allocator.free(contents);
    if (original) |contents| {
        switch (getFileType(target, contents)) {
            .known => |file_type| {
                if (dictionaries.forType(file_type) == null) return;
            },
            .unsupported => {},
            .needs_contents => unreachable,
        }
    }
    try backup.ensureNoRecovery(entry.basename);
}

/// Translates a regular source entry using its backup and publishes the translated contents.
fn translateRegularFile(
    io: std.Io,
    allocator: std.mem.Allocator,
    entry: std.Io.Dir.Walker.Entry,
    target: []const u8,
    path_type: FileTypeDetection,
    dictionaries: Dictionaries,
    backup: *BackupManager,
) !?FileType {
    const recovery = try std.mem.concat(allocator, u8, &.{ target, ".patch-recovery" });
    defer allocator.free(recovery);
    var original: ?[]u8 = backup.readBackup() catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };
    defer if (original) |contents| allocator.free(contents);
    const selected_type = try detectSelectedFileType(io, allocator, entry, target, path_type, original);
    if (selected_type) |file_type| {
        if (dictionaries.forType(file_type) == null) return null;
    }
    try backup.ensureNoRecovery(recovery);

    if (original == null) {
        if (selected_type == null) return null;
        try backup.createTranslationBackup();
        original = try backup.readBackup();
    }
    const source = original orelse unreachable;
    const file_type = switch (getFileType(target, source)) {
        .known => |file_type| file_type,
        .unsupported => return null,
        .needs_contents => unreachable,
    };
    const dictionary = dictionaries.forType(file_type) orelse return null;
    try translateAndPublish(allocator, file_type, source, dictionary, backup);
    return file_type;
}

/// Determines the selected type from the backup, or from the current file before its first backup.
fn detectSelectedFileType(
    io: std.Io,
    allocator: std.mem.Allocator,
    entry: std.Io.Dir.Walker.Entry,
    target: []const u8,
    path_type: FileTypeDetection,
    original: ?[]const u8,
) !?FileType {
    if (original) |contents| {
        return switch (getFileType(target, contents)) {
            .known => |file_type| file_type,
            .unsupported => null,
            .needs_contents => unreachable,
        };
    }
    return switch (path_type) {
        .known => |file_type| file_type,
        .unsupported => null,
        .needs_contents => {
            const current = try entry.dir.readFileAlloc(io, target, allocator, .unlimited);
            defer allocator.free(current);
            return switch (getFileType(target, current)) {
                .known => |file_type| file_type,
                .unsupported => null,
                .needs_contents => unreachable,
            };
        },
    };
}

/// Translates the saved source bytes and atomically publishes them beside the source file.
fn translateAndPublish(
    allocator: std.mem.Allocator,
    file_type: FileType,
    source: []const u8,
    dictionary: *const Dictionary,
    backup: *BackupManager,
) !void {
    const identity = try backup.identify(source);
    const translated = switch (file_type) {
        .lua => try translate_lua.translateLuaFile(allocator, source, dictionary),
        .text_set => try translate_text_set.translateTextSet(allocator, source, dictionary),
        .raw => try translate_raw.translateRawFile(allocator, source, dictionary),
        .language => unreachable,
    };
    defer allocator.free(translated);

    try backup.publishTranslation(identity, translated);
}

/// Detects Lua from the path and RAW/TEXT_SET/LANGUAGE from contents.
/// Returns .needs_contents when a non-Lua path is provided without contents and .unsupported when contents are unrecognized.
fn getFileType(target: []const u8, raw: ?[]const u8) FileTypeDetection {
    if (std.ascii.eqlIgnoreCase(std.fs.path.extension(target), ".lua")) return .{ .known = .lua };
    const contents = raw orelse return .needs_contents;
    const object_type = translate_external_file.getObjectType(contents) orelse return .unsupported;
    if (std.mem.eql(u8, object_type, "LANGUAGE")) return .{ .known = .language };
    if (std.mem.eql(u8, object_type, "TEXT_SET")) return .{ .known = .text_set };
    return .{ .known = .raw };
}

test "translate_external_files: identifies LANGUAGE objects" {
    try std.testing.expectEqual(FileType.language, getFileType("language.txt", "[OBJECT:LANGUAGE]\n").known);
}

test "translate_external_files: distinguishes undetermined and unsupported file types" {
    try std.testing.expectEqual(.needs_contents, getFileType("objects.txt", null));
    try std.testing.expectEqual(.unsupported, getFileType("objects.txt", "unrecognized content"));
}

test "translate_external_files: translates only types with a dictionary" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{ .iterate = true });
    defer temp.cleanup();
    try temp.dir.createDirPath(io, "data/vanilla/vanilla_test/objects");
    try temp.dir.createDirPath(io, "data/init");
    const objects = try temp.dir.openDir(io, "data/vanilla/vanilla_test/objects", .{});
    defer objects.close(io);
    const init = try temp.dir.openDir(io, "data/init", .{});
    defer init.close(io);
    const raw = "[OBJECT:CREATURE]\n[CREATURE:DWARF]\n[NAME:singular]\n";
    const text_set = "[OBJECT:TEXT_SET]\n[TEXT_SET:EXAMPLE]\nOriginal phrase\n";
    const lua = "return \"Original Lua phrase\"\n";
    try objects.writeFile(io, .{ .sub_path = "creature.txt", .data = raw });
    try objects.writeFile(io, .{ .sub_path = "phrases.txt", .data = text_set });
    try init.writeFile(io, .{ .sub_path = "common.lua", .data = lua });
    try temp.dir.writeFile(io, .{
        .sub_path = "raw.csv",
        .data = "[NAME:singular],CREATURE:DWARF,[NAME:translated]\n",
    });

    const game_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(game_path);
    const raw_dictionary = try std.fs.path.join(allocator, &.{ game_path, "raw.csv" });
    defer allocator.free(raw_dictionary);
    var stats: TranslationStats = .{};
    try translateExternalFiles(io, allocator, game_path, .{ .raw = raw_dictionary }, &stats);

    const translated_raw = try objects.readFileAlloc(io, "creature.txt", allocator, .unlimited);
    defer allocator.free(translated_raw);
    try std.testing.expectEqualStrings(
        "[OBJECT:CREATURE]\n[CREATURE:DWARF]\n[NAME:translated]\n",
        translated_raw,
    );
    const unchanged_text_set = try objects.readFileAlloc(io, "phrases.txt", allocator, .unlimited);
    defer allocator.free(unchanged_text_set);
    try std.testing.expectEqualStrings(text_set, unchanged_text_set);
    const unchanged_lua = try init.readFileAlloc(io, "common.lua", allocator, .unlimited);
    defer allocator.free(unchanged_lua);
    try std.testing.expectEqualStrings(lua, unchanged_lua);
    try std.testing.expectError(error.FileNotFound, objects.statFile(io, "phrases.txt.bak", .{}));
    try std.testing.expectError(error.FileNotFound, init.statFile(io, "common.lua.bak", .{}));
    try std.testing.expectEqual(@as(usize, 1), stats.raw);
    try std.testing.expectEqual(@as(usize, 0), stats.text_set);
    try std.testing.expectEqual(@as(usize, 0), stats.lua);
}

test "translate_external_files: skips object candidates without object dictionaries" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{ .iterate = true });
    defer temp.cleanup();
    try temp.dir.createDirPath(io, "data/vanilla/vanilla_test/objects");
    const vanilla = try temp.dir.openDir(io, "data/vanilla", .{ .iterate = true });
    defer vanilla.close(io);
    const objects = try temp.dir.openDir(io, "data/vanilla/vanilla_test/objects", .{});
    defer objects.close(io);
    try objects.writeFile(io, .{
        .sub_path = "creature.txt",
        .data = "[OBJECT:CREATURE]\n[CREATURE:DWARF]\n",
    });
    try objects.createDir(io, "creature.txt.bak", .default_dir);
    var dictionary = try load_csv_dictionary.loadFromBytes(allocator, "", .context_free);
    defer dictionary.deinit();
    const dictionaries: Dictionaries = .{ .raw = null, .text_set = null, .lua = &dictionary };

    var stats: TranslationStats = .{};
    const failure = try processTree(
        io,
        allocator,
        vanilla,
        "data/vanilla",
        true,
        .{ .translate = .{ .dictionaries = dictionaries, .stats = &stats } },
    );
    try std.testing.expect(failure == null);
    try std.testing.expectEqual(@as(usize, 0), stats.total());
}

test "translate_external_files: managed files keep their original type for conflict checks" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{ .iterate = true });
    defer temp.cleanup();
    try temp.dir.createDirPath(io, "vanilla_test/objects");
    const objects = try temp.dir.openDir(io, "vanilla_test/objects", .{ .iterate = true });
    defer objects.close(io);
    const original = "[OBJECT:CREATURE]\n[CREATURE:DWARF]\n[NAME:singular]\n";
    try objects.writeFile(io, .{ .sub_path = "creature.txt", .data = original });
    var dictionary = try load_csv_dictionary.loadFromBytes(allocator, "", .contextual);
    defer dictionary.deinit();
    const dictionaries: Dictionaries = .{ .raw = &dictionary, .text_set = null, .lua = null };

    const initial_failure = try processTree(
        io,
        allocator,
        temp.dir,
        "data/vanilla",
        true,
        .{ .translate = .{ .dictionaries = dictionaries, .stats = null } },
    );
    try std.testing.expect(initial_failure == null);
    try objects.writeFile(io, .{
        .sub_path = "creature.txt",
        .data = "[OBJECT:TEXT_SET]\n[TEXT_SET:EXAMPLE]\nChanged type\n",
    });

    var stats: TranslationStats = .{};
    const failure = try processTree(
        io,
        allocator,
        temp.dir,
        "data/vanilla",
        true,
        .{ .translate = .{ .dictionaries = dictionaries, .stats = &stats } },
    );
    try std.testing.expect(failure != null);
    try std.testing.expectEqual(@as(anyerror, error.ExecutableBackupMismatch), failure.?);
    try std.testing.expectEqual(@as(usize, 1), stats.failed);
}

test "translate_external_files: requires at least one dictionary" {
    try std.testing.expectError(
        error.MissingDictionaries,
        translateExternalFiles(std.testing.io, std.testing.allocator, "missing-game", .{}, null),
    );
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
    const dictionaries_without_lua: Dictionaries = .{ .raw = &dictionary, .text_set = &dictionary, .lua = null };
    var skipped_stats: TranslationStats = .{};
    const skipped_failure = try processTree(
        io,
        allocator,
        temp.dir,
        "data/init",
        false,
        .{ .translate = .{ .dictionaries = dictionaries_without_lua, .stats = &skipped_stats } },
    );
    try std.testing.expect(skipped_failure == null);
    try std.testing.expectEqual(@as(usize, 0), skipped_stats.total());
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
        try std.testing.expect(failure != null);
        try std.testing.expectEqual(@as(anyerror, error.ExecutableRecoveryPending), failure.?);
        try std.testing.expectEqual(@as(usize, 1), stats.total());
        try std.testing.expectEqual(@as(usize, 1), stats.failed);
    }
}

test "translate_external_files: skips recovery for unselected TEXT_SET files" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{ .iterate = true });
    defer temp.cleanup();
    try temp.dir.createDirPath(io, "vanilla_test/objects");
    const objects = try temp.dir.openDir(io, "vanilla_test/objects", .{ .iterate = true });
    defer objects.close(io);
    try objects.writeFile(io, .{
        .sub_path = "phrases.txt",
        .data = "[OBJECT:TEXT_SET]\n[TEXT_SET:EXAMPLE]\nOriginal phrase\n",
    });
    var dictionary = try load_csv_dictionary.loadFromBytes(allocator, "", .context_free);
    defer dictionary.deinit();
    const text_set_dictionaries: Dictionaries = .{ .raw = null, .text_set = &dictionary, .lua = null };
    const initial_failure = try processTree(
        io,
        allocator,
        temp.dir,
        "data/vanilla",
        true,
        .{ .translate = .{ .dictionaries = text_set_dictionaries, .stats = null } },
    );
    try std.testing.expect(initial_failure == null);
    try objects.createDir(io, "phrases.txt.patch-recovery", .default_dir);

    var selected_stats: TranslationStats = .{};
    const selected_failure = try processTree(
        io,
        allocator,
        temp.dir,
        "data/vanilla",
        true,
        .{ .translate = .{ .dictionaries = text_set_dictionaries, .stats = &selected_stats } },
    );
    try std.testing.expect(selected_failure != null);
    try std.testing.expectEqual(@as(anyerror, error.ExecutableRecoveryPending), selected_failure.?);
    try std.testing.expectEqual(@as(usize, 1), selected_stats.failed);

    const raw_dictionaries: Dictionaries = .{ .raw = &dictionary, .text_set = null, .lua = null };
    var skipped_stats: TranslationStats = .{};
    const skipped_failure = try processTree(
        io,
        allocator,
        temp.dir,
        "data/vanilla",
        true,
        .{ .translate = .{ .dictionaries = raw_dictionaries, .stats = &skipped_stats } },
    );
    try std.testing.expect(skipped_failure == null);
    try std.testing.expectEqual(@as(usize, 0), skipped_stats.total());

    try objects.deleteFile(io, "phrases.txt");
    skipped_stats = .{};
    const missing_source_failure = try processTree(
        io,
        allocator,
        temp.dir,
        "data/vanilla",
        true,
        .{ .translate = .{ .dictionaries = raw_dictionaries, .stats = &skipped_stats } },
    );
    try std.testing.expect(missing_source_failure == null);
    try std.testing.expectEqual(@as(usize, 0), skipped_stats.total());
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
    try std.testing.expect(failure != null);
    try std.testing.expectEqual(@as(anyerror, error.UnterminatedLuaLiteral), failure.?);
    const path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(path);
    try clean_game.cleanGame(io, allocator, path);
    const contents = try tree.readFileAlloc(io, "broken.lua", allocator, .unlimited);
    defer allocator.free(contents);
    try std.testing.expectEqualStrings(original, contents);
    try std.testing.expectError(error.FileNotFound, tree.statFile(io, "broken.lua.bak", .{}));
    try std.testing.expectError(error.FileNotFound, tree.statFile(io, "broken.lua.bak.patch-id", .{}));
}
