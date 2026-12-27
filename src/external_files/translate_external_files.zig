const std = @import("std");
const BackupManager = @import("../common/BackupManager.zig");
const error_log = @import("../common/error_log.zig");
const Dictionary = @import("../dictionary/Dictionary.zig");
const load_csv_dictionary = @import("../dictionary/load_csv_dictionary.zig");
const external = @import("external_file_paths.zig");
const translate_external_file = @import("translate_external_file.zig");
const Dictionaries = translate_external_file.Dictionaries;

/// Paths to optional CSV dictionaries and normalization options for external file translation.
pub const DictionaryPaths = struct {
    raw: ?[]const u8 = null,
    text_set: ?[]const u8 = null,
    lua: ?[]const u8 = null,
    strip_language_diacritics: bool = false,
};

/// Per-format counters of processed and failed external files.
pub const TranslationStats = struct {
    raw: usize = 0,
    text_set: usize = 0,
    lua: usize = 0,
    language: usize = 0,
    failed: usize = 0,

    /// Counts successful files and files that failed during processing.
    pub fn total(self: TranslationStats) usize {
        return self.raw + self.text_set + self.lua + self.language + self.failed;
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
    if (paths.raw == null and
        paths.text_set == null and
        paths.lua == null and
        !paths.strip_language_diacritics)
        return error.MissingDictionaries;

    var raw: ?Dictionary = if (paths.raw) |path|
        try load_csv_dictionary.loadFromFile(io, allocator, path, .contextual)
    else
        null;
    defer if (raw) |*dictionary| dictionary.deinit();
    var text_set: ?Dictionary = if (paths.text_set) |path|
        try load_csv_dictionary.loadFromFile(io, allocator, path, .context_free)
    else
        null;
    defer if (text_set) |*dictionary| dictionary.deinit();
    var lua: ?Dictionary = if (paths.lua) |path|
        try load_csv_dictionary.loadFromFile(io, allocator, path, .contextual)
    else
        null;
    defer if (lua) |*dictionary| dictionary.deinit();
    const dictionaries: Dictionaries = .{
        .raw = if (raw) |*dictionary| dictionary else null,
        .text_set = if (text_set) |*dictionary| dictionary else null,
        .lua = if (lua) |*dictionary| dictionary else null,
        .strip_language_diacritics = paths.strip_language_diacritics,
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

    const vanilla_error = try processTree(
        io,
        allocator,
        vanilla,
        "data/vanilla",
        true,
        operation,
    );
    const init_error: ?anyerror = if (init) |dir|
        try processTree(
            io,
            allocator,
            dir,
            "data/init",
            false,
            operation,
        )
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
        processFile(
            io,
            allocator,
            entry,
            target,
            operation,
        ) catch |err| {
            if (operation == .translate) {
                if (operation.translate.stats) |counts| counts.failed += 1;
            }
            const op_name = switch (operation) {
                .translate => "translate_external_files",
                .restore => "restore_external_files",
            };
            error_log.logPathError(
                io,
                op_name,
                label,
                entry.path,
                err,
            );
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
            const file_type = try translate_external_file.translateFile(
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
                    .language => counts.language += 1,
                }
            }
        },
    }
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
    try translateExternalFiles(
        io,
        allocator,
        game_path,
        .{ .raw = raw_dictionary },
        &stats,
    );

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

    try temp.dir.writeFile(io, .{ .sub_path = "text_set.csv", .data = "Original phrase,Translated phrase\n" });
    const text_set_dictionary = try std.fs.path.join(allocator, &.{ game_path, "text_set.csv" });
    defer allocator.free(text_set_dictionary);
    try translateExternalFiles(
        io,
        allocator,
        game_path,
        .{ .text_set = text_set_dictionary },
        &stats,
    );

    const translated_text_set = try objects.readFileAlloc(io, "phrases.txt", allocator, .unlimited);
    defer allocator.free(translated_text_set);
    try std.testing.expectEqualStrings("[OBJECT:TEXT_SET]\n[TEXT_SET:EXAMPLE]\nTranslated phrase\n", translated_text_set);
    try std.testing.expectEqual(@as(usize, 1), stats.text_set);

    try temp.dir.writeFile(io, .{ .sub_path = "text_set.csv", .data = "Original phrase,,Translated phrase\n" });
    try std.testing.expectError(
        error.InvalidCsvDictionaryRow,
        translateExternalFiles(
            io,
            allocator,
            game_path,
            .{ .text_set = text_set_dictionary },
            &stats,
        ),
    );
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
    var dictionary = try load_csv_dictionary.loadFromBytes(
        allocator,
        "Original phrase,Translated phrase\n",
        .context_free,
    );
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

test "translate_external_files: updated source file replaces backup and translates new contents" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{ .iterate = true });
    defer temp.cleanup();
    try temp.dir.createDirPath(io, "vanilla_test/objects");
    const objects = try temp.dir.openDir(io, "vanilla_test/objects", .{ .iterate = true });
    defer objects.close(io);
    const original = "[OBJECT:CREATURE]\n[CREATURE:DWARF]\n[NAME:dwarf]\n";
    try objects.writeFile(io, .{ .sub_path = "creature.txt", .data = original });
    const csv = "[NAME:dwarf],,[NAME:дварф]\n[NAME:elven],,[NAME:эльфийский]\n";
    var dictionary = try load_csv_dictionary.loadFromBytes(allocator, csv, .contextual);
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
    const updated = "[OBJECT:CREATURE]\n[CREATURE:ELF]\n[NAME:elven]\n";
    try objects.writeFile(io, .{ .sub_path = "creature.txt", .data = updated });

    var stats: TranslationStats = .{};
    const failure = try processTree(
        io,
        allocator,
        temp.dir,
        "data/vanilla",
        true,
        .{ .translate = .{ .dictionaries = dictionaries, .stats = &stats } },
    );
    try std.testing.expect(failure == null);
    try std.testing.expectEqual(@as(usize, 0), stats.failed);
    try std.testing.expectEqual(@as(usize, 1), stats.raw);

    const saved_backup = try objects.readFileAlloc(io, "creature.txt.bak", allocator, .unlimited);
    defer allocator.free(saved_backup);
    try std.testing.expectEqualStrings(updated, saved_backup);

    const translated = try objects.readFileAlloc(io, "creature.txt", allocator, .unlimited);
    defer allocator.free(translated);
    try std.testing.expect(std.mem.indexOf(u8, translated, "эльфийский") != null);
}

test "translate_external_files: requires at least one dictionary" {
    try std.testing.expectError(
        error.MissingDictionaries,
        translateExternalFiles(
            std.testing.io,
            std.testing.allocator,
            "missing-game",
            .{},
            null,
        ),
    );
}

test "translate_external_files: reports pending recovery once for absent, regular, and nonregular sources" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{ .iterate = true });
    defer temp.cleanup();
    try temp.dir.createDir(io, "dialog.lua.patch-recovery", .default_dir);
    var dictionary = try load_csv_dictionary.loadFromBytes(
        allocator,
        "Original phrase,Translated phrase\n",
        .context_free,
    );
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
    var dictionary = try load_csv_dictionary.loadFromBytes(
        allocator,
        "Original phrase,Translated phrase\n",
        .context_free,
    );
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
    var dictionary = try load_csv_dictionary.loadFromBytes(
        allocator,
        "Original phrase,Translated phrase\n",
        .context_free,
    );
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

test "translate_external_files: strips LANGUAGE diacritics without dictionaries and skips unchanged backups" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{ .iterate = true });
    defer temp.cleanup();
    try temp.dir.createDirPath(io, "data/vanilla/vanilla_languages/objects");
    const objects = try temp.dir.openDir(io, "data/vanilla/vanilla_languages/objects", .{});
    defer objects.close(io);

    const dwarf_orig = "[OBJECT:LANGUAGE]\n[T_WORD:ANIMAL:em\x84r]\n[T_WORD:AWE:o\xa4od]\n";
    const sym_orig = "[OBJECT:LANGUAGE]\n[SYMBOL:FLOWER]\n";
    try objects.writeFile(io, .{ .sub_path = "language_DWARF.txt", .data = dwarf_orig });
    try objects.writeFile(io, .{ .sub_path = "language_SYM.txt", .data = sym_orig });

    const game_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(game_path);

    var stats: TranslationStats = .{};
    try translateExternalFiles(
        io,
        allocator,
        game_path,
        .{ .strip_language_diacritics = true },
        &stats,
    );
    try std.testing.expectEqual(@as(usize, 2), stats.language);
    try std.testing.expectEqual(@as(usize, 0), stats.failed);

    const dwarf_translated = try objects.readFileAlloc(io, "language_DWARF.txt", allocator, .unlimited);
    defer allocator.free(dwarf_translated);
    try std.testing.expectEqualStrings(
        "[OBJECT:LANGUAGE]\n[T_WORD:ANIMAL:emar]\n[T_WORD:AWE:onod]\n",
        dwarf_translated,
    );

    const dwarf_backup = try objects.readFileAlloc(io, "language_DWARF.txt.bak", allocator, .unlimited);
    defer allocator.free(dwarf_backup);
    try std.testing.expectEqualStrings(dwarf_orig, dwarf_backup);
    _ = try objects.statFile(io, "language_DWARF.txt.bak.patch-id", .{});

    try std.testing.expectError(error.FileNotFound, objects.statFile(io, "language_SYM.txt.bak", .{}));
    try std.testing.expectError(error.FileNotFound, objects.statFile(io, "language_SYM.txt.bak.patch-id", .{}));

    try restoreExternalFiles(io, allocator, game_path);
    const dwarf_restored = try objects.readFileAlloc(io, "language_DWARF.txt", allocator, .unlimited);
    defer allocator.free(dwarf_restored);
    try std.testing.expectEqualStrings(dwarf_orig, dwarf_restored);
}

test "translate_external_files: skips backup for unchanged RAW, TEXT_SET, and Lua files" {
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

    try objects.writeFile(io, .{
        .sub_path = "creature.txt",
        .data = "[OBJECT:CREATURE]\n[CREATURE:DWARF]\n[NAME:unmatched]\n",
    });
    try objects.writeFile(io, .{
        .sub_path = "phrases.txt",
        .data = "[OBJECT:TEXT_SET]\n[TEXT_SET:EXAMPLE]\nUnmatched phrase\n",
    });
    try init.writeFile(io, .{
        .sub_path = "common.lua",
        .data = "return \"Unmatched Lua phrase\"\n",
    });
    try temp.dir.writeFile(io, .{ .sub_path = "dict.csv", .data = "other,,translated\n" });
    try temp.dir.writeFile(io, .{ .sub_path = "ts.csv", .data = "other,translated\n" });

    const game_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(game_path);
    const dict_path = try std.fs.path.join(allocator, &.{ game_path, "dict.csv" });
    defer allocator.free(dict_path);
    const ts_path = try std.fs.path.join(allocator, &.{ game_path, "ts.csv" });
    defer allocator.free(ts_path);

    var stats: TranslationStats = .{};
    try translateExternalFiles(
        io,
        allocator,
        game_path,
        .{
            .raw = dict_path,
            .text_set = ts_path,
            .lua = dict_path,
        },
        &stats,
    );
    try std.testing.expectEqual(@as(usize, 1), stats.raw);
    try std.testing.expectEqual(@as(usize, 1), stats.text_set);
    try std.testing.expectEqual(@as(usize, 1), stats.lua);

    try std.testing.expectError(error.FileNotFound, objects.statFile(io, "creature.txt.bak", .{}));
    try std.testing.expectError(error.FileNotFound, objects.statFile(io, "phrases.txt.bak", .{}));
    try std.testing.expectError(error.FileNotFound, init.statFile(io, "common.lua.bak", .{}));
}

test "translate_external_files: refreshes stale backup when updated source needs no translation" {
    const clean_game = @import("clean_game.zig");
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{ .iterate = true });
    defer temp.cleanup();
    try temp.dir.createDirPath(io, "data/vanilla/vanilla_test/objects");
    const objects = try temp.dir.openDir(io, "data/vanilla/vanilla_test/objects", .{});
    defer objects.close(io);

    try objects.writeFile(io, .{
        .sub_path = "creature.txt",
        .data = "[OBJECT:CREATURE]\n[CREATURE:DWARF]\n[NAME:dwarf]\n",
    });
    try temp.dir.writeFile(io, .{ .sub_path = "raw.csv", .data = "[NAME:dwarf],,[NAME:дварф]\n" });

    const game_path = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(game_path);
    const raw_path = try std.fs.path.join(allocator, &.{ game_path, "raw.csv" });
    defer allocator.free(raw_path);

    try translateExternalFiles(
        io,
        allocator,
        game_path,
        .{ .raw = raw_path },
        null,
    );

    const updated = "[OBJECT:CREATURE]\n[CREATURE:DWARF]\n[NAME:unmatched]\n";
    try objects.writeFile(io, .{ .sub_path = "creature.txt", .data = updated });

    try translateExternalFiles(
        io,
        allocator,
        game_path,
        .{ .raw = raw_path },
        null,
    );

    const refreshed_backup = try objects.readFileAlloc(io, "creature.txt.bak", allocator, .unlimited);
    defer allocator.free(refreshed_backup);
    try std.testing.expectEqualStrings(updated, refreshed_backup);

    try clean_game.cleanGame(io, allocator, game_path);
    const after_clean = try objects.readFileAlloc(io, "creature.txt", allocator, .unlimited);
    defer allocator.free(after_clean);
    try std.testing.expectEqualStrings(updated, after_clean);
}
