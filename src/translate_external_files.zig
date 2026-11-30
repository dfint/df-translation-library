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
};

const FileType = enum { raw, text_set, lua };

const Dictionaries = struct {
    raw: *const Dictionary,
    text_set: *const Dictionary,
    lua: *const Dictionary,
};

/// Translates the game's vanilla object files and Lua scripts in place.
/// When supplied, stats is reset and counts all successfully processed eligible files,
/// including files whose contents stayed the same. Counts are available on error.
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

    const vanilla_error = try translateTree(io, allocator, vanilla, "data/vanilla", dictionaries, true, stats);
    const init_error: ?anyerror = if (init) |dir|
        try translateTree(io, allocator, dir, "data/init", dictionaries, false, stats)
    else
        null;
    if (vanilla_error) |err| return err;
    if (init_error) |err| return err;
}

/// Processes regular files, reporting per-file failures and continuing the walk.
fn translateTree(
    io: std.Io,
    allocator: std.mem.Allocator,
    dir: std.Io.Dir,
    label: []const u8,
    dictionaries: Dictionaries,
    includes_objects: bool,
    stats: ?*TranslationStats,
) !?anyerror {
    var walker = try dir.walk(allocator);
    defer walker.deinit();
    var first_error: ?anyerror = null;
    while (try walker.next(io)) |entry| {
        if (entry.kind != .file) continue;
        const extension = std.fs.path.extension(entry.basename);
        if (std.ascii.eqlIgnoreCase(extension, ".lua")) {
            if (std.ascii.eqlIgnoreCase(entry.basename, "language.lua")) continue;
        } else if (!(includes_objects and std.ascii.eqlIgnoreCase(extension, ".txt") and isVanillaObjectPath(entry.path))) {
            continue;
        }

        const file_type = translateFile(io, allocator, entry, dictionaries) catch |err| {
            std.debug.print("{s}/{s}: {s}\n", .{ label, entry.path, @errorName(err) });
            if (first_error == null) first_error = err;
            continue;
        } orelse continue;
        if (stats) |counts| {
            switch (file_type) {
                .raw => counts.raw += 1,
                .text_set => counts.text_set += 1,
                .lua => counts.lua += 1,
            }
        }
    }
    return first_error;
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
    const raw = try entry.dir.readFileAlloc(io, entry.basename, allocator, .unlimited);
    defer allocator.free(raw);

    const file_type: FileType = if (std.ascii.eqlIgnoreCase(std.fs.path.extension(entry.basename), ".lua"))
        .lua
    else
        classifyObject(raw) orelse return null;

    var backup = try BackupManager.initKeepingExtension(io, allocator, entry.dir, entry.basename);
    defer backup.deinit();
    try backup.backup();

    const translated = switch (file_type) {
        .lua => try translate_lua.translateLuaFile(allocator, raw, dictionaries.lua),
        .text_set => try translate_text_set.translateTextSet(allocator, raw, dictionaries.text_set),
        .raw => try translate_raw.translateRawFile(allocator, raw, dictionaries.raw),
    };
    defer allocator.free(translated);
    if (std.mem.eql(u8, raw, translated)) return file_type;

    const stat = try entry.dir.statFile(io, entry.basename, .{ .follow_symlinks = false });
    var output = try entry.dir.createFileAtomic(io, entry.basename, .{
        .permissions = stat.permissions,
        .replace = true,
    });
    defer output.deinit(io);
    try output.file.writeStreamingAll(io, translated);
    try output.replace(io);
    return file_type;
}

/// Classifies a supported RAW or TEXT_SET object file.
fn classifyObject(raw: []const u8) ?FileType {
    const object_type = translate_external_file.getObjectType(raw) orelse return null;
    if (std.mem.eql(u8, object_type, "LANGUAGE")) return null;
    if (std.mem.eql(u8, object_type, "TEXT_SET")) return .text_set;
    return .raw;
}
