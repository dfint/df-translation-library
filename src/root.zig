const std = @import("std");

pub const CsvRowWriter = @import("CsvRowWriter.zig");
pub const BackupManager = @import("BackupManager.zig");
pub const analyzeExecutable = @import("analyze_executable.zig").analyzeExecutable;
pub const patch_executable = @import("patch_executable.zig");
const batch = @import("translate_external_files.zig");
const batch_command = @import("translate_external_files_command.zig");
const patch_command = @import("patch_executable_command.zig");
const error_log = @import("error_log.zig");
pub const translateExternalFiles = batch.translateExternalFiles;
pub const cleanGame = @import("clean_game.zig").cleanGame;
pub const restoreExternalFiles = batch.restoreExternalFiles;
pub const TranslationStats = batch.TranslationStats;
pub const TranslationOptions = batch_command.Options;
pub const patchExecutable = patch_command.patchExecutable;
pub const translateGameFiles = batch_command.translateExternalFiles;

/// Returns 0 on success, 1 on operation failure, or 2 for a missing required argument.
fn runCAbi(comptime name: []const u8, comptime operation: anytype, args: anytype) c_int {
    var allocator: std.heap.DebugAllocator(.{}) = .init;
    defer _ = allocator.deinit();
    var io: std.Io.Threaded = .init_single_threaded;
    defer io.deinit();

    @call(.auto, operation, .{ io.io(), allocator.allocator() } ++ args) catch |err| {
        error_log.logError(io.io(), allocator.allocator(), name, @errorName(err), null);
        std.debug.print("{s}: {s}\n", .{ name, @errorName(err) });
        return 1;
    };
    return 0;
}

/// Logs a missing required C ABI argument and returns its documented status code.
fn missingCAbiArgument(operation: []const u8, argument: []const u8) c_int {
    var allocator: std.heap.DebugAllocator(.{}) = .init;
    defer _ = allocator.deinit();
    var io: std.Io.Threaded = .init_single_threaded;
    defer io.deinit();

    error_log.logError(
        io.io(),
        allocator.allocator(),
        operation,
        "MissingRequiredArgument",
        argument,
    );
    return 2;
}

fn patchExecutableAbi(
    io: std.Io,
    allocator: std.mem.Allocator,
    source: []const u8,
    dictionary: []const u8,
    output: ?[]const u8,
    untranslated: ?[]const u8,
) !void {
    try patchExecutable(
        io,
        allocator,
        source,
        dictionary,
        output,
        untranslated,
        false,
        null,
        false,
    );
}

fn restoreExecutableAbi(io: std.Io, allocator: std.mem.Allocator, source: []const u8) !void {
    try patch_executable.restoreExecutable(io, allocator, source);
}

fn cleanGameAbi(io: std.Io, allocator: std.mem.Allocator, game: []const u8) !void {
    try cleanGame(io, allocator, game);
}

fn restoreExternalFilesAbi(io: std.Io, allocator: std.mem.Allocator, game: []const u8) !void {
    try restoreExternalFiles(io, allocator, game);
}

fn translateExternalFilesAbi(
    io: std.Io,
    allocator: std.mem.Allocator,
    game: []const u8,
    raw_dictionary: []const u8,
    text_set_dictionary: []const u8,
    lua_dictionary: []const u8,
) !void {
    try batch_command.translateExternalFiles(io, allocator, .{
        .game = game,
        .raw_dictionary = raw_dictionary,
        .text_set_dictionary = text_set_dictionary,
        .lua_dictionary = lua_dictionary,
    }, false);
}

/// Patches an executable, returning 0 on success, 1 on failure, or 2 for a missing source.
/// A null dictionary uses `dfint_dictionary.csv`; output and untranslated report are optional.
pub export fn patch_executable_file(
    source_path: ?[*:0]const u8,
    dictionary_path: ?[*:0]const u8,
    output_path: ?[*:0]const u8,
    untranslated_path: ?[*:0]const u8,
) c_int {
    const source = std.mem.span(source_path orelse return missingCAbiArgument(
        "patch_executable_file",
        "source_path",
    ));
    const dictionary = if (dictionary_path) |path| std.mem.span(path) else "dfint_dictionary.csv";
    const output = if (output_path) |path| std.mem.span(path) else null;
    const untranslated = if (untranslated_path) |path| std.mem.span(path) else null;
    return runCAbi("patch_executable_file", patchExecutableAbi, .{ source, dictionary, output, untranslated });
}

/// Restores an executable from its adjacent backup. Returns 0 on success, 1 on failure, or 2 for a null path.
pub export fn restore_executable(source_path: ?[*:0]const u8) c_int {
    const source = std.mem.span(source_path orelse return missingCAbiArgument("restore_executable", "source_path"));
    return runCAbi("restore_executable", restoreExecutableAbi, .{source});
}

/// Cleans managed backups for a game installation. Returns 0 on success, 1 on failure, or 2 for a null path.
pub export fn clean(game_path: ?[*:0]const u8) c_int {
    const game = std.mem.span(game_path orelse return missingCAbiArgument("clean", "game_path"));
    return runCAbi("clean", cleanGameAbi, .{game});
}

/// Restores translated external files. Returns 0 on success, 1 on failure, or 2 for a null game path.
pub export fn restore_external_files(game_path: ?[*:0]const u8) c_int {
    const game = std.mem.span(game_path orelse return missingCAbiArgument("restore_external_files", "game_path"));
    return runCAbi("restore_external_files", restoreExternalFilesAbi, .{game});
}

/// Translates external game files through the C ABI using four null-terminated paths.
/// Returns 0 on success, 1 on failure, or 2 for a null argument.
pub export fn translate_external_files(
    game_path: ?[*:0]const u8,
    raw_dictionary: ?[*:0]const u8,
    text_set_dictionary: ?[*:0]const u8,
    lua_dictionary: ?[*:0]const u8,
) c_int {
    const game = std.mem.span(game_path orelse return missingCAbiArgument("translate_external_files", "game_path"));
    const raw = std.mem.span(raw_dictionary orelse return missingCAbiArgument(
        "translate_external_files",
        "raw_dictionary",
    ));
    const text_set = std.mem.span(text_set_dictionary orelse return missingCAbiArgument(
        "translate_external_files",
        "text_set_dictionary",
    ));
    const lua = std.mem.span(lua_dictionary orelse return missingCAbiArgument(
        "translate_external_files",
        "lua_dictionary",
    ));
    return runCAbi("translate_external_files", translateExternalFilesAbi, .{ game, raw, text_set, lua });
}

/// Records its input to verify argument forwarding through `runCAbi`.
fn cAbiSuccessStub(
    io: std.Io,
    allocator: std.mem.Allocator,
    value: usize,
    received: *usize,
) !void {
    _ = io;
    _ = allocator;
    received.* = value;
}

/// Returns a deterministic error to verify `runCAbi` failure mapping.
fn cAbiFailureStub(io: std.Io, allocator: std.mem.Allocator) !void {
    _ = io;
    _ = allocator;
    return error.TestOperationFailed;
}

test "root: C ABI methods reject null required arguments" {
    try std.testing.expectEqual(@as(c_int, 2), patch_executable_file(null, null, null, null));
    try std.testing.expectEqual(@as(c_int, 2), restore_executable(null));
    try std.testing.expectEqual(@as(c_int, 2), clean(null));
    try std.testing.expectEqual(@as(c_int, 2), restore_external_files(null));
    try std.testing.expectEqual(@as(c_int, 2), translate_external_files(null, null, null, null));
    try std.testing.expectEqual(@as(c_int, 2), translate_external_files("game", null, null, null));
}

test "root: runCAbi forwards arguments and maps operation results" {
    var received: usize = 0;
    try std.testing.expectEqual(
        @as(c_int, 0),
        runCAbi("test", cAbiSuccessStub, .{ 42, &received }),
    );
    try std.testing.expectEqual(@as(usize, 42), received);
    try std.testing.expectEqual(@as(c_int, 1), runCAbi("test", cAbiFailureStub, .{}));
}
