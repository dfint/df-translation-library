const std = @import("std");

pub const BackupManager = @import("common/BackupManager.zig");
const error_log = @import("common/error_log.zig");
pub const CsvRowWriter = @import("dictionary/CsvRowWriter.zig");
pub const analyzeExecutable = @import("executable/analyze_executable.zig").analyzeExecutable;
pub const extractContextStrings = @import("executable/extract_context_strings.zig").extractContextStrings;
pub const ExtractExecutableStringsOptions = @import("executable/extract_executable_strings.zig").ScanOptions;
pub const extractExecutableStrings = @import("executable/extract_executable_strings.zig").extractExecutableStrings;
pub const extractExecutableStringsWithOptions = @import("executable/extract_executable_strings.zig").extractExecutableStringsWithOptions;
pub const patch_executable = @import("executable/patch_executable.zig");
const patch_command = @import("executable/patch_executable_command.zig");
const batch = @import("external_files/translate_external_files.zig");
const batch_command = @import("external_files/translate_external_files_command.zig");
pub const translateExternalFiles = batch.translateExternalFiles;
pub const cleanGame = @import("external_files/clean_game.zig").cleanGame;
pub const restoreExternalFiles = batch.restoreExternalFiles;
pub const TranslationStats = batch.TranslationStats;
pub const TranslationOptions = batch_command.Options;
pub const patchExecutable = patch_command.patchExecutable;
pub const PatchExecutableOptions = patch_command.Options;
pub const PatchSummary = patch_command.PatchSummary;
pub const patchExecutableWithOptions = patch_command.patchExecutableWithOptions;
pub const translateGameFiles = batch_command.translateExternalFiles;
pub const setLogPath = error_log.setLogPath;
pub const clearLogPath = error_log.clearLogPath;
pub const logError = error_log.logError;

/// Returns 0 on success, 1 on operation failure, or 2 for a missing required argument.
fn runCAbi(comptime name: []const u8, comptime operation: anytype, args: anytype) c_int {
    var allocator: std.heap.DebugAllocator(.{}) = .init;
    defer _ = allocator.deinit();
    var io: std.Io.Threaded = .init_single_threaded;
    defer io.deinit();

    @call(.auto, operation, .{ io.io(), allocator.allocator() } ++ args) catch |err| {
        error_log.logError(io.io(), name, @errorName(err), null);
        std.debug.print("{s}: {s}\n", .{ name, @errorName(err) });
        return 1;
    };
    return 0;
}

/// Logs a missing required C ABI argument and returns its documented status code.
fn missingCAbiArgument(operation: []const u8, argument: []const u8) c_int {
    var io: std.Io.Threaded = .init_single_threaded;
    defer io.deinit();

    error_log.logError(
        io.io(),
        operation,
        "MissingRequiredArgument",
        argument,
    );
    return 2;
}

/// Sets the log file path for C ABI error logging, or disables logging when null.
/// Returns 0 on success or 1 on failure.
pub export fn set_log_file(log_path: ?[*:0]const u8) c_int {
    const path = if (log_path) |value| std.mem.span(value) else null;
    error_log.setLogPath(path) catch |err| {
        std.debug.print("set_log_file: {s}\n", .{@errorName(err)});
        return 1;
    };
    return 0;
}

fn patchExecutableAbi(
    io: std.Io,
    allocator: std.mem.Allocator,
    source: []const u8,
    dictionary: []const u8,
    output: ?[]const u8,
    untranslated: ?[]const u8,
) !void {
    _ = try patchExecutable(
        io,
        allocator,
        source,
        dictionary,
        output,
        untranslated,
        false,
        null,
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
    raw_dictionary: ?[]const u8,
    text_set_dictionary: ?[]const u8,
    lua_dictionary: ?[]const u8,
    strip_language_diacritics: bool,
) !void {
    try batch_command.translateExternalFiles(io, allocator, .{
        .game = game,
        .raw_dictionary = raw_dictionary,
        .text_set_dictionary = text_set_dictionary,
        .lua_dictionary = lua_dictionary,
        .strip_language_diacritics = strip_language_diacritics,
    }, null);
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

/// Translates external game files through the C ABI. Null dictionary paths skip their file types.
/// Returns 0 on success, 1 on failure, or 2 for a null game path.
pub export fn translate_external_files(
    game_path: ?[*:0]const u8,
    raw_dictionary: ?[*:0]const u8,
    text_set_dictionary: ?[*:0]const u8,
    lua_dictionary: ?[*:0]const u8,
    strip_language_diacritics: bool,
) c_int {
    const game = std.mem.span(game_path orelse return missingCAbiArgument("translate_external_files", "game_path"));
    const raw = if (raw_dictionary) |path| std.mem.span(path) else null;
    const text_set = if (text_set_dictionary) |path| std.mem.span(path) else null;
    const lua = if (lua_dictionary) |path| std.mem.span(path) else null;
    return runCAbi(
        "translate_external_files",
        translateExternalFilesAbi,
        .{ game, raw, text_set, lua, strip_language_diacritics },
    );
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

test "root: C ABI methods validate required paths and allow null dictionaries" {
    try std.testing.expectEqual(@as(c_int, 0), set_log_file(null));
    try std.testing.expectEqual(@as(c_int, 1), set_log_file(""));
    try std.testing.expectEqual(@as(c_int, 2), patch_executable_file(null, null, null, null));
    try std.testing.expectEqual(@as(c_int, 2), restore_executable(null));
    try std.testing.expectEqual(@as(c_int, 2), clean(null));
    try std.testing.expectEqual(@as(c_int, 2), restore_external_files(null));
    try std.testing.expectEqual(
        @as(c_int, 2),
        translate_external_files(
            null,
            null,
            null,
            null,
            false,
        ),
    );
    try std.testing.expectEqual(
        @as(c_int, 1),
        translate_external_files(
            "game",
            null,
            null,
            null,
            false,
        ),
    );
    try std.testing.expectEqual(
        @as(c_int, 1),
        translate_external_files(
            "game",
            null,
            null,
            null,
            true,
        ),
    );
    try std.testing.expectEqual(
        @as(c_int, 1),
        translate_external_files(
            "game",
            "dictionary.csv",
            null,
            null,
            false,
        ),
    );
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

test {
    const extract_executable_strings_tests = @import("executable/extract_executable_strings.zig");
    const extract_context_strings_tests = @import("executable/extract_context_strings.zig");
    _ = extract_executable_strings_tests;
    _ = extract_context_strings_tests;
}
