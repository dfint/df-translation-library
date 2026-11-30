const std = @import("std");

pub const parse_raws = @import("parse_raws.zig");
pub const parse_text_set = @import("parse_text_set.zig");
pub const parse_lua = @import("parse_lua.zig");
pub const translate_lua = @import("translate_lua.zig");
pub const load_csv_dictionary = @import("load_csv_dictionary.zig");
pub const parse_csv = @import("parse_csv.zig");
pub const translate_external_file = @import("translate_external_file.zig");
const batch = @import("translate_external_files.zig");
pub const translateExternalFiles = batch.translateExternalFiles;
pub const translate_text_set = @import("translate_text_set.zig");
pub const translate_raw = @import("translate_raw.zig");
pub const Dictionary = @import("Dictionary.zig");
pub const BackupManager = @import("BackupManager.zig");

test "root: imports public modules" {
    _ = parse_raws;
    _ = parse_csv;
    _ = load_csv_dictionary;
    _ = parse_lua;
    _ = translate_lua;
    _ = parse_text_set;
    _ = translate_external_file;
    _ = translateExternalFiles;
    _ = translate_raw;
    _ = translate_text_set;
    _ = BackupManager;
}

/// Runs batch translation through the C ABI using four null-terminated paths.
/// Returns 0 on success, 1 on translation failure, or 2 for a null argument.
pub export fn translate_external_files(
    game_path: ?[*:0]const u8,
    raw_dictionary: ?[*:0]const u8,
    text_set_dictionary: ?[*:0]const u8,
    lua_dictionary: ?[*:0]const u8,
) c_int {
    const game = std.mem.span(game_path orelse return 2);
    const paths: batch.DictionaryPaths = .{
        .raw = std.mem.span(raw_dictionary orelse return 2),
        .text_set = std.mem.span(text_set_dictionary orelse return 2),
        .lua = std.mem.span(lua_dictionary orelse return 2),
    };

    var allocator: std.heap.DebugAllocator(.{}) = .init;
    defer _ = allocator.deinit();
    var io: std.Io.Threaded = .init_single_threaded;
    defer io.deinit();
    translateExternalFiles(io.io(), allocator.allocator(), game, paths) catch |err| {
        std.debug.print("translate_external_files: {s}\n", .{@errorName(err)});
        return 1;
    };
    return 0;
}
