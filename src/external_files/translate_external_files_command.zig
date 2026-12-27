const std = @import("std");
const batch = @import("translate_external_files.zig");

/// Command options for translating external game files.
pub const Options = struct {
    game: ?[]const u8 = null,
    raw_dictionary: ?[]const u8 = null,
    text_set_dictionary: ?[]const u8 = null,
    lua_dictionary: ?[]const u8 = null,
    strip_language_diacritics: bool = false,
};

/// Translates external game files and optionally records per-type totals, including on partial failures.
pub fn translateExternalFiles(
    io: std.Io,
    allocator: std.mem.Allocator,
    opts: Options,
    out_stats: ?*batch.TranslationStats,
) !void {
    if (out_stats) |counts| counts.* = .{};
    if (opts.raw_dictionary == null //
    and opts.text_set_dictionary == null //
    and opts.lua_dictionary == null //
    and !opts.strip_language_diacritics) {
        return error.MissingDictionaries;
    }

    var local_stats: batch.TranslationStats = .{};
    const stats = out_stats orelse &local_stats;
    try batch.translateExternalFiles(
        io,
        allocator,
        opts.game orelse return error.MissingGamePath,
        .{
            .raw = opts.raw_dictionary,
            .text_set = opts.text_set_dictionary,
            .lua = opts.lua_dictionary,
            .strip_language_diacritics = opts.strip_language_diacritics,
        },
        stats,
    );
}
