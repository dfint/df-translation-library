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

/// Translates external game files and optionally reports totals, including partial failures.
pub fn translateExternalFiles(
    io: std.Io,
    allocator: std.mem.Allocator,
    opts: Options,
    print_summary: bool,
) !void {
    if (opts.raw_dictionary == null and
        opts.text_set_dictionary == null and
        opts.lua_dictionary == null and
        !opts.strip_language_diacritics)
        return error.MissingDictionaries;

    var stats: batch.TranslationStats = .{};
    const result = batch.translateExternalFiles(
        io,
        allocator,
        opts.game orelse return error.MissingGamePath,
        .{
            .raw = opts.raw_dictionary,
            .text_set = opts.text_set_dictionary,
            .lua = opts.lua_dictionary,
            .strip_language_diacritics = opts.strip_language_diacritics,
        },
        &stats,
    );
    if (print_summary) {
        var stdout = std.Io.File.stdout().writer(io, &.{});
        const summary = stdout.interface.print(
            "Processed files: total {d}, failed {d}, succeeded by type: RAW {d}, TEXT_SET {d}, Lua {d}, Language {d}\n",
            .{ stats.total(), stats.failed, stats.raw, stats.text_set, stats.lua, stats.language },
        );
        try result;
        try summary;
    } else {
        try result;
    }
}
