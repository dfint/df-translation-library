const std = @import("std");

const df_translation_library = @import("df_translation_library");
const load_csv_dictionary = df_translation_library.load_csv_dictionary;

/// Translates one RAW, TEXT_SET, or Lua file using a CSV dictionary with original, context, and translation columns.
pub fn translateExternalFile(
    io: std.Io,
    allocator: std.mem.Allocator,
    raw_path: []const u8,
    dictionary_path: []const u8,
    output_path: []const u8,
) !void {
    const cwd = std.Io.Dir.cwd();
    const raw = try cwd.readFileAlloc(io, raw_path, allocator, .unlimited);
    defer allocator.free(raw);
    var dictionary = try load_csv_dictionary.loadFromFile(io, allocator, dictionary_path);
    defer dictionary.deinit();

    const translated = try df_translation_library.translate_external_file.translateExternalFileByPath(
        allocator,
        raw_path,
        raw,
        &dictionary,
    );
    defer allocator.free(translated);

    const output_file = try cwd.createFile(io, output_path, .{ .truncate = true });
    defer output_file.close(io);
    try output_file.writeStreamingAll(io, translated);
}
