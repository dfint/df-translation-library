const std = @import("std");

const df_translation_library = @import("df_translation_library");
const CsvParser = df_translation_library.parse_csv.CsvParser;
const CsvRow = df_translation_library.parse_csv.Row;
const Dictionary = df_translation_library.Dictionary;
const DictionaryKey = Dictionary.DictionaryKey;

const CsvDictionaryIterator = struct {
    parser: *CsvParser,
    current_row: ?CsvRow = null,

    pub fn deinit(self: *@This()) void {
        if (self.current_row) |*row| row.deinit();
    }

    pub fn next(self: *@This()) !?struct { DictionaryKey, []const u8 } {
        if (self.current_row) |*row| row.deinit();
        self.current_row = null;

        const row = try self.parser.next() orelse return null;
        self.current_row = row;
        const values = self.current_row.?.values;
        if (values.len < 3) return error.InvalidCsvDictionaryRow;

        return .{
            .{
                .original_string = values[0],
                .context = if (values[1].len == 0) null else values[1],
            },
            values[2],
        };
    }
};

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
    var dictionary = try loadDictionary(io, allocator, dictionary_path);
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

/// Loads a three-column CSV dictionary, owning all strings independently of the CSV.
pub fn loadDictionary(io: std.Io, allocator: std.mem.Allocator, dictionary_path: []const u8) !Dictionary {
    const cwd = std.Io.Dir.cwd();
    const csv = try cwd.readFileAlloc(io, dictionary_path, allocator, .unlimited);
    defer allocator.free(csv);

    var csv_parser = CsvParser{ .allocator = allocator, .input = csv };
    var iterator = CsvDictionaryIterator{ .parser = &csv_parser };
    defer iterator.deinit();
    return Dictionary.loadFromIterator(allocator, &iterator);
}
