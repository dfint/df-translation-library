const std = @import("std");

const Dictionary = @import("Dictionary.zig");
const parse_csv = @import("parse_csv.zig");

const CsvDictionaryIterator = struct {
    parser: *parse_csv.CsvParser,
    current_row: ?parse_csv.Row = null,

    /// Releases the last row owned by the iterator.
    fn deinit(self: *@This()) void {
        if (self.current_row) |*row| row.deinit();
    }

    /// Reads the next dictionary entry, borrowing strings from the current row.
    pub fn next(self: *@This()) !?struct { Dictionary.DictionaryKey, []const u8 } {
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

/// Loads a three-column CSV dictionary, owning all strings independently of the CSV.
pub fn loadFromFile(io: std.Io, allocator: std.mem.Allocator, dictionary_path: []const u8) !Dictionary {
    const cwd = std.Io.Dir.cwd();
    const csv = try cwd.readFileAlloc(io, dictionary_path, allocator, .unlimited);
    defer allocator.free(csv);

    var csv_parser = parse_csv.CsvParser{ .allocator = allocator, .input = csv };
    var iterator = CsvDictionaryIterator{ .parser = &csv_parser };
    defer iterator.deinit();
    return Dictionary.loadFromIterator(allocator, &iterator);
}
