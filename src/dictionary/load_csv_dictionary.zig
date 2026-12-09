const std = @import("std");

const Dictionary = @import("Dictionary.zig");
const parse_csv = @import("parse_csv.zig");

pub const Layout = enum { contextual, context_free, text_set };

const CsvDictionaryIterator = struct {
    parser: *parse_csv.CsvParser,
    layout: Layout,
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
        if (self.layout == .context_free) {
            if (values.len != 2) return error.InvalidExecutableDictionaryRow;
            const original = values[0];
            const translation = values[1];
            if (original.len == 0 or translation.len == 0)
                return .{ .{ .original_string = "" }, "" };
            if (std.mem.indexOfScalar(u8, original, 0) != null or
                std.mem.indexOfScalar(u8, translation, 0) != null)
                return error.InvalidExecutableDictionaryRow;
            return .{ .{ .original_string = original }, translation };
        }
        if (self.layout == .text_set and values.len == 2)
            return .{ .{ .original_string = values[0] }, values[1] };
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

/// Loads a CSV dictionary in the selected layout and owns its strings.
pub fn loadFromFile(
    io: std.Io,
    allocator: std.mem.Allocator,
    dictionary_path: []const u8,
    layout: Layout,
) !Dictionary {
    const cwd = std.Io.Dir.cwd();
    const csv = try cwd.readFileAlloc(io, dictionary_path, allocator, .unlimited);
    defer allocator.free(csv);

    return loadFromBytes(allocator, csv, layout);
}

/// Loads a CSV dictionary with the specified column layout and owns its strings.
pub fn loadFromBytes(allocator: std.mem.Allocator, csv: []const u8, layout: Layout) !Dictionary {
    var csv_parser = parse_csv.CsvParser{ .allocator = allocator, .input = csv };
    var iterator = CsvDictionaryIterator{ .parser = &csv_parser, .layout = layout };
    defer iterator.deinit();
    return Dictionary.loadFromIterator(allocator, &iterator);
}

test "load_csv_dictionary: distinguishes contextual and context-free CSV layouts" {
    const allocator = std.testing.allocator;
    var context_free = try loadFromBytes(allocator, "A,B\n", .context_free);
    defer context_free.deinit();
    try std.testing.expectEqualStrings("B", (try context_free.get(.{ .original_string = "A" })).?);

    var contextual = try loadFromBytes(allocator, "A,menu,B\n", .contextual);
    defer contextual.deinit();
    try std.testing.expectEqualStrings("B", (try contextual.get(.{ .original_string = "A", .context = "menu" })).?);
    try std.testing.expect((try contextual.get(.{ .original_string = "A" })) == null);

    try std.testing.expectError(error.InvalidCsvDictionaryRow, loadFromBytes(allocator, "A,B\n", .contextual));
    try std.testing.expectError(error.InvalidExecutableDictionaryRow, loadFromBytes(
        allocator,
        "A,menu,B\n",
        .context_free,
    ));
}
