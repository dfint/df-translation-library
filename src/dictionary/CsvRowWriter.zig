const std = @import("std");

output: *std.Io.Writer,

/// Writes one row in the Python csv unix dialect, with all fields quoted and an LF terminator.
pub fn writeRow(self: @This(), fields: []const []const u8) !void {
    const writer = self.output;
    for (fields, 0..) |field, index| {
        if (index != 0) try writer.writeByte(',');
        try writeField(writer, field);
    }
    try writer.writeByte('\n');
}

/// Quotes a CSV field and doubles embedded quotes, preserving arbitrary bytes.
fn writeField(writer: *std.Io.Writer, field: []const u8) !void {
    try writer.writeByte('"');
    var parts = std.mem.splitScalar(u8, field, '"');
    try writer.writeAll(parts.first());
    while (parts.next()) |part| {
        try writer.writeAll("\"\"");
        try writer.writeAll(part);
    }
    try writer.writeByte('"');
}

test "CsvRowWriter: matches the unix dialect and preserves field bytes" {
    var buffer: [64]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buffer);
    const csv: @This() = .{ .output = &writer };
    try csv.writeRow(&.{ "", "a,b", "say \"yes\"", "one\r\ntwo", "\xff" });
    try std.testing.expectEqualStrings("\"\",\"a,b\",\"say \"\"yes\"\"\",\"one\r\ntwo\",\"\xff\"\n", writer.buffered());
}
