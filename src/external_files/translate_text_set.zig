const std = @import("std");

const Dictionary = @import("../dictionary/Dictionary.zig");
const TextSetLines = @import("parse_text_set.zig").LineIterator;

/// Translates whole TEXT_SET body lines using context-free dictionary keys.
/// The caller owns the returned buffer.
pub fn translateTextSet(allocator: std.mem.Allocator, raw: []const u8, dictionary: *const Dictionary) ![]u8 {
    var lines = try TextSetLines.init(raw);
    var output: std.ArrayList(u8) = .empty;
    errdefer output.deinit(allocator);

    try output.appendSlice(allocator, raw[0 .. raw.len - lines.remaining.len]);
    while (lines.next()) |line| {
        const translation = if (line.is_translatable)
            try dictionary.get(.{ .original_string = line.text })
        else
            null;
        const value = translation orelse "";
        try output.appendSlice(allocator, if (value.len > 0) value else line.text);
        try output.appendSlice(allocator, line.ending);
    }
    return output.toOwnedSlice(allocator);
}
