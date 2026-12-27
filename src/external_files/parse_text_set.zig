const std = @import("std");
const parse_raws = @import("parse_raws.zig");

/// Single line of a `TEXT_SET` file with its line ending and translatability flag.
pub const Line = struct {
    text: []const u8,
    ending: []const u8,
    is_translatable: bool,
};

/// Iterates over body lines, borrowing slices from the original file.
pub const LineIterator = struct {
    remaining: []const u8,

    /// Skips the header through the end of the line containing the TEXT_SET tag.
    pub fn init(raw: []const u8) !LineIterator {
        var tokenizer = parse_raws.StringTokenizer{ .raw = raw };
        while (tokenizer.next()) |token| {
            if (!token.is_tag) continue;
            var parts = parse_raws.TagPartsIterator{ .raw = token.text };
            const name = parts.next() orelse return error.InvalidTextSetHeader;
            if (token.text[token.text.len - 1] != ']') return error.InvalidTextSetHeader;
            if (std.mem.eql(u8, name, "OBJECT")) continue;
            if (!std.mem.eql(u8, name, "TEXT_SET")) return error.InvalidTextSetHeader;
            const rest = raw[tokenizer.pos..];
            const end = std.mem.indexOfAny(u8, rest, "\r\n") orelse return .{ .remaining = raw[raw.len..] };
            return .{ .remaining = rest[lineEndingEnd(rest, end)..] };
        }
        return error.MissingTextSetHeader;
    }

    /// Returns a body line and its original line ending, including blank lines.
    pub fn next(self: *LineIterator) ?Line {
        const remaining = self.remaining;
        if (remaining.len == 0) return null;
        const end = std.mem.indexOfAny(u8, remaining, "\r\n") orelse remaining.len;
        const next_start = if (end < remaining.len) lineEndingEnd(remaining, end) else end;
        self.remaining = remaining[next_start..];
        const body = remaining[0..end];
        return .{
            .text = body,
            .ending = remaining[end..next_start],
            .is_translatable = isLineTranslatable(body),
        };
    }
};

/// Returns the offset after the LF, CR, or CRLF ending at the given start.
fn lineEndingEnd(input: []const u8, start: usize) usize {
    const next = start + 1;
    if (input[start] == '\r' and next < input.len and input[next] == '\n') return next + 1;
    return next;
}

/// Reports whether a line contains non-whitespace text outside complete tags.
fn isLineTranslatable(line: []const u8) bool {
    var rest = std.mem.trimStart(u8, line, " \t\r");
    while (rest.len > 0) {
        if (rest[0] != '[') return true;
        const end = std.mem.indexOfScalar(u8, rest, ']') orelse return true;
        rest = std.mem.trimStart(u8, rest[end + 1 ..], " \t\r");
    }
    return false;
}

test "parse_text_set: iterates over fixture phrases without splitting inline tags" {
    const raw = try std.Io.Dir.cwd().readFileAlloc(
        std.testing.io,
        "test_data/object_text_set.txt",
        std.testing.allocator,
        .unlimited,
    );
    defer std.testing.allocator.free(raw);

    var lines = try LineIterator.init(raw);
    var count: usize = 0;
    while (lines.next()) |line| {
        if (!line.is_translatable) continue;
        count += 1;
        if (count == 5) {
            try std.testing.expectEqualStrings("who forged [PRO_POS] own doom by challenging me", line.text);
        }
        if (count == 7) try std.testing.expectEqualStrings("", line.ending);
    }
    try std.testing.expectEqual(@as(usize, 7), count);
}

test "parse_text_set: identifies lines containing only tags or whitespace" {
    try std.testing.expect(!isLineTranslatable("[NAME]"));
    try std.testing.expect(!isLineTranslatable(" [NAME] [PHRASE]\t"));
    try std.testing.expect(!isLineTranslatable(" \t"));
    try std.testing.expect(isLineTranslatable("[NAME] speaks"));
    try std.testing.expect(isLineTranslatable("[incomplete"));
}

test "parse_text_set: preserves CR, LF, and CRLF line endings" {
    const raw = "[OBJECT:TEXT_SET]\r[TEXT_SET:EXAMPLE]\rfirst\rsecond\r\nthird\nfourth";
    const expected = [_]Line{
        .{ .text = "first", .ending = "\r", .is_translatable = true },
        .{ .text = "second", .ending = "\r\n", .is_translatable = true },
        .{ .text = "third", .ending = "\n", .is_translatable = true },
        .{ .text = "fourth", .ending = "", .is_translatable = true },
    };
    var lines = try LineIterator.init(raw);
    for (expected) |line| {
        try std.testing.expectEqualDeep(line, lines.next().?);
    }
    try std.testing.expect(lines.next() == null);
}
