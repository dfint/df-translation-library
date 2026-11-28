const std = @import("std");
const parse_raws = @import("parse_raws.zig");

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
            const end = std.mem.indexOfScalar(u8, rest, '\n') orelse return .{ .remaining = raw[raw.len..] };
            return .{ .remaining = rest[end + 1 ..] };
        }
        return error.MissingTextSetHeader;
    }

    /// Returns a body line and its original line ending, including blank lines.
    pub fn next(self: *LineIterator) ?Line {
        const remaining = self.remaining;
        if (remaining.len == 0) return null;
        const newline = std.mem.indexOfScalar(u8, remaining, '\n');
        const end = newline orelse remaining.len;
        const next_start = if (newline != null) end + 1 else end;
        self.remaining = remaining[next_start..];
        const text_end = if (newline != null and end > 0 and remaining[end - 1] == '\r') end - 1 else end;
        const body = remaining[0..text_end];
        return .{
            .text = body,
            .ending = remaining[text_end..next_start],
            .is_translatable = isLineTranslatable(body),
        };
    }
};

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
