const std = @import("std");

const whitespace = " \t\r\n\x0b\x0c";
const ignored_line_starts = [_][]const u8{
    "require ", "require(", "get_debug_logger(", "o(",  "l(",   "l1(",
    "l2(",      "l3(",      "l4(",               "l5(", "log(", "res.info=",
};
const ignored_strings = [_][]const u8{
    "cond", "glitchstuff", "buggy", "glitch demon:glitch demons:glitch demon", "unique",
};

pub const Token = struct {
    /// Byte offset of the literal's contents within the input.
    offset: usize,
    /// Contents between the double quotes, with source escapes intact.
    text: []const u8,
    context: ?[]const u8,
    line_number: usize,
    is_condition: bool,

    /// Reports whether the decoded literal is eligible for translation.
    pub fn isTranslatable(self: Token, decoded: []const u8) bool {
        return !self.is_condition and isTranslatableText(decoded);
    }
};

pub const ParseError = error{ UnterminatedLuaLiteral, EscapedLuaQuote };

pub const Iterator = struct {
    raw: []const u8,
    position: usize = 0,
    line: []const u8 = "",
    line_offset: usize = 0,
    cursor: usize = 0,
    line_number: usize = 0,
    context: ?[]const u8 = null,
    nesting: usize = 0,

    /// Yields the next double-quoted literal and its position and context.
    /// Returns an error for an unterminated literal or an escaped double quote.
    pub fn next(self: *Iterator) ParseError!?Token {
        while (true) {
            if (try self.nextOnLine()) |token| return token;
            if (self.position == self.raw.len) return null;
            self.readLine();
        }
    }

    /// Loads the next line and updates the table context.
    fn readLine(self: *Iterator) void {
        self.line_offset = self.position;
        const end = std.mem.indexOfScalarPos(u8, self.raw, self.position, '\n') orelse self.raw.len;
        self.position = if (end < self.raw.len) end + 1 else end;
        self.line_number += 1;

        const full_line = self.raw[self.line_offset..end];
        // Game data has no `--` inside quoted literals, so this lightweight parser treats it as a comment marker.
        self.line = full_line[0 .. std.mem.indexOf(u8, full_line, "--") orelse full_line.len];
        self.cursor = self.line.len;
        const stripped = std.mem.trim(u8, self.line, whitespace);
        for (ignored_line_starts) |prefix| {
            if (std.mem.startsWith(u8, stripped, prefix)) return;
        }

        if (self.context != null) {
            self.nesting += std.mem.count(u8, self.line, "{");
            self.nesting -|= std.mem.count(u8, self.line, "}");
            if (self.nesting == 0) self.context = null;
        }
        if (tableName(stripped)) |name| {
            self.context = name;
            self.nesting = 1;
            return;
        }
        self.cursor = 0;
    }

    /// Finds a literal on the current line and checks for a preceding comparison.
    fn nextOnLine(self: *Iterator) ParseError!?Token {
        const start = std.mem.indexOfScalarPos(u8, self.line, self.cursor, '"') orelse return null;
        const end = std.mem.indexOfScalarPos(u8, self.line, start + 1, '"') orelse return error.UnterminatedLuaLiteral;
        var backslash_start = end;
        while (backslash_start > start + 1 and self.line[backslash_start - 1] == '\\') {
            backslash_start -= 1;
        }
        if ((end - backslash_start) % 2 != 0) return error.EscapedLuaQuote;
        const prefix = std.mem.trimEnd(u8, self.line[self.cursor..start], whitespace);
        self.cursor = end + 1;
        return Token{
            .offset = self.line_offset + start + 1,
            .text = self.line[start + 1 .. end],
            .context = self.context,
            .line_number = self.line_number,
            .is_condition = std.mem.endsWith(u8, prefix, "==") or std.mem.endsWith(u8, prefix, "~="),
        };
    }
};

/// Returns the name from a line containing only a table assignment opener.
fn tableName(line: []const u8) ?[]const u8 {
    const equals = std.mem.indexOfScalar(u8, line, '=') orelse return null;
    if (!std.mem.eql(u8, std.mem.trim(u8, line[equals + 1 ..], whitespace), "{")) return null;
    const name = std.mem.trimEnd(u8, line[0..equals], whitespace);
    if (name.len == 0) return null;
    for (name) |byte| {
        if (!isWord(byte) and byte != '.') return null;
    }
    return name;
}

/// Checks whether a byte belongs to an ASCII word.
fn isWord(byte: u8) bool {
    return std.ascii.isAlphanumeric(byte) or byte == '_';
}

/// Applies the reference extractor's string filters to ASCII identifiers and text.
fn isTranslatableText(text: []const u8) bool {
    for (ignored_strings) |ignored| {
        if (std.mem.eql(u8, text, ignored)) return false;
    }
    for (text, 0..) |byte, index| {
        if (!isWord(byte)) break;
        if (index > 0 and std.ascii.isDigit(byte)) return false;
    }

    var brackets: isize = 0;
    var has_lowercase = false;
    var has_tag_colon = false;
    for (text, 0..) |byte, index| {
        switch (byte) {
            '[' => brackets += 1,
            ']' => {
                if (has_tag_colon) return false;
                brackets -= 1;
            },
            ':' => has_tag_colon = brackets > 0,
            '_' => if (index > 0 and index + 1 < text.len and
                std.ascii.isLower(text[index - 1]) and std.ascii.isLower(text[index + 1])) return false,
            else => if (brackets == 0 and std.ascii.isLower(byte)) {
                has_lowercase = true;
            },
        }
    }
    return has_lowercase;
}

test "parse_lua: tracks literal offsets and table context across lines" {
    const raw = "dialog.lines = {\r\n  {\r\n    \"hello\", \"other\" -- \"comment\"\r\n  }\r\n}\r\nprint(\"outside\")";
    var iterator = Iterator{ .raw = raw };
    const hello = (try iterator.next()).?;
    try std.testing.expectEqualStrings("hello", hello.text);
    try std.testing.expectEqualStrings("hello", raw[hello.offset..][0..hello.text.len]);
    try std.testing.expectEqualStrings("dialog.lines", hello.context.?);
    try std.testing.expectEqual(@as(usize, 3), hello.line_number);
    try std.testing.expectEqualStrings("other", (try iterator.next()).?.text);
    try std.testing.expectEqual(@as(?[]const u8, null), (try iterator.next()).?.context);
    try std.testing.expect(try iterator.next() == null);
}

test "parse_lua: filters comparisons and service strings" {
    var iterator = Iterator{ .raw = "require(\"some module\")\nif x ~= \"compare\" then print(\"words\") end" };
    const comparison = (try iterator.next()).?;
    try std.testing.expect(!comparison.isTranslatable(comparison.text));
    const words = (try iterator.next()).?;
    try std.testing.expect(words.isTranslatable(words.text));
    for ([_][]const u8{ "cond", "item42", "two_words", "[TAG:foo] text", "[lowercase]", "UPPER" }) |value| {
        try std.testing.expect(!isTranslatableText(value));
    }
}

test "parse_lua: parses table names and filters tags in the game fixture" {
    const raw = try std.Io.Dir.cwd().readFileAlloc(
        std.testing.io,
        "test_data/evil.lua",
        std.testing.allocator,
        .unlimited,
    );
    defer std.testing.allocator.free(raw);

    var iterator = Iterator{ .raw = raw };
    const first = (try iterator.next()).?;
    try std.testing.expectEqual(@as(usize, 3), first.line_number);
    try std.testing.expectEqualStrings("cursed", first.text);
    try std.testing.expectEqualStrings("cloud_adjs", first.context.?);
    try std.testing.expect(first.isTranslatable(first.text));

    var found_cloud_name = false;
    var found_raw_tag = false;
    while (try iterator.next()) |token| {
        if (token.line_number == 26 and std.mem.eql(u8, token.text, "mist")) {
            try std.testing.expectEqualStrings("cloud_names", token.context.?);
            try std.testing.expect(token.isTranslatable(token.text));

            const kind = (try iterator.next()).?;
            try std.testing.expectEqual(token.line_number, kind.line_number);
            try std.testing.expectEqualStrings("GAS", kind.text);
            try std.testing.expect(!kind.isTranslatable(kind.text));
            found_cloud_name = true;
        }
        if (std.mem.eql(u8, token.text, "[DISPLAY_COLOR:1:0:1]")) {
            try std.testing.expect(token.context == null);
            try std.testing.expect(!token.isTranslatable(token.text));
            found_raw_tag = true;
        }
    }
    try std.testing.expect(found_cloud_name);
    try std.testing.expect(found_raw_tag);
}

test "parse_lua: reports a missing closing quote before a comment or line ending" {
    for ([_][]const u8{ "print(\"hello -- world\")", "print(\"hello\n\"world\")" }) |raw| {
        var iterator = Iterator{ .raw = raw };
        try std.testing.expectError(error.UnterminatedLuaLiteral, iterator.next());
    }
}

test "parse_lua: reports escaped double quotes inside literals" {
    const raw =
        \\print("hello \"world\"")
    ;
    var iterator = Iterator{ .raw = raw };
    try std.testing.expectError(error.EscapedLuaQuote, iterator.next());
}

test "parse_lua: accepts a closing quote after an escaped backslash" {
    const raw =
        \\print("path\\") -- \"comment\"
    ;
    var iterator = Iterator{ .raw = raw };
    try std.testing.expectEqualStrings("path\\\\", (try iterator.next()).?.text);
    try std.testing.expect(try iterator.next() == null);
}
