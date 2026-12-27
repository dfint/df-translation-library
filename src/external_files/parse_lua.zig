const std = @import("std");

const whitespace = " \t\r\n\x0b\x0c";
const ignored_line_starts = [_][]const u8{
    "require ", "require(", "get_debug_logger(", "o(",  "l(",   "l1(",
    "l2(",      "l3(",      "l4(",               "l5(", "log(", "res.info=",
};
const ignored_strings = [_][]const u8{
    "cond", "glitchstuff", "buggy", "glitch demon:glitch demons:glitch demon", "unique",
};

/// Double-quoted Lua string literal extracted with its source location and context.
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

/// Iterates over double-quoted string literals in a Lua source buffer.
pub const Iterator = struct {
    raw: []const u8,
    position: usize = 0,
    line: []const u8 = "",
    line_offset: usize = 0,
    cursor: usize = 0,
    line_number: usize = 0,
    context: ?[]const u8 = null,
    nesting: usize = 0,
    long_bracket_level: ?usize = null,
    ignore_tokens: bool = false,
    comparison_pending: bool = false,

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

        self.line = self.raw[self.line_offset..end];
        self.cursor = 0;
        self.ignore_tokens = false;
        if (self.long_bracket_level != null) return;

        const code = self.line[0 .. std.mem.indexOf(u8, self.line, "--") orelse self.line.len];
        const stripped = std.mem.trim(u8, code, whitespace);
        for (ignored_line_starts) |prefix| {
            if (std.mem.startsWith(u8, stripped, prefix)) {
                self.ignore_tokens = true;
                return;
            }
        }

        if (self.context != null) {
            self.nesting += std.mem.count(u8, code, "{");
            self.nesting -|= std.mem.count(u8, code, "}");
            if (self.nesting == 0) self.context = null;
        }
        if (tableName(stripped)) |name| {
            self.context = name;
            self.nesting = 1;
        }
    }

    /// Finds the next double-quoted string outside other Lua literals and comments.
    fn nextOnLine(self: *Iterator) ParseError!?Token {
        while (self.cursor < self.line.len) {
            if (self.long_bracket_level) |level| {
                self.skipLongBracket(level);
                continue;
            }
            const start = self.cursor;
            const byte = self.line[start];
            self.cursor += 1;
            if (std.mem.indexOfScalar(u8, whitespace, byte) != null) continue;
            if (byte == '-' and self.cursor < self.line.len and self.line[self.cursor] == '-') {
                self.cursor += 1;
                if (!self.openLongBracket()) self.cursor = self.line.len;
                continue;
            }

            const is_condition = self.comparison_pending;
            self.comparison_pending = false;
            switch (byte) {
                '=', '~' => {
                    if (self.cursor < self.line.len and self.line[self.cursor] == '=') {
                        self.cursor += 1;
                        self.comparison_pending = true;
                    }
                },
                '[' => {
                    self.cursor = start;
                    if (!self.openLongBracket()) self.cursor = start + 1;
                },
                '\'' => self.skipQuotedLiteral('\''),
                '"' => {
                    if (self.ignore_tokens) {
                        self.skipQuotedLiteral('"');
                        continue;
                    }
                    const end = std.mem.indexOfScalarPos(u8, self.line, self.cursor, '"') orelse
                        return error.UnterminatedLuaLiteral;
                    var backslash_start = end;
                    while (backslash_start > start + 1 and self.line[backslash_start - 1] == '\\') {
                        backslash_start -= 1;
                    }
                    if ((end - backslash_start) % 2 != 0) return error.EscapedLuaQuote;
                    self.cursor = end + 1;
                    return Token{
                        .offset = self.line_offset + start + 1,
                        .text = self.line[start + 1 .. end],
                        .context = self.context,
                        .line_number = self.line_number,
                        .is_condition = is_condition,
                    };
                },
                else => {},
            }
        }
        return null;
    }

    /// Skips a non-translatable short string without applying translation-specific escape rules.
    fn skipQuotedLiteral(self: *Iterator, quote: u8) void {
        while (self.cursor < self.line.len) {
            const current = self.line[self.cursor];
            self.cursor += 1;
            if (current == quote) return;
            if (current == '\\' and self.cursor < self.line.len) self.cursor += 1;
        }
    }

    /// Consumes a long-bracket opener at the cursor when present.
    fn openLongBracket(self: *Iterator) bool {
        if (self.cursor == self.line.len or self.line[self.cursor] != '[') return false;
        const level = bracketLevel(self.line[self.cursor..], '[') orelse return false;
        self.long_bracket_level = level;
        self.cursor += level + 2;
        return true;
    }

    /// Skips the body of a long literal or comment up to its matching delimiter.
    fn skipLongBracket(self: *Iterator, level: usize) void {
        while (std.mem.indexOfScalarPos(u8, self.line, self.cursor, ']')) |start| {
            self.cursor = start + 1;
            if (bracketLevel(self.line[start..], ']') == level) {
                self.cursor = start + level + 2;
                self.long_bracket_level = null;
                return;
            }
        }
        self.cursor = self.line.len;
    }
};

/// Returns the number of equals signs between the brackets of a Lua delimiter.
fn bracketLevel(input: []const u8, bracket: u8) ?usize {
    var end: usize = 1;
    while (end < input.len and input[end] == '=') end += 1;
    if (end < input.len and input[end] == bracket) return end - 1;
    return null;
}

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

test "parse_lua: protects comparison operands across comments" {
    const raw =
        \\if x == --[[ note ]] "match" then print("first") end
        \\if y ~= --[=[ multiline
        \\note ]=] "other" then
        \\    print("second")
        \\end
        \\if z == -- line comment
        \\    "third match" then print("third") end
    ;
    var iterator = Iterator{ .raw = raw };
    const messages = [_][]const u8{ "first", "second", "third" };
    for (messages) |message| {
        const comparison = (try iterator.next()).?;
        try std.testing.expect(!comparison.isTranslatable(comparison.text));
        const words = (try iterator.next()).?;
        try std.testing.expectEqualStrings(message, words.text);
        try std.testing.expect(words.isTranslatable(words.text));
    }
    try std.testing.expect(try iterator.next() == null);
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

test "parse_lua: distinguishes comment markers in quoted strings from unterminated literals" {
    var valid = Iterator{ .raw = "print(\"hello -- world\")" };
    try std.testing.expectEqualStrings("hello -- world", (try valid.next()).?.text);
    var invalid = Iterator{ .raw = "print(\"hello\n\"world\")" };
    try std.testing.expectError(error.UnterminatedLuaLiteral, invalid.next());
}

test "parse_lua: reports escaped double quotes inside literals" {
    const raw =
        \\print("hello \"world\"")
    ;
    var iterator = Iterator{ .raw = raw };
    try std.testing.expectError(error.EscapedLuaQuote, iterator.next());
}

test "parse_lua: skips escaped quotes on ignored lines" {
    const raw =
        \\log("escaped \"quote\"")
        \\require("more \"quotes\"")
        \\return "hello"
    ;
    var iterator = Iterator{ .raw = raw };
    const token = (try iterator.next()).?;
    try std.testing.expectEqualStrings("hello", token.text);
    try std.testing.expect(token.isTranslatable(token.text));
    try std.testing.expect(try iterator.next() == null);
}

test "parse_lua: accepts a closing quote after an escaped backslash" {
    const raw =
        \\print("path\\") -- \"comment\"
    ;
    var iterator = Iterator{ .raw = raw };
    try std.testing.expectEqualStrings("path\\\\", (try iterator.next()).?.text);
    try std.testing.expect(try iterator.next() == null);
}
