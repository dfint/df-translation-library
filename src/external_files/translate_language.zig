const std = @import("std");

const RawTokenizer = @import("parse_raws.zig").StringTokenizer;

/// Reports whether a CP437 byte is a lowercase Latin letter.
fn isCp437Lowercase(byte: u8) bool {
    return switch (byte) {
        'a'...'z',
        0x81...0x8d,
        0x91,
        0x93...0x98,
        0x9f,
        0xa0...0xa4,
        0xe1,
        => true,
        else => false,
    };
}

/// Appends the unaccented ASCII equivalent of a CP437 byte, or the byte itself when unchanged.
fn appendTransliteratedCp437Byte(
    output: *std.ArrayList(u8),
    allocator: std.mem.Allocator,
    byte: u8,
    next_byte: ?u8,
) !void {
    switch (byte) {
        0x80 => try output.append(allocator, 'C'),
        0x81 => try output.append(allocator, 'u'),
        0x82 => try output.append(allocator, 'e'),
        0x83...0x86 => try output.append(allocator, 'a'),
        0x87 => try output.append(allocator, 'c'),
        0x88...0x8a => try output.append(allocator, 'e'),
        0x8b...0x8d => try output.append(allocator, 'i'),
        0x8e, 0x8f => try output.append(allocator, 'A'),
        0x90 => try output.append(allocator, 'E'),
        0x91 => try output.appendSlice(allocator, "ae"),
        0x92 => {
            const replacement = if (next_byte != null and isCp437Lowercase(next_byte.?)) "Ae" else "AE";
            try output.appendSlice(allocator, replacement);
        },
        0x93...0x95 => try output.append(allocator, 'o'),
        0x96, 0x97 => try output.append(allocator, 'u'),
        0x98 => try output.append(allocator, 'y'),
        0x99 => try output.append(allocator, 'O'),
        0x9a => try output.append(allocator, 'U'),
        0x9f => try output.append(allocator, 'f'),
        0xa0 => try output.append(allocator, 'a'),
        0xa1 => try output.append(allocator, 'i'),
        0xa2 => try output.append(allocator, 'o'),
        0xa3 => try output.append(allocator, 'u'),
        0xa4 => try output.append(allocator, 'n'),
        0xa5 => try output.append(allocator, 'N'),
        0xe1 => try output.appendSlice(allocator, "ss"),
        else => try output.append(allocator, byte),
    }
}

/// Strips CP437 diacritics and transliterates non-ASCII Latin letters inside bracketed tags
/// of a LANGUAGE file. Text outside bracketed tags is preserved verbatim.
/// The caller owns the returned buffer.
pub fn translateLanguageFile(allocator: std.mem.Allocator, raw: []const u8) ![]u8 {
    var output: std.ArrayList(u8) = .empty;
    errdefer output.deinit(allocator);
    try output.ensureTotalCapacity(allocator, raw.len);

    var tokenizer = RawTokenizer{ .raw = raw };
    while (tokenizer.next()) |token| {
        if (token.is_tag) {
            for (token.text, 0..) |byte, index| {
                const next_byte: ?u8 = if (index + 1 < token.text.len) token.text[index + 1] else null;
                try appendTransliteratedCp437Byte(&output, allocator, byte, next_byte);
            }
        } else {
            try output.appendSlice(allocator, token.text);
        }
    }

    return output.toOwnedSlice(allocator);
}

test "translate_language: strips all CP437 diacritics inside tags" {
    const allocator = std.testing.allocator;
    const input =
        "language_TEST\r\n" ++
        "[OBJECT:LANGUAGE]\r\n" ++
        "\t[T_WORD:TEST1:\x80\x81\x82\x83\x84\x85\x86\x87\x88\x89\x8a\x8b\x8c\x8d\x8e\x8f\x90]\r\n" ++
        "\t[T_WORD:TEST2:\x93\x94\x95\x96\x97\x98\x99\x9a\xa0\xa1\xa2\xa3\xa4\xa5]\r\n";
    const expected =
        "language_TEST\r\n" ++
        "[OBJECT:LANGUAGE]\r\n" ++
        "\t[T_WORD:TEST1:CueaaaaceeeiiiAAE]\r\n" ++
        "\t[T_WORD:TEST2:ooouuyOUaiounN]\r\n";

    const actual = try translateLanguageFile(allocator, input);
    defer allocator.free(actual);
    try std.testing.expectEqualStrings(expected, actual);
}

test "translate_language: transliterates ligatures and special CP437 Latin letters" {
    const allocator = std.testing.allocator;
    const input =
        "[OBJECT:LANGUAGE]\n" ++
        "[T_WORD:A:\x91lfwine]\n" ++
        "[T_WORD:B:\x92lfwine]\n" ++
        "[T_WORD:C:\x92\x82lfwine]\n" ++
        "[T_WORD:D:K\x92SAR]\n" ++
        "[T_WORD:E:stra\xe1e]\n" ++
        "[T_WORD:F:\x9florin]\n";
    const expected =
        "[OBJECT:LANGUAGE]\n" ++
        "[T_WORD:A:aelfwine]\n" ++
        "[T_WORD:B:Aelfwine]\n" ++
        "[T_WORD:C:Aeelfwine]\n" ++
        "[T_WORD:D:KAESAR]\n" ++
        "[T_WORD:E:strasse]\n" ++
        "[T_WORD:F:florin]\n";

    const actual = try translateLanguageFile(allocator, input);
    defer allocator.free(actual);
    try std.testing.expectEqualStrings(expected, actual);
}

test "translate_language: preserves non-ASCII bytes outside tags and plain files" {
    const allocator = std.testing.allocator;
    const input =
        "comment with \x82 and \xa4 outside tags\n" ++
        "[OBJECT:LANGUAGE]\n" ++
        "[T_WORD:PLAIN:abc]\n";
    const actual = try translateLanguageFile(allocator, input);
    defer allocator.free(actual);
    try std.testing.expectEqualStrings(input, actual);
}
