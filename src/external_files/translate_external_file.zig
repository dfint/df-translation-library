const std = @import("std");

const Dictionary = @import("../dictionary/Dictionary.zig");
const parse_raws = @import("parse_raws.zig");
const translate_lua = @import("translate_lua.zig");
const translate_raw = @import("translate_raw.zig");
const translate_text_set = @import("translate_text_set.zig");
const utils = @import("../common/utils.zig");

/// Returns the type named by the first OBJECT header, if present.
pub fn getObjectType(raw: []const u8) ?[]const u8 {
    var tokenizer = parse_raws.StringTokenizer{ .raw = raw };
    while (tokenizer.next()) |token| {
        if (!token.is_tag) continue;
        switch (parse_raws.getContextFromTag(token.text, null)) {
            .header => |header| if (header) |name| return name,
            else => {},
        }
    }
    return null;
}

/// Selects a translator by the file's OBJECT header, defaulting to RAW translation.
/// The caller owns the returned buffer.
fn translateExternalFile(allocator: std.mem.Allocator, raw: []const u8, dictionary: *const Dictionary) ![]u8 {
    if (getObjectType(raw)) |name| {
        if (std.mem.eql(u8, name, "TEXT_SET")) {
            return translate_text_set.translateTextSet(allocator, raw, dictionary);
        }
    }
    return translate_raw.translateRawFile(allocator, raw, dictionary);
}

/// Selects Lua translation for a .lua path and otherwise uses OBJECT header detection.
fn translateExternalFileByPath(
    allocator: std.mem.Allocator,
    path: []const u8,
    raw: []const u8,
    dictionary: *const Dictionary,
) ![]u8 {
    if (std.ascii.eqlIgnoreCase(std.fs.path.extension(path), ".lua")) {
        return translate_lua.translateLuaFile(allocator, raw, dictionary);
    }
    return translateExternalFile(allocator, raw, dictionary);
}

test "translate_external_file: translates TEXT_SET phrases and preserves tag-only lines" {
    const allocator = std.testing.allocator;
    const Entry = struct { Dictionary.DictionaryKey, []const u8 };
    const entries = [_]Entry{
        .{ .{ .original_string = "text_dwarf" }, "changed title" },
        .{ .{ .original_string = "[NAME]" }, "changed tag" },
        .{ .{ .original_string = "who forged [PRO_POS] own doom" }, "translated [PRO_POS] phrase" },
        .{ .{ .original_string = "empty translation" }, "" },
    };
    var iterator = utils.ArrayIterator(Entry){ .entries = &entries };
    var dictionary = try Dictionary.loadFromIterator(allocator, &iterator);
    defer dictionary.deinit();

    const header = "text_dwarf\r\n\r\n[OBJECT:TEXT_SET]\r\n[TEXT_SET:SLAIN_DWARF]\r\n";
    const raw = header ++ "\r\n[NAME]\r\nwho forged [PRO_POS] own doom\r\nempty translation\r\nuntranslated";
    const expected = header ++ "\r\n[NAME]\r\ntranslated [PRO_POS] phrase\r\nempty translation\r\nuntranslated";
    const output = try translateExternalFile(allocator, raw, &dictionary);
    defer allocator.free(output);
    try std.testing.expectEqualStrings(expected, output);
}

test "translate_external_file: dispatches Lua by path and preserves source outside replacements" {
    const allocator = std.testing.allocator;
    const Entry = struct { Dictionary.DictionaryKey, []const u8 };
    const entries = [_]Entry{
        .{ .{ .original_string = "hello\nworld", .context = "dialog.lines" }, "say \"hi\"\nnow\\!" },
        .{ .{ .original_string = "keep", .context = "dialog.lines" }, "" },
        .{ .{ .original_string = "outside" }, "new text" },
        .{ .{ .original_string = "match" }, "wrong" },
    };
    var iterator = utils.ArrayIterator(Entry){ .entries = &entries };
    var dictionary = try Dictionary.loadFromIterator(allocator, &iterator);
    defer dictionary.deinit();

    const raw = "dialog.lines = {\r\n  \"hello\\nworld\", \"keep\" -- \"hello\\nworld\"\r\n}\r\n" ++
        "if x == \"match\" then print(\"outside\") end";
    const expected = "dialog.lines = {\r\n  \"say \\\"hi\\\"\\nnow\\\\!\", \"keep\" -- \"hello\\nworld\"\r\n}\r\n" ++
        "if x == \"match\" then print(\"new text\") end";
    const output = try translateExternalFileByPath(allocator, "data/dialog.lua", raw, &dictionary);
    defer allocator.free(output);
    try std.testing.expectEqualStrings(expected, output);
}

test "translate_external_file: propagates an unterminated Lua literal after a replacement" {
    const allocator = std.testing.allocator;
    const Entry = struct { Dictionary.DictionaryKey, []const u8 };
    const entries = [_]Entry{.{ .{ .original_string = "hello" }, "translated" }};
    var iterator = utils.ArrayIterator(Entry){ .entries = &entries };
    var dictionary = try Dictionary.loadFromIterator(allocator, &iterator);
    defer dictionary.deinit();

    const raw = "print(\"hello\")\nprint(\"hello -- world\")";
    try std.testing.expectError(
        error.UnterminatedLuaLiteral,
        translateExternalFileByPath(allocator, "dialog.lua", raw, &dictionary),
    );
}
