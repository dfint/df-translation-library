const std = @import("std");

const Dictionary = @import("Dictionary.zig");
const parse_raws = @import("parse_raws.zig");
const translate_raws = @import("translate_raws.zig");
const translate_text_set = @import("translate_text_set.zig");
const utils = @import("utils.zig");

/// Selects a translator by the file's OBJECT header, defaulting to RAW translation.
/// The caller owns the returned buffer.
pub fn translateExternalFile(allocator: std.mem.Allocator, raw: []const u8, dictionary: *const Dictionary) ![]u8 {
    var tokenizer = parse_raws.StringTokenizer{ .raw = raw };
    while (tokenizer.next()) |token| {
        if (!token.is_tag) continue;
        switch (parse_raws.getContextFromTag(token.text, null)) {
            .header => |header| if (header) |name| {
                if (std.mem.eql(u8, name, "TEXT_SET")) {
                    return translate_text_set.translateTextSet(allocator, raw, dictionary);
                }
                break;
            },
            else => {},
        }
    }
    return translate_raws.translateRawFile(allocator, raw, dictionary);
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
