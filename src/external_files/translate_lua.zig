const std = @import("std");

const Dictionary = @import("../dictionary/Dictionary.zig");
const LuaIterator = @import("parse_lua.zig").Iterator;

const escape_codes = "abfnrtv\\'\"";
const escape_values = "\x07\x08\x0c\n\r\t\x0b\\'\"";

/// Replaces eligible Lua literals using their decoded text and table context.
/// The caller owns the returned buffer.
pub fn translateLuaFile(allocator: std.mem.Allocator, raw: []const u8, dictionary: *const Dictionary) ![]u8 {
    var output: std.ArrayList(u8) = .empty;
    errdefer output.deinit(allocator);
    var scratch: std.ArrayList(u8) = .empty;
    defer scratch.deinit(allocator);

    var iterator = LuaIterator{ .raw = raw };
    var copied: usize = 0;
    while (try iterator.next()) |token| {
        if (token.is_condition) continue;
        const decoded = try decodeLiteral(allocator, &scratch, token.text);
        if (!token.isTranslatable(decoded)) continue;
        const value = (try dictionary.get(.{ .original_string = decoded, .context = token.context })) orelse continue;
        if (value.len == 0) continue;
        try output.appendSlice(allocator, raw[copied..token.offset]);
        try appendEscaped(allocator, &output, value);
        copied = token.offset + token.text.len;
    }
    try output.appendSlice(allocator, raw[copied..]);
    return output.toOwnedSlice(allocator);
}

/// Decodes common backslash escapes into reusable storage when necessary.
fn decodeLiteral(allocator: std.mem.Allocator, scratch: *std.ArrayList(u8), text: []const u8) ![]const u8 {
    if (std.mem.indexOfScalar(u8, text, '\\') == null) return text;
    scratch.clearRetainingCapacity();
    var index: usize = 0;
    while (index < text.len) : (index += 1) {
        const byte = text[index];
        if (byte == '\\' and index + 1 < text.len) {
            if (std.mem.indexOfScalar(u8, escape_codes, text[index + 1])) |escape| {
                try scratch.append(allocator, escape_values[escape]);
                index += 1;
                continue;
            }
        }
        try scratch.append(allocator, byte);
    }
    return scratch.items;
}

/// Appends translated text as the contents of a double-quoted Lua string.
fn appendEscaped(allocator: std.mem.Allocator, output: *std.ArrayList(u8), value: []const u8) !void {
    for (value) |byte| {
        if (byte != '\'') {
            if (std.mem.indexOfScalar(u8, escape_values, byte)) |escape| {
                try output.appendSlice(allocator, &.{ '\\', escape_codes[escape] });
                continue;
            }
        }
        try output.append(allocator, byte);
    }
}

test "translate_lua: translates short strings after long strings and comments" {
    const allocator = std.testing.allocator;
    const load_csv = @import("../dictionary/load_csv_dictionary.zig");
    var dictionary = try load_csv.loadFromBytes(allocator, "hello,,world\n", .contextual);
    defer dictionary.deinit();

    const prefix =
        \\local glyph = [["]]
        \\local single = '"'
        \\--[=[
        \\ " ignored ]]
        \\]=]
        \\local description = [=[ "long" ]=] ..
    ;
    const result = try translateLuaFile(allocator, prefix ++ " \"hello\"\n", &dictionary);
    defer allocator.free(result);

    try std.testing.expectEqualStrings(prefix ++ " \"world\"\n", result);
}
