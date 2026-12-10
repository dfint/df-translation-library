//! Detects embedded Lua keyword and standard library tables so they are not patched or extracted.

const std = @import("std");
const executable_layout = @import("executable_layout.zig");
const padding_patch = @import("padding_patch.zig");

/// Lua 5.4 reserved keywords in `luaX_tokens` order.
pub const keywords = [_][]const u8{
    "and",
    "break",
    "do",
    "else",
    "elseif",
    "end",
    "false",
    "for",
    "function",
    "goto",
    "if",
    "in",
    "local",
    "nil",
    "not",
    "or",
    "repeat",
    "return",
    "then",
    "true",
    "until",
    "while",
};

/// Lua 5.4 global function and standard library names registered at startup.
pub const stdlib_names = [_][]const u8{
    "_G",
    "_VERSION",
    "assert",
    "collectgarbage",
    "coroutine",
    "debug",
    "dofile",
    "error",
    "getmetatable",
    "io",
    "ipairs",
    "load",
    "loadfile",
    "math",
    "next",
    "os",
    "package",
    "pairs",
    "pcall",
    "print",
    "rawequal",
    "rawget",
    "rawlen",
    "rawset",
    "select",
    "setmetatable",
    "string",
    "table",
    "tonumber",
    "tostring",
    "type",
    "utf8",
    "warn",
    "xpcall",
};

/// Holds the set of string addresses and global names protected for an embedded Lua runtime.
pub const Protected = struct {
    addresses: std.AutoHashMapUnmanaged(u64, void) = .empty,
    has_lua: bool = false,

    /// Releases allocated address map memory.
    pub fn deinit(self: *Protected, allocator: std.mem.Allocator) void {
        self.addresses.deinit(allocator);
    }

    /// Returns whether `address` belongs to the `luaX_tokens` keyword table.
    pub fn isKeywordAddress(self: *const Protected, address: u64) bool {
        return self.addresses.contains(address);
    }

    /// Returns whether a string at `address` with `text` must be protected from patching and extraction.
    pub fn isProtected(self: *const Protected, address: ?u64, text: []const u8) bool {
        if (address) |addr| {
            if (self.addresses.contains(addr)) return true;
        }
        return self.has_lua and isStdlibName(text);
    }
};

/// Returns whether `text` matches a Lua global or standard library name.
pub fn isStdlibName(text: []const u8) bool {
    for (stdlib_names) |name| {
        if (std.mem.eql(u8, text, name)) return true;
    }
    return false;
}

/// Returns the NUL-terminated string at `address` inside `section`, or null if out of bounds.
fn literalInSection(data: []const u8, section_address: u64, address: u64) ?[]const u8 {
    if (address < section_address) return null;
    const offset = address - section_address;
    if (offset >= data.len) return null;
    const tail = data[@intCast(offset)..];
    const end = std.mem.indexOfScalar(u8, tail, 0) orelse return null;
    return tail[0..end];
}

/// Verifies whether `file_offset` starts a contiguous pointer table matching all `keywords`.
fn matchesKeywordTable(
    executable: []const u8,
    data: []const u8,
    section_address: u64,
    file_offset: usize,
    pointer_bias: u64,
) bool {
    const pointer_size = @sizeOf(u64);
    const table_bytes = keywords.len * pointer_size;
    if (file_offset + table_bytes > executable.len) return false;
    for (keywords, 0..) |keyword, index| {
        const slot = executable[file_offset + index * pointer_size ..][0..pointer_size];
        const raw = std.mem.readInt(u64, slot, .little);
        if (raw < pointer_bias) return false;
        const target = raw - pointer_bias;
        const text = literalInSection(data, section_address, target) orelse return false;
        if (!std.mem.eql(u8, text, keyword)) return false;
    }
    return true;
}

/// Scans `refs` for the `luaX_tokens` keyword table and records all protected Lua string addresses.
pub fn findProtected(
    allocator: std.mem.Allocator,
    executable: []const u8,
    section: executable_layout.Section,
    refs: []const padding_patch.Reference,
) !Protected {
    var result: Protected = .{};
    errdefer result.deinit(allocator);
    if (section.offset + section.size > executable.len) return result;
    const data = executable[section.offset..][0..section.size];

    for (refs) |ref| {
        if (ref.kind != .dir64) continue;
        if (ref.file_offset + @sizeOf(u64) > executable.len) continue;
        const first = literalInSection(data, section.address, ref.target) orelse continue;
        if (!std.mem.eql(u8, first, keywords[0])) continue;
        const raw_first = std.mem.readInt(u64, executable[ref.file_offset..][0..@sizeOf(u64)], .little);
        if (raw_first < ref.target) continue;
        const pointer_bias = raw_first - ref.target;
        if (!matchesKeywordTable(executable, data, section.address, ref.file_offset, pointer_bias)) continue;

        result.has_lua = true;
        const pointer_size = @sizeOf(u64);
        for (0..keywords.len) |index| {
            const slot = executable[ref.file_offset + index * pointer_size ..][0..pointer_size];
            const target = std.mem.readInt(u64, slot, .little) - pointer_bias;
            try result.addresses.put(allocator, target, {});
        }
    }
    return result;
}

test "lua_protection: detects luaX_tokens table and protects keywords and stdlib names" {
    var bytes: [1024]u8 = @splat(0);
    const table_offset: usize = 0;
    const strings_offset: usize = 256;
    const section = executable_layout.Section{
        .address = 0x140002000,
        .offset = 0,
        .size = bytes.len,
        .literal_alignment = 1,
    };

    var cursor: usize = strings_offset;
    for (keywords, 0..) |keyword, index| {
        @memcpy(bytes[cursor..][0..keyword.len], keyword);
        const address = section.address + cursor;
        std.mem.writeInt(u64, bytes[table_offset + index * 8 ..][0..8], address, .little);
        cursor += keyword.len + 1;
    }
    const type_offset = cursor;
    @memcpy(bytes[type_offset..][0..4], "type");
    cursor += 5;
    const ui_offset = cursor;
    @memcpy(bytes[ui_offset..][0..5], "Start");

    const refs = [_]padding_patch.Reference{.{
        .kind = .dir64,
        .source = section.address,
        .file_offset = table_offset,
        .target = section.address + strings_offset,
        .instruction_length = null,
        .code_remaining = 0,
    }};

    var protected = try findProtected(std.testing.allocator, &bytes, section, &refs);
    defer protected.deinit(std.testing.allocator);

    try std.testing.expectEqual(true, protected.has_lua);
    try std.testing.expectEqual(true, protected.isProtected(section.address + strings_offset, "and"));
    try std.testing.expectEqual(true, protected.isProtected(section.address + type_offset, "type"));
    try std.testing.expectEqual(false, protected.isProtected(section.address + ui_offset, "Start"));
}

test "lua_protection: leaves stdlib names unprotected when luaX_tokens is absent" {
    var protected: Protected = .{};
    defer protected.deinit(std.testing.allocator);
    try std.testing.expectEqual(false, protected.has_lua);
    try std.testing.expectEqual(false, protected.isProtected(0x140002000, "type"));
    try std.testing.expectEqual(false, protected.isProtected(0x140002010, "and"));
}
