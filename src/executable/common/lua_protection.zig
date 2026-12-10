//! Detects embedded Lua tables and code ranges so Lua strings are not broken by patching or extraction.

const std = @import("std");
const executable_layout = @import("executable_layout.zig");
const padding_patch = @import("padding_patch.zig");

/// Unambiguous Lua keywords used to verify `luaX_tokens` without relying on fixed table indices.
const lua_keyword_anchors = [_][]const u8{
    "elseif",
    "goto",
    "nil",
};

/// Unambiguous Lua runtime strings used to locate Lua's code range in `.text`.
const lua_code_anchors = [_][]const u8{
    "__tostring",
    "_VERSION",
    "Lua 5.4",
    "PANIC: unprotected error in call to Lua API (%s)\n",
    "break outside loop at line %d",
    "lua_debug>",
};

/// Unambiguous Lua C-API function/library names used to seed `luaL_Reg` table scanning.
const lua_reg_anchors = [_][]const u8{
    "_VERSION",
    "collectgarbage",
    "coroutine",
    "getmetatable",
    "setmetatable",
    "utf8",
    "xpcall",
};

/// Margin around detected Lua anchor addresses to cover adjacent Lua object files.
const LUA_CODE_MARGIN: u64 = 0x8000;

/// Holds the detected Lua code range and protected string addresses.
pub const Protected = struct {
    addresses: std.AutoHashMapUnmanaged(u64, void) = .empty,
    has_lua: bool = false,
    has_code_range: bool = false,
    code_min: u64 = 0,
    code_max: u64 = 0,

    /// Releases allocated address map memory.
    pub fn deinit(self: *Protected, allocator: std.mem.Allocator) void {
        self.addresses.deinit(allocator);
    }

    /// Returns whether `address` is referenced by embedded Lua tables or Lua code.
    pub fn isProtectedAddress(self: *const Protected, address: ?u64) bool {
        const addr = address orelse return false;
        return self.addresses.contains(addr);
    }

    /// Returns whether `source` falls within the detected embedded Lua code range.
    pub fn isLuaCode(self: *const Protected, source: u64) bool {
        return self.has_code_range and source >= self.code_min and source <= self.code_max;
    }

    /// Returns whether sorted `refs` contain at least one RIP-relative reference to `address` outside Lua code.
    pub fn hasGameCodeReference(self: *const Protected, refs: []const padding_patch.Reference, address: u64) bool {
        var index = std.sort.lowerBound(padding_patch.Reference, refs, address, compareRefTarget);
        while (index < refs.len and refs[index].target == address) : (index += 1) {
            if (refs[index].kind == .rip_relative and !self.isLuaCode(refs[index].source)) return true;
        }
        return false;
    }

    /// Expands the tracked Lua code range to include `address`.
    fn expandCodeRange(self: *Protected, address: u64) void {
        if (!self.has_code_range) {
            self.has_code_range = true;
            self.code_min = address;
            self.code_max = address;
        } else {
            self.code_min = @min(self.code_min, address);
            self.code_max = @max(self.code_max, address);
        }
    }
};

/// Orders references by target address for binary search.
fn compareRefTarget(address: u64, ref: padding_patch.Reference) std.math.Order {
    return std.math.order(address, ref.target);
}

/// Returns whether `text` matches any entry in `list`.
fn matchesAny(text: []const u8, list: []const []const u8) bool {
    for (list) |item| {
        if (std.mem.eql(u8, text, item)) return true;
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

/// Returns whether `text` is a short lowercase ASCII keyword candidate (`a..z`).
fn isKeywordCandidate(text: []const u8) bool {
    if (text.len == 0 or text.len > 16) return false;
    for (text) |byte| {
        if (byte < 'a' or byte > 'z') return false;
    }
    return true;
}

/// Finds the contiguous run of lowercase keyword pointers around `seed_offset` if all anchors are present.
fn findKeywordTableBounds(
    executable: []const u8,
    data: []const u8,
    section_address: u64,
    seed_offset: usize,
    pointer_bias: u64,
) ?struct { start: usize, count: usize } {
    const pointer_size = @sizeOf(u64);
    var start = seed_offset;
    while (start >= pointer_size) {
        const prev = start - pointer_size;
        const addr = readTablePointer(executable, prev, pointer_bias) orelse break;
        const text = literalInSection(data, section_address, addr) orelse break;
        if (!isKeywordCandidate(text)) break;
        start = prev;
    }

    var end = seed_offset + pointer_size;
    while (end + pointer_size <= executable.len) {
        const addr = readTablePointer(executable, end, pointer_bias) orelse break;
        const text = literalInSection(data, section_address, addr) orelse break;
        if (!isKeywordCandidate(text)) break;
        end += pointer_size;
    }

    const count = (end - start) / pointer_size;
    if (count < lua_keyword_anchors.len) return null;

    for (lua_keyword_anchors) |anchor| {
        var found = false;
        for (0..count) |index| {
            const addr = readTablePointer(executable, start + index * pointer_size, pointer_bias).?;
            const text = literalInSection(data, section_address, addr).?;
            if (std.mem.eql(u8, text, anchor)) {
                found = true;
                break;
            }
        }
        if (!found) return null;
    }
    return .{ .start = start, .count = count };
}

/// Reads a pointer-sized integer at `file_offset` and removes `pointer_bias` when non-zero.
fn readTablePointer(executable: []const u8, file_offset: usize, pointer_bias: u64) ?u64 {
    if (file_offset + @sizeOf(u64) > executable.len) return null;
    const raw = std.mem.readInt(u64, executable[file_offset..][0..@sizeOf(u64)], .little);
    if (raw == 0 or raw < pointer_bias) return null;
    return raw - pointer_bias;
}

/// Scans `refs` for Lua tables and Lua code references and records all protected Lua string addresses.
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

    var pointer_bias: ?u64 = null;
    for (refs) |ref| {
        if (ref.kind != .dir64) continue;
        if (ref.file_offset + @sizeOf(u64) > executable.len) continue;
        const raw_first = std.mem.readInt(u64, executable[ref.file_offset..][0..@sizeOf(u64)], .little);
        if (raw_first < ref.target) continue;
        const bias = raw_first - ref.target;
        const first = literalInSection(data, section.address, ref.target) orelse continue;

        if (std.mem.eql(u8, first, "elseif")) {
            if (findKeywordTableBounds(executable, data, section.address, ref.file_offset, bias)) |bounds| {
                result.has_lua = true;
                pointer_bias = bias;
                for (0..bounds.count) |index| {
                    if (readTablePointer(executable, bounds.start + index * @sizeOf(u64), bias)) |target| {
                        try result.addresses.put(allocator, target, {});
                    }
                }
            }
        } else if (matchesAny(first, &lua_reg_anchors)) {
            if (readTablePointer(executable, ref.file_offset + @sizeOf(u64), bias)) |fn_addr| {
                result.expandCodeRange(fn_addr);
                pointer_bias = pointer_bias orelse bias;
            }
        }
    }
    if (!result.has_lua) return result;

    for (refs) |ref| {
        if (ref.kind != .rip_relative) continue;
        const text = literalInSection(data, section.address, ref.target) orelse continue;
        if (matchesAny(text, &lua_code_anchors)) result.expandCodeRange(ref.source);
    }

    if (result.has_code_range) {
        result.code_min -|= LUA_CODE_MARGIN;
        result.code_max +|= LUA_CODE_MARGIN;
        const bias = pointer_bias orelse 0;
        for (refs) |ref| {
            if (ref.kind == .rip_relative and result.isLuaCode(ref.source)) {
                try result.addresses.put(allocator, ref.target, {});
            } else if (ref.kind == .dir64) {
                if (readTablePointer(executable, ref.file_offset + @sizeOf(u64), bias)) |fn_addr| {
                    if (result.isLuaCode(fn_addr)) try result.addresses.put(allocator, ref.target, {});
                }
            }
        }
    }
    return result;
}

test "lua_protection: detects luaX_tokens, luaL_Reg tables, and Lua code range" {
    var bytes: [1024]u8 = @splat(0);
    const table_offset: usize = 0;
    const reg_offset: usize = 200;
    const strings_offset: usize = 300;
    const section = executable_layout.Section{
        .address = 0x140002000,
        .offset = 0,
        .size = bytes.len,
        .literal_alignment = 1,
    };

    const test_keywords = [_][]const u8{
        "and",      "break",  "do",   "else", "elseif", "end",   "false", "for",
        "function", "goto",   "if",   "in",   "local",  "nil",   "not",   "or",
        "repeat",   "return", "then", "true", "until",  "while",
    };
    var cursor: usize = strings_offset;
    for (test_keywords, 0..) |keyword, index| {
        @memcpy(bytes[cursor..][0..keyword.len], keyword);
        std.mem.writeInt(u64, bytes[table_offset + index * 8 ..][0..8], section.address + cursor, .little);
        cursor += keyword.len + 1;
    }
    const type_offset = cursor;
    @memcpy(bytes[type_offset..][0..4], "type");
    cursor += 5;
    const version_offset = cursor;
    @memcpy(bytes[version_offset..][0..8], "_VERSION");
    cursor += 9;
    const ui_offset = cursor;
    @memcpy(bytes[ui_offset..][0..5], "Start");

    // Two luaL_Reg entries: { "type", 0x140001000 }, { "_VERSION", 0x140001050 }
    std.mem.writeInt(u64, bytes[reg_offset..][0..8], section.address + type_offset, .little);
    std.mem.writeInt(u64, bytes[reg_offset + 8 ..][0..8], 0x140001000, .little);
    std.mem.writeInt(u64, bytes[reg_offset + 16 ..][0..8], section.address + version_offset, .little);
    std.mem.writeInt(u64, bytes[reg_offset + 24 ..][0..8], 0x140001050, .little);

    var refs = [_]padding_patch.Reference{
        .{
            .kind = .dir64,
            .source = section.address + 4 * @sizeOf(u64),
            .file_offset = table_offset + 4 * @sizeOf(u64),
            .target = section.address + strings_offset + "and\x00break\x00do\x00else\x00".len,
            .instruction_length = null,
            .code_remaining = 0,
        },
        .{
            .kind = .dir64,
            .source = section.address + reg_offset,
            .file_offset = reg_offset,
            .target = section.address + type_offset,
            .instruction_length = null,
            .code_remaining = 0,
        },
        .{
            .kind = .dir64,
            .source = section.address + reg_offset + 16,
            .file_offset = reg_offset + 16,
            .target = section.address + version_offset,
            .instruction_length = null,
            .code_remaining = 0,
        },
        .{
            .kind = .rip_relative,
            .source = 0x140050000, // Outside Lua code range
            .file_offset = 0,
            .target = section.address + strings_offset, // "and"
            .instruction_length = 7,
            .code_remaining = 7,
        },
    };
    const Sorter = struct {
        fn lessThan(_: void, a: padding_patch.Reference, b: padding_patch.Reference) bool {
            return a.target < b.target;
        }
    };
    std.mem.sort(padding_patch.Reference, &refs, {}, Sorter.lessThan);

    var protected = try findProtected(std.testing.allocator, &bytes, section, &refs);
    defer protected.deinit(std.testing.allocator);

    try std.testing.expectEqual(true, protected.has_lua);
    try std.testing.expectEqual(true, protected.has_code_range);
    try std.testing.expectEqual(true, protected.isProtectedAddress(section.address + strings_offset));
    try std.testing.expectEqual(true, protected.isProtectedAddress(section.address + type_offset));
    try std.testing.expectEqual(false, protected.isProtectedAddress(section.address + ui_offset));
    try std.testing.expectEqual(true, protected.hasGameCodeReference(&refs, section.address + strings_offset));
    try std.testing.expectEqual(false, protected.hasGameCodeReference(&refs, section.address + type_offset));
}

test "lua_protection: leaves addresses unprotected when luaX_tokens is absent" {
    var protected: Protected = .{};
    defer protected.deinit(std.testing.allocator);
    try std.testing.expectEqual(false, protected.has_lua);
    try std.testing.expectEqual(false, protected.isProtectedAddress(0x140002000));
    try std.testing.expectEqual(false, protected.isLuaCode(0x140001000));
}
