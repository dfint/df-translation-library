//! Dictionary container structure.

const std = @import("std");

const utils = @import("../common/utils.zig");
const StringInterner = @import("StringInterner.zig");

/// Key of the Dictionary
pub const DictionaryKey = struct {
    original_string: []const u8,
    context: ?[]const u8 = null,
};

/// Key-value pair yielded when loading a dictionary from an iterator.
pub const Entry = struct {
    key: DictionaryKey,
    value: []const u8,
};

/// Hashing context is necessary to make it possible to use DictionaryKey as a key of HashMap.
const HashingContext = struct {
    /// Computes a hash for a `DictionaryKey` including its optional context.
    pub fn hash(_: HashingContext, key: DictionaryKey) u64 {
        var hasher = std.hash.Wyhash.init(0);

        // hash original_string string
        hasher.update(key.original_string);

        // distinguish null vs non-null
        if (key.context) |s| {
            hasher.update(&[_]u8{1}); // tag: present
            hasher.update(s);
        } else {
            hasher.update(&[_]u8{0}); // tag: null
        }

        return hasher.final();
    }

    /// Compares two `DictionaryKey` values for equality, including their optional context.
    pub fn eql(_: HashingContext, a: DictionaryKey, b: DictionaryKey) bool {
        if (!std.mem.eql(u8, a.original_string, b.original_string)) return false;

        if (a.context == null and b.context == null) return true;
        if (a.context == null or b.context == null) return false;

        return std.mem.eql(u8, a.context.?, b.context.?);
    }
};

allocator: std.mem.Allocator,
entries: std.HashMap(DictionaryKey, []const u8, HashingContext, 80),
interner: StringInterner,

const Self = @This();

/// Initialize dictionary.
fn init(allocator: std.mem.Allocator) Self {
    return .{
        .allocator = allocator,
        .entries = std.HashMap(
            DictionaryKey,
            []const u8,
            HashingContext,
            80,
        ).init(allocator),
        .interner = .init(allocator),
    };
}

/// Get next value from iterator with try (if `.next()` returned `error_union`) or without it.
fn nextValue(iterator: anytype) !?Entry {
    const result = iterator.next();
    return switch (@typeInfo(@TypeOf(result))) {
        .error_union => blk: {
            const val = try result;
            break :blk val;
        },
        else => result,
    };
}

/// Populate dictionary from iterator
pub fn loadFromIterator(allocator: std.mem.Allocator, iterator: anytype) !Self {
    var dictionary = Self.init(allocator);
    errdefer dictionary.deinit();
    while (try nextValue(iterator)) |entry| {
        const key: DictionaryKey = entry.key;
        const value: []const u8 = entry.value;
        if (key.original_string.len == 0) continue;
        try dictionary.put(key, value);
    }
    return dictionary;
}

/// Deinitialize dictionary.
pub fn deinit(self: *Self) void {
    self.interner.deinit();
    self.entries.deinit();
}

/// Put an entry into the dictionary.
pub fn put(self: *Self, key: DictionaryKey, value: []const u8) !void {
    const new_value = try self.interner.intern(value);
    const new_key = DictionaryKey{
        .original_string = try self.interner.intern(key.original_string),
        .context = if (key.context) |ctx| try self.interner.intern(ctx) else null,
    };
    try self.entries.put(new_key, new_value);
}

/// Get translation by original string and context.
pub fn get(self: Self, key: DictionaryKey) !?[]const u8 {
    return self.entries.get(key);
}

test "Dictionary: put and get with context" {
    const allocator = std.testing.allocator;
    var dictionary = Self.init(allocator);
    defer dictionary.deinit();
    const key = DictionaryKey{
        .original_string = "original string",
        .context = "context",
    };
    const value = "translation";
    try dictionary.put(key, value);

    try std.testing.expectEqualStrings(
        "translation",
        (try dictionary.get(key)).?,
    );
}

test "Dictionary: put and get with null context" {
    const allocator = std.testing.allocator;
    var dictionary = Self.init(allocator);
    defer dictionary.deinit();
    const key = DictionaryKey{
        .original_string = "original string",
        .context = null,
    };
    const value = "translation";
    try dictionary.put(key, value);

    try std.testing.expectEqualStrings(
        "translation",
        (try dictionary.get(key)).?,
    );
}

test "Dictionary: get nonexistent key" {
    const allocator = std.testing.allocator;
    var dictionary = Self.init(allocator);
    defer dictionary.deinit();
    const key = DictionaryKey{
        .original_string = "original string",
        .context = null,
    };

    try std.testing.expectEqualDeep(
        null,
        (try dictionary.get(key)),
    );
}

test "Dictionary: try put the same key twice" {
    const allocator = std.testing.allocator;
    var dictionary = Self.init(allocator);
    defer dictionary.deinit();

    const key = DictionaryKey{
        .original_string = "original string",
        .context = "context",
    };
    const value = "translation";
    try dictionary.put(key, value);
    try dictionary.put(key, value); // Can cause a memory leak
}

test "Dictionary: init from iterator" {
    const allocator = std.testing.allocator;

    const data = [_]Entry{
        .{ .key = .{ .context = null, .original_string = "Text 1" }, .value = "Translation 1" },
        .{ .key = .{ .context = "Context", .original_string = "Text 2" }, .value = "Translation 2" },
    };

    var iterator = utils.ArrayIterator(Entry){ .entries = &data };
    var dictionary = try Self.loadFromIterator(allocator, &iterator);
    defer dictionary.deinit();

    for (data) |entry| {
        const key = entry.key;
        const translation = entry.value;
        try std.testing.expectEqualStrings(
            translation,
            (try dictionary.get(key)).?,
        );
    }
}

test "Dictionary: releases entries when the iterator fails" {
    const FailingIterator = struct {
        yielded: bool = false,

        /// Yields one entry before failing on the next call.
        fn next(self: *@This()) !?Entry {
            if (self.yielded) return error.InvalidEntry;
            self.yielded = true;
            return .{ .key = .{ .original_string = "original" }, .value = "translation" };
        }
    };
    var iterator: FailingIterator = .{};
    try std.testing.expectError(error.InvalidEntry, Self.loadFromIterator(std.testing.allocator, &iterator));
}
