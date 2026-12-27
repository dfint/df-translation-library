const std = @import("std");

/// Classification of files discovered under external game directories.
pub const FileKind = enum {
    source,
    backup,
    identity,
    recovery,

    /// Maps a directory entry to the source basename it represents.
    pub fn target(kind: FileKind, name: []const u8) ?[]const u8 {
        const suffix = switch (kind) {
            .source => return name,
            .backup => ".bak",
            .identity => ".bak.patch-id",
            .recovery => ".patch-recovery",
        };
        if (name.len <= suffix.len or !std.mem.endsWith(u8, name, suffix)) return null;
        return name[0 .. name.len - suffix.len];
    }
};

/// Recursively iterates over translatable or auxiliary external files in a directory.
pub const Iterator = struct {
    walker: std.Io.Dir.Walker,
    includes_objects: bool,
    kind: FileKind,

    const File = struct { entry: std.Io.Dir.Walker.Entry, target: []const u8 };

    /// Opens a recursive walk over a vanilla or init directory.
    pub fn init(dir: std.Io.Dir, allocator: std.mem.Allocator, includes_objects: bool, kind: FileKind) !Iterator {
        return .{ .walker = try dir.walk(allocator), .includes_objects = includes_objects, .kind = kind };
    }

    /// Releases the underlying directory walker.
    pub fn deinit(self: *Iterator) void {
        self.walker.deinit();
    }

    /// Yields eligible targets with paths valid until the next iteration.
    pub fn next(self: *Iterator, io: std.Io) !?File {
        while (try self.walker.next(io)) |entry| {
            const kind = if (self.kind == .source and entry.kind == .directory) FileKind.recovery else self.kind;
            if (kind != .identity and kind != .recovery and entry.kind != .file) continue;
            const target = kind.target(entry.basename) orelse continue;
            if (isCandidate(target, entry.path, self.includes_objects)) return .{ .entry = entry, .target = target };
        }
        return null;
    }
};

/// Checks whether a filename and its location are within the batch operation's scope.
fn isCandidate(basename: []const u8, path: []const u8, includes_objects: bool) bool {
    const extension = std.fs.path.extension(basename);
    if (std.ascii.eqlIgnoreCase(extension, ".lua")) {
        return !std.ascii.eqlIgnoreCase(basename, "language.lua") and
            !std.ascii.eqlIgnoreCase(basename, "generators.lua");
    }
    return includes_objects and std.ascii.eqlIgnoreCase(extension, ".txt") and isVanillaObjectPath(path);
}

/// Checks for a file inside a vanilla module's objects directory.
fn isVanillaObjectPath(path: []const u8) bool {
    var parts = std.mem.splitScalar(u8, path, std.fs.path.sep);
    const module = parts.next().?;
    const directory = parts.next() orelse return false;
    return std.mem.startsWith(u8, module, "vanilla_") and std.mem.eql(u8, directory, "objects") and parts.next() != null;
}

test "external_file_paths: maps sidecars to source names" {
    try std.testing.expectEqualStrings("item.txt", FileKind.source.target("item.txt").?);
    try std.testing.expectEqualStrings("item.txt", FileKind.backup.target("item.txt.bak").?);
    try std.testing.expectEqualStrings("item.txt", FileKind.identity.target("item.txt.bak.patch-id").?);
    try std.testing.expect(FileKind.identity.target("item.txt.bak") == null);
    try std.testing.expect(FileKind.identity.target(".bak.patch-id") == null);
}

test "external_file_paths: skips language.lua and generators.lua" {
    try std.testing.expect(!isCandidate("language.lua", "language.lua", true));
    try std.testing.expect(!isCandidate("generators.lua", "generators.lua", true));
    try std.testing.expect(!isCandidate("Generators.Lua", "Generators.Lua", true));
    try std.testing.expect(isCandidate("globals.lua", "globals.lua", true));
}
