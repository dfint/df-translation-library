const std = @import("std");
const BackupManager = @import("../common/BackupManager.zig");
const error_log = @import("../common/error_log.zig");
const external = @import("external_file_paths.zig");

/// Cleans managed files in the game root and both external translation trees.
pub fn cleanGame(io: std.Io, allocator: std.mem.Allocator, game_path: []const u8) !void {
    const game = try std.Io.Dir.cwd().openDir(io, game_path, .{ .iterate = true });
    defer game.close(io);
    var first_error: ?anyerror = null;
    var entries = game.iterate();
    while (try entries.next(io)) |entry| {
        const target = external.FileKind.identity.target(entry.name) orelse continue;
        cleanTarget(io, allocator, game, target) catch |err| {
            error_log.logPathError(
                io,
                "clean",
                game_path,
                target,
                err,
            );
            first_error = first_error orelse err;
        };
    }
    const trees = [_][]const u8{ "data/vanilla", "data/init" };
    for (trees, 0..) |tree, index| {
        const dir = game.openDir(io, tree, .{ .iterate = true }) catch |err| switch (err) {
            error.FileNotFound => continue,
            else => {
                error_log.logPathError(
                    io,
                    "clean",
                    tree,
                    null,
                    err,
                );
                first_error = first_error orelse err;
                continue;
            },
        };
        defer dir.close(io);
        const failure = cleanTree(
            io,
            allocator,
            dir,
            tree,
            index == 0,
        ) catch |err| {
            error_log.logPathError(
                io,
                "clean",
                tree,
                null,
                err,
            );
            first_error = first_error orelse err;
            continue;
        };
        if (failure) |err| first_error = first_error orelse err;
    }
    if (first_error) |err| return err;
}

/// Cleans one identified target relative to its containing directory.
fn cleanTarget(io: std.Io, allocator: std.mem.Allocator, dir: std.Io.Dir, target: []const u8) !void {
    var manager = try BackupManager.initKeepingExtension(io, allocator, dir, target);
    defer manager.deinit();
    try manager.clean();
}

/// Restores managed external files and reports conflicts without interrupting the walk.
fn cleanTree(
    io: std.Io,
    allocator: std.mem.Allocator,
    dir: std.Io.Dir,
    label: []const u8,
    includes_objects: bool,
) !?anyerror {
    var files = try external.Iterator.init(dir, allocator, includes_objects, .identity);
    defer files.deinit();
    var first_error: ?anyerror = null;
    while (try files.next(io)) |file| {
        cleanTarget(io, allocator, file.entry.dir, file.target) catch |err| {
            error_log.logPathError(
                io,
                "clean",
                label,
                file.entry.path,
                err,
            );
            first_error = first_error orelse err;
        };
    }
    return first_error;
}
