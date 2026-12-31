const std = @import("std");
const library = @import("df_translation_library");

/// Extracts from the supplied file and publishes the text only after a successful scan.
pub fn extractExecutableStrings(
    io: std.Io,
    allocator: std.mem.Allocator,
    source: []const u8,
    destination: []const u8,
    unfiltered: bool,
) !void {
    const cwd = std.Io.Dir.cwd();
    const executable = try cwd.readFileAlloc(io, source, allocator, .unlimited);
    defer allocator.free(executable);

    var output = try cwd.createFileAtomic(io, destination, .{});
    defer output.deinit(io);
    var buffer: [8192]u8 = undefined;
    var writer = output.file.writer(io, &buffer);
    try library.extractExecutableStringsWithOptions(allocator, executable, &writer.interface, .{ .unfiltered = unfiltered });
    try writer.interface.flush();
    try output.link(io);
}
