const std = @import("std");
const library = @import("df_translation_library");

/// Extracts strings with function context from the supplied PE32+ executable as CSV.
pub fn extractContextStrings(
    io: std.Io,
    allocator: std.mem.Allocator,
    source: []const u8,
    destination: []const u8,
    max_contexts: ?usize,
) !void {
    const cwd = std.Io.Dir.cwd();
    const executable = try cwd.readFileAlloc(io, source, allocator, .unlimited);
    defer allocator.free(executable);

    var output = try cwd.createFileAtomic(io, destination, .{});
    defer output.deinit(io);
    var buffer: [8192]u8 = undefined;
    var writer = output.file.writer(io, &buffer);
    try library.extractContextStrings(allocator, executable, &writer.interface, max_contexts);
    try writer.interface.flush();
    try output.link(io);
}
