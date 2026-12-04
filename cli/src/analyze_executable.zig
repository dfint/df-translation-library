const std = @import("std");
const library = @import("df_translation_library");

/// Reads the CLI inputs and writes the library's JSON Lines report to stdout.
pub fn analyzeExecutable(
    io: std.Io,
    allocator: std.mem.Allocator,
    source: []const u8,
    dictionary_path: []const u8,
    skip_untranslated: bool,
) !void {
    const cwd = std.Io.Dir.cwd();
    const executable = try cwd.readFileAlloc(io, source, allocator, .unlimited);
    defer allocator.free(executable);
    const csv = try cwd.readFileAlloc(io, dictionary_path, allocator, .unlimited);
    defer allocator.free(csv);

    var buffer: [8192]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(io, &buffer);
    try library.analyzeExecutable(
        allocator,
        executable,
        csv,
        skip_untranslated,
        &stdout.interface,
    );
    try stdout.interface.flush();
}
