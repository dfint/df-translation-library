const std = @import("std");
const argsParser = @import("zig_args");

const translate_external_file = @import("translate_external_file.zig").translateExternalFile;

const library = @import("df_translation_library");

const Verbs = union(enum) {
    patch_executable: struct {
        source: ?[]const u8 = null,
        dictionary: ?[]const u8 = null,
        output: ?[]const u8 = null,
    },
    restore_external_files: struct {
        game: ?[]const u8 = null,
    },
    translate_external_files: struct {
        game: ?[]const u8 = null,
        raw_dictionary: ?[]const u8 = null,
        text_set_dictionary: ?[]const u8 = null,
        lua_dictionary: ?[]const u8 = null,
    },
    translate_external_file: struct {
        raw: ?[]const u8 = null,
        dictionary: ?[]const u8 = null,
        output: ?[]const u8 = null,

        pub const shorthands = .{
            .r = "raw",
            .d = "dictionary",
            .o = "output",
        };
    },
};

pub fn main(init: std.process.Init) !void {
    const io = init.io;

    const options = try argsParser.parseWithVerbForCurrentProcess(struct {}, Verbs, init, .print);
    defer options.deinit();

    if (options.verb) |verb| {
        switch (verb) {
            .patch_executable => |opts| try patchExecutable(
                io,
                init.gpa,
                opts.source orelse return error.MissingExecutablePath,
                opts.dictionary orelse "dfint_dictionary.csv",
                opts.output orelse return error.MissingOutputPath,
            ),
            .restore_external_files => |opts| {
                try library.restoreExternalFiles(io, init.gpa, opts.game orelse return error.MissingGamePath);
            },
            .translate_external_files => |opts| {
                var stats: library.TranslationStats = .{};
                const result = library.translateExternalFiles(
                    io,
                    init.gpa,
                    opts.game orelse return error.MissingGamePath,
                    .{
                        .raw = opts.raw_dictionary orelse return error.MissingRawDictionaryPath,
                        .text_set = opts.text_set_dictionary orelse return error.MissingTextSetDictionaryPath,
                        .lua = opts.lua_dictionary orelse return error.MissingLuaDictionaryPath,
                    },
                    &stats,
                );
                var stdout = std.Io.File.stdout().writer(io, &.{});
                const summary = stdout.interface.print(
                    "Processed files: total {d}, failed {d}, succeeded by type: RAW {d}, TEXT_SET {d}, Lua {d}\n",
                    .{ stats.total(), stats.failed, stats.raw, stats.text_set, stats.lua },
                );
                try result;
                try summary;
            },
            .translate_external_file => |opts| {
                const raw_path = opts.raw orelse return error.MissingRawPath;
                const dictionary_path = opts.dictionary orelse return error.MissingDictionaryPath;
                const output_path = opts.output orelse return error.MissingOutputPath;
                try translate_external_file(io, init.gpa, raw_path, dictionary_path, output_path);
            },
        }
    }
}

/// Writes a patched executable copy and reports the number of matched literals by outcome.
fn patchExecutable(
    io: std.Io,
    allocator: std.mem.Allocator,
    source_path: []const u8,
    dictionary_path: []const u8,
    output_path: []const u8,
) !void {
    const cwd = std.Io.Dir.cwd();
    const source = try cwd.openFile(io, source_path, .{});
    defer source.close(io);
    const permissions = (try source.stat(io)).permissions;
    var reader = source.reader(io, &.{});
    const executable = try reader.interface.allocRemaining(allocator, .unlimited);
    defer allocator.free(executable);
    const csv = try cwd.readFileAlloc(io, dictionary_path, allocator, .unlimited);
    defer allocator.free(csv);

    const stats = try library.patch_executable.patch(allocator, executable, csv);
    var output = try cwd.createFileAtomic(io, output_path, .{ .permissions = permissions });
    defer output.deinit(io);
    try output.file.writeStreamingAll(io, executable);
    try output.link(io);

    var stdout = std.Io.File.stdout().writer(io, &.{});
    try stdout.interface.print(
        "Executable literals: patched {d}, too long {d}, ambiguous {d}\n",
        .{ stats.patched, stats.too_long, stats.ambiguous },
    );
}
