const std = @import("std");
const argsParser = @import("zig_args");

const analyzeExecutable = @import("analyze_executable.zig").analyzeExecutable;
const executable_patch = @import("patch_executable.zig");
const translate_external_file = @import("translate_external_file.zig").translateExternalFile;

const library = @import("df_translation_library");

const dev = @import("build_options").dev;

const DevVerbs = union(enum) {
    analyze_executable: struct {
        source: ?[]const u8 = null,
        dictionary: ?[]const u8 = null,
        skip_untranslated: bool = false,
    },
    patch_executable: struct {
        source: ?[]const u8 = null,
        dictionary: ?[]const u8 = null,
        output: ?[]const u8 = null,
        timings: bool = false,
        coverage: ?[]const u8 = null,
    },
    restore_executable: struct {
        source: ?[]const u8 = null,
    },
    clean: struct { game: ?[]const u8 = null },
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

const Verbs = if (dev) DevVerbs else union(enum) {
    patch_executable: struct {
        source: ?[]const u8 = null,
        dictionary: ?[]const u8 = null,
        output: ?[]const u8 = null,
    },
    restore_executable: @FieldType(DevVerbs, "restore_executable"),
    clean: @FieldType(DevVerbs, "clean"),
    restore_external_files: @FieldType(DevVerbs, "restore_external_files"),
    translate_external_files: @FieldType(DevVerbs, "translate_external_files"),
    translate_external_file: @FieldType(DevVerbs, "translate_external_file"),
};

/// Reports an invalid command or option and stops before dispatch.
fn invalidArgument(err: argsParser.Error) anyerror!void {
    std.debug.print("{f}\n", .{err});
    return error.InvalidArguments;
}

pub fn main(init: std.process.Init) !void {
    const io = init.io;

    const options = try argsParser.parseWithVerbForCurrentProcess(struct {}, Verbs, init, .{ .forward = invalidArgument });
    defer options.deinit();

    if (options.verb) |parsed| {
        const verb: DevVerbs = if (dev) parsed else switch (parsed) {
            .patch_executable => |opts| .{ .patch_executable = .{
                .source = opts.source,
                .dictionary = opts.dictionary,
                .output = opts.output,
            } },
            inline else => |opts, tag| @unionInit(DevVerbs, @tagName(tag), opts),
        };
        switch (verb) {
            .patch_executable => |opts| try executable_patch.patchExecutable(
                io,
                init.gpa,
                opts.source orelse return error.MissingExecutablePath,
                opts.dictionary orelse "dfint_dictionary.csv",
                opts.output,
                if (dev) opts.timings else false,
                if (dev) opts.coverage else null,
            ),
            .restore_executable => |opts| {
                const source = opts.source orelse return error.MissingExecutablePath;
                var backup = try library.BackupManager.initKeepingExtension(
                    io,
                    init.gpa,
                    .cwd(),
                    source,
                );
                defer backup.deinit();
                const lock = try backup.lock();
                defer lock.close(io);
                try backup.restoreReplacing();
            },
            .clean => |opts| try library.cleanGame(io, init.gpa, opts.game orelse return error.MissingGamePath),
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
                try translate_external_file(
                    io,
                    init.gpa,
                    raw_path,
                    dictionary_path,
                    output_path,
                );
            },
            .analyze_executable => |opts| if (dev) try analyzeExecutable(
                io,
                init.gpa,
                opts.source orelse return error.MissingExecutablePath,
                opts.dictionary orelse "dfint_dictionary.csv",
                opts.skip_untranslated,
            ) else unreachable,
        }
    }
}
