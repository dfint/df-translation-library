const std = @import("std");
const argsParser = @import("zig_args");

const analyzeExecutable = @import("analyze_executable.zig").analyzeExecutable;
const executable_patch = @import("patch_executable.zig");
const translate_external_file = @import("translate_external_file.zig").translateExternalFile;

const library = @import("df_translation_library");

const Verbs = union(enum) {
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
            .analyze_executable => |opts| try analyzeExecutable(
                io,
                init.gpa,
                opts.source orelse return error.MissingExecutablePath,
                opts.dictionary orelse "dfint_dictionary.csv",
                opts.skip_untranslated,
            ),
            .patch_executable => |opts| try executable_patch.patchExecutable(
                io,
                init.gpa,
                opts.source orelse return error.MissingExecutablePath,
                opts.dictionary orelse "dfint_dictionary.csv",
                opts.output,
                opts.timings,
                opts.coverage,
            ),
            .restore_executable => |opts| {
                const source = opts.source orelse return error.MissingExecutablePath;
                const lock = try executable_patch.lockExecutable(io, init.gpa, .cwd(), source);
                defer lock.close(io);
                var backup = try library.BackupManager.initKeepingExtension(
                    io,
                    init.gpa,
                    .cwd(),
                    source,
                );
                defer backup.deinit();
                try backup.restoreReplacing();
            },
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
        }
    }
}
