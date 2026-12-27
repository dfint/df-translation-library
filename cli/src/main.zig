const std = @import("std");
const argsParser = @import("zig_args");

const library = @import("df_translation_library");
const analyzeExecutable = @import("analyze_executable.zig").analyzeExecutable;
const extractContextStrings = @import("extract_context_strings.zig").extractContextStrings;
const extractExecutableStrings = @import("extract_executable_strings.zig").extractExecutableStrings;

const dev = @import("build_options").dev;

const GlobalOptions = struct {
    log_file: ?[]const u8 = null,
};

const DevVerbs = union(enum) {
    analyze_executable: struct {
        source: ?[]const u8 = null,
        dictionary: ?[]const u8 = null,
        skip_untranslated: bool = false,
    },
    extract_executable_strings: struct {
        source: ?[]const u8 = null,
        output: ?[]const u8 = null,
    },
    extract_context_strings: struct {
        source: ?[]const u8 = null,
        output: ?[]const u8 = null,
        max_contexts: ?usize = null,
    },
    patch_executable: struct {
        source: ?[]const u8 = null,
        dictionary: ?[]const u8 = null,
        untranslated: ?[]const u8 = null,
        output: ?[]const u8 = null,
        dry_run: bool = false,
        timings: bool = false,
        coverage: ?[]const u8 = null,
        analysis: ?[]const u8 = null,
        skip_untranslated: bool = false,
    },
    restore_executable: struct {
        source: ?[]const u8 = null,
    },
    clean: struct { game: ?[]const u8 = null },
    restore_external_files: struct {
        game: ?[]const u8 = null,
    },
    translate_external_files: library.TranslationOptions,
};

const Verbs = if (dev) DevVerbs else union(enum) {
    patch_executable: struct {
        source: ?[]const u8 = null,
        dictionary: ?[]const u8 = null,
        untranslated: ?[]const u8 = null,
        output: ?[]const u8 = null,
        dry_run: bool = false,
    },
    restore_executable: @FieldType(DevVerbs, "restore_executable"),
    clean: @FieldType(DevVerbs, "clean"),
    restore_external_files: @FieldType(DevVerbs, "restore_external_files"),
    translate_external_files: @FieldType(DevVerbs, "translate_external_files"),
};

/// Reports an invalid command or option and stops before dispatch.
fn invalidArgument(err: argsParser.Error) anyerror!void {
    std.debug.print("{f}\n", .{err});
    return error.InvalidArguments;
}

/// Entry point for the `df_translation_cli` command-line tool.
pub fn main(init: std.process.Init) !void {
    const io = init.io;

    const options = try argsParser.parseWithVerbForCurrentProcess(
        GlobalOptions,
        Verbs,
        init,
        .{ .forward = invalidArgument },
    );
    defer options.deinit();

    if (options.options.log_file) |log_path| {
        try library.setLogPath(log_path);
    }
    defer library.clearLogPath();

    if (options.verb) |parsed| {
        const verb: DevVerbs = if (dev) parsed else switch (parsed) {
            .patch_executable => |opts| .{ .patch_executable = .{
                .source = opts.source,
                .dictionary = opts.dictionary,
                .untranslated = opts.untranslated,
                .output = opts.output,
                .dry_run = opts.dry_run,
            } },
            inline else => |opts, tag| @unionInit(DevVerbs, @tagName(tag), opts),
        };
        runVerb(io, init.gpa, verb) catch |err| {
            library.logError(io, @tagName(verb), @errorName(err), null);
            return err;
        };
    }
}

/// Dispatches a parsed CLI verb to the corresponding library operation.
fn runVerb(io: std.Io, allocator: std.mem.Allocator, verb: DevVerbs) !void {
    switch (verb) {
        .patch_executable => |opts| try library.patchExecutableWithOptions(
            io,
            allocator,
            .{
                .source_path = opts.source orelse return error.MissingExecutablePath,
                .dictionary_path = opts.dictionary orelse "dfint_dictionary.csv",
                .output_path = opts.output,
                .untranslated_path = opts.untranslated,
                .show_timings = if (dev) opts.timings else false,
                .coverage_path = if (dev) opts.coverage else null,
                .analysis_path = if (dev) opts.analysis else null,
                .skip_untranslated = if (dev) opts.skip_untranslated else false,
                .dry_run = opts.dry_run,
                .print_summary = true,
            },
        ),
        .restore_executable => |opts| try library.patch_executable.restoreExecutable(
            io,
            allocator,
            opts.source orelse return error.MissingExecutablePath,
        ),
        .clean => |opts| try library.cleanGame(io, allocator, opts.game orelse return error.MissingGamePath),
        .restore_external_files => |opts| {
            try library.restoreExternalFiles(io, allocator, opts.game orelse return error.MissingGamePath);
        },
        .translate_external_files => |opts| try library.translateGameFiles(io, allocator, opts, true),
        .extract_executable_strings => |opts| if (dev) try extractExecutableStrings(
            io,
            allocator,
            opts.source orelse return error.MissingExecutablePath,
            opts.output orelse return error.MissingOutputPath,
        ) else unreachable,
        .extract_context_strings => |opts| if (dev) try extractContextStrings(
            io,
            allocator,
            opts.source orelse return error.MissingExecutablePath,
            opts.output orelse return error.MissingOutputPath,
            opts.max_contexts,
        ) else unreachable,
        .analyze_executable => |opts| if (dev) try analyzeExecutable(
            io,
            allocator,
            opts.source orelse return error.MissingExecutablePath,
            opts.dictionary orelse "dfint_dictionary.csv",
            opts.skip_untranslated,
        ) else unreachable,
    }
}
