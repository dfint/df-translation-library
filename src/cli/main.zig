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
        unfiltered: bool = false,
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
        .patch_executable => |opts| {
            const show_timings = if (dev) opts.timings else false;
            const summary = try library.patchExecutableWithOptions(
                io,
                allocator,
                .{
                    .source_path = opts.source orelse return error.MissingExecutablePath,
                    .dictionary_path = opts.dictionary orelse "dfint_dictionary.csv",
                    .output_path = opts.output,
                    .untranslated_path = opts.untranslated,
                    .show_timings = show_timings,
                    .coverage_path = if (dev) opts.coverage else null,
                    .analysis_path = if (dev) opts.analysis else null,
                    .skip_untranslated = if (dev) opts.skip_untranslated else false,
                    .dry_run = opts.dry_run,
                },
            );
            try printPatchSummary(io, summary, show_timings);
        },
        .restore_executable => |opts| try library.patch_executable.restoreExecutable(
            io,
            allocator,
            opts.source orelse return error.MissingExecutablePath,
        ),
        .clean => |opts| try library.cleanGame(io, allocator, opts.game orelse return error.MissingGamePath),
        .restore_external_files => |opts| {
            try library.restoreExternalFiles(io, allocator, opts.game orelse return error.MissingGamePath);
        },
        .translate_external_files => |opts| {
            var stats: library.TranslationStats = .{};
            const result = library.translateGameFiles(io, allocator, opts, &stats);
            if (result) |_| {} else |err| switch (err) {
                error.MissingDictionaries, error.MissingGamePath => return err,
                else => {},
            }
            const summary = printTranslationSummary(io, stats);
            try result;
            try summary;
        },
        .extract_executable_strings => |opts| if (dev) try extractExecutableStrings(
            io,
            allocator,
            opts.source orelse return error.MissingExecutablePath,
            opts.output orelse return error.MissingOutputPath,
            opts.unfiltered,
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

/// Prints the executable patching summary and optional phase timings to stdout.
fn printPatchSummary(io: std.Io, summary: library.PatchSummary, show_timings: bool) !void {
    const stats = summary.stats;
    const timings = summary.timings;
    var stdout = std.Io.File.stdout().writer(io, &.{});
    try stdout.interface.print(
        "Processed executable strings: total {d}, patched {d} (using padding {d}, " ++
            "relocated {d}), skipped {d} (too long {d}, ambiguous {d}, pointer table {d}, " ++
            "interior reference {d}, lua {d}, path {d}, xml {d}, import {d}, comparison {d}, consumer {d})\n",
        .{
            stats.total(),
            stats.patched,
            stats.patched_with_padding,
            stats.relocated,
            stats.skipped(),
            stats.too_long,
            stats.ambiguous,
            stats.pointer_table,
            stats.protected_interior,
            stats.protected_lua,
            stats.protected_path,
            stats.protected_xml,
            stats.protected_import,
            stats.protected_comparison,
            stats.protected_consumer,
        },
    );
    try stdout.interface.print(
        "Shorter translations: padded with spaces {d}, without added spaces {d}\n",
        .{ stats.shortened_with_spaces, stats.shortened_without_spaces },
    );
    if (stats.inline_copies != 0) try stdout.interface.print("Inline string copies: {d}\n", .{stats.inline_copies});
    if (stats.out_of_line_copies != 0) try stdout.interface.print(
        "Out-of-line string copies: {d}\n",
        .{stats.out_of_line_copies},
    );
    if (show_timings) try stdout.interface.print(
        "Patch timings (ms): dictionary {d}, literals {d}, references {d}, protection {d}, " ++
            "branches {d}, checked_append {d}, traces {d}, intersections {d}, planning {d}, " ++
            "extra_copies {d}, apply {d}\n",
        .{
            timings.dictionary.toMilliseconds(),
            timings.literals.toMilliseconds(),
            timings.references.toMilliseconds(),
            timings.protection.toMilliseconds(),
            timings.branches.toMilliseconds(),
            timings.checked_append.toMilliseconds(),
            timings.traces.toMilliseconds(),
            timings.intersections.toMilliseconds(),
            timings.planning.toMilliseconds(),
            timings.extra_copies.toMilliseconds(),
            timings.apply.toMilliseconds(),
        },
    );
}

/// Prints the external-file translation summary to stdout.
fn printTranslationSummary(io: std.Io, stats: library.TranslationStats) !void {
    var stdout = std.Io.File.stdout().writer(io, &.{});
    try stdout.interface.print(
        "Processed files: total {d}, failed {d}, succeeded by type: RAW {d}, TEXT_SET {d}, Lua {d}, Language {d}\n",
        .{ stats.total(), stats.failed, stats.raw, stats.text_set, stats.lua, stats.language },
    );
}
