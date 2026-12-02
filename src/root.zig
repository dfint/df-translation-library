const std = @import("std");

pub const BackupManager = @import("BackupManager.zig");
pub const load_csv_dictionary = @import("load_csv_dictionary.zig");
pub const elf = @import("executable/elf.zig");
pub const pe = @import("executable/pe.zig");
pub const x86_trace = @import("executable/x86_trace.zig");
pub const trace_intersections = @import("executable/trace_intersections.zig");
pub const x86_stack_values = @import("executable/x86_stack_values.zig");
pub const x86_decoder = @import("executable/x86_decoder.zig");
pub const patch_executable = @import("patch_executable.zig");
pub const translate_external_file = @import("translate_external_file.zig");
const batch = @import("translate_external_files.zig");
pub const translateExternalFiles = batch.translateExternalFiles;
pub const restoreExternalFiles = batch.restoreExternalFiles;
pub const TranslationStats = batch.TranslationStats;

/// Runs batch translation through the C ABI using four null-terminated paths.
/// Returns 0 on success, 1 on translation failure, or 2 for a null argument.
pub export fn translate_external_files(
    game_path: ?[*:0]const u8,
    raw_dictionary: ?[*:0]const u8,
    text_set_dictionary: ?[*:0]const u8,
    lua_dictionary: ?[*:0]const u8,
) c_int {
    const game = std.mem.span(game_path orelse return 2);
    const paths: batch.DictionaryPaths = .{
        .raw = std.mem.span(raw_dictionary orelse return 2),
        .text_set = std.mem.span(text_set_dictionary orelse return 2),
        .lua = std.mem.span(lua_dictionary orelse return 2),
    };

    var allocator: std.heap.DebugAllocator(.{}) = .init;
    defer _ = allocator.deinit();
    var io: std.Io.Threaded = .init_single_threaded;
    defer io.deinit();
    translateExternalFiles(io.io(), allocator.allocator(), game, paths, null) catch |err| {
        std.debug.print("translate_external_files: {s}\n", .{@errorName(err)});
        return 1;
    };
    return 0;
}

test {
    _ = patch_executable;
    _ = x86_decoder;
    _ = x86_trace;
    _ = trace_intersections;
    _ = x86_stack_values;
    _ = pe;
    _ = elf;
}
