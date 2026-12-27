const std = @import("std");
const lint_config = @import("lint/config.zig");
const zydis_build = @import("src/executable/x86/zydis_build.zig");

/// Builds the shared library, unit tests, and linter steps.
pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const lib_mod = b.addModule("df_translation_library", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    lib_mod.addImport("zydis_c", zydis_build.createModule(b, target, optimize));

    const lib = b.addLibrary(.{
        .linkage = .dynamic,
        .name = "df_translation_library",
        .root_module = lib_mod,
    });

    b.installArtifact(lib);

    const lib_unit_tests = b.addTest(.{
        .root_module = lib_mod,
        .test_runner = .{ .path = b.path("test_runner.zig"), .mode = .simple },
    });

    const run_lib_unit_tests = b.addRunArtifact(lib_unit_tests);

    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_lib_unit_tests.step);

    const lint_cmd = b.step("lint", "Lint source code.");
    lint_cmd.dependOn(lint_config.buildStep(b));
}
