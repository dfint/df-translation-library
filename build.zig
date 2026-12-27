const std = @import("std");
const lint_config = @import("lint/config.zig");
const zydis_build = @import("src/executable/x86/zydis_build.zig");

/// Builds the shared library, CLI executable, unit tests, and linter steps.
pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});
    const dev = b.option(bool, "dev", "Include developer diagnostics") orelse false;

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

    const install_lib = b.addInstallArtifact(lib, .{});
    const lib_step = b.step("lib", "Build the shared library");
    lib_step.dependOn(&install_lib.step);
    b.getInstallStep().dependOn(&install_lib.step);

    const lib_unit_tests = b.addTest(.{
        .root_module = lib_mod,
        .test_runner = .{ .path = b.path("test_runner.zig"), .mode = .simple },
    });

    const run_lib_unit_tests = b.addRunArtifact(lib_unit_tests);

    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_lib_unit_tests.step);

    addCliSteps(
        b,
        target,
        optimize,
        dev,
        lib_mod,
        test_step,
    );

    const lint_cmd = b.step("lint", "Lint source code.");
    lint_cmd.dependOn(lint_config.buildStep(b));
}

/// Configures the CLI executable, run step, and CLI unit tests.
fn addCliSteps(
    b: *std.Build,
    target: std.Build.ResolvedTarget,
    optimize: std.builtin.OptimizeMode,
    dev: bool,
    lib_mod: *std.Build.Module,
    test_step: *std.Build.Step,
) void {
    const cli_step = b.step("cli", "Build the CLI executable");
    const run_step = b.step("run", "Run the CLI app");

    const zig_args = b.lazyDependency("zig_args", .{
        .target = target,
        .optimize = optimize,
    }) orelse return;

    const build_options = b.addOptions();
    build_options.addOption(bool, "dev", dev);

    const cli_mod = b.createModule(.{
        .root_source_file = b.path("src/cli/main.zig"),
        .target = target,
        .optimize = optimize,
        .imports = &.{
            .{ .name = "df_translation_library", .module = lib_mod },
            .{ .name = "zig_args", .module = zig_args.module("args") },
        },
    });
    cli_mod.addOptions("build_options", build_options);

    const exe = b.addExecutable(.{
        .name = "df_translation_cli",
        .root_module = cli_mod,
    });

    const install_cli = b.addInstallArtifact(exe, .{});
    cli_step.dependOn(&install_cli.step);
    b.getInstallStep().dependOn(&install_cli.step);

    const run_cmd = b.addRunArtifact(exe);
    run_cmd.step.dependOn(&install_cli.step);
    run_cmd.addPassthruArgs();
    run_step.dependOn(&run_cmd.step);

    const cli_unit_tests = b.addTest(.{
        .root_module = cli_mod,
        .test_runner = .{ .path = b.path("test_runner.zig"), .mode = .simple },
    });
    const run_cli_unit_tests = b.addRunArtifact(cli_unit_tests);
    test_step.dependOn(&run_cli_unit_tests.step);
}
