const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const lib_mod = b.addModule("df_translation_library", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const zydis = b.dependency("zydis", .{});
    const zydis_flags = &.{
        "-DZYDIS_STATIC_BUILD",
        "-DZYAN_NO_LIBC",
    };
    const translate_zydis = b.addTranslateC(.{
        .root_source_file = b.path("src/executable/x86/zydis_bridge.h"),
        .target = target,
        .optimize = optimize,
        .link_libc = false,
    });
    const zydis_module = translate_zydis.createModule();
    zydis_module.addIncludePath(zydis.path("amalgamated-dist"));
    zydis_module.addCSourceFile(.{ .file = b.path("src/executable/x86/zydis_bridge.c"), .flags = zydis_flags });
    zydis_module.addCSourceFile(.{
        .file = zydis.path("amalgamated-dist/Zydis.c"),
        .flags = zydis_flags,
    });
    lib_mod.addImport("zydis_c", zydis_module);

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
}
