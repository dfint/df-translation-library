const std = @import("std");
const zlinter = @import("zlinter");

/// Builds the shared library, unit tests, and linter steps.
pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{});

    const lib_mod = b.addModule("df_translation_library", .{
        .root_source_file = b.path("src/root.zig"),
        .target = target,
        .optimize = optimize,
    });

    const zydis = b.dependency("zydis", .{});
    const zycore = b.dependency("zycore", .{});
    const zydis_flags = &.{
        "-DZYDIS_STATIC_BUILD",
        "-DZYCORE_STATIC_BUILD",
        "-DZYAN_NO_LIBC",
    };
    const zycore_flags = &.{
        "-DZYCORE_STATIC_BUILD",
        "-DZYAN_NO_LIBC",
    };
    const translate_zydis = b.addTranslateC(.{
        .root_source_file = b.path("src/executable/x86/zydis_bridge.h"),
        .target = target,
        .optimize = optimize,
        .link_libc = false,
    });
    const zydis_module = translate_zydis.createModule();
    zydis_module.addIncludePath(zydis.path("include"));
    zydis_module.addIncludePath(zydis.path("src"));
    zydis_module.addIncludePath(zycore.path("include"));
    zydis_module.addIncludePath(zycore.path("src"));

    const zydis_sources = .{
        "src/MetaInfo.c",
        "src/Mnemonic.c",
        "src/Register.c",
        "src/Segment.c",
        "src/SharedData.c",
        "src/String.c",
        "src/Utils.c",
        "src/Zydis.c",
        "src/Decoder.c",
        "src/DecoderData.c",
        "src/Encoder.c",
        "src/EncoderData.c",
        "src/Disassembler.c",
        "src/Formatter.c",
        "src/FormatterBuffer.c",
        "src/FormatterATT.c",
        "src/FormatterBase.c",
        "src/FormatterIntel.c",
    };
    inline for (zydis_sources) |source| {
        zydis_module.addCSourceFile(.{ .file = zydis.path(source), .flags = zydis_flags });
    }

    const zycore_sources = .{
        "src/API/Memory.c",
        "src/API/Process.c",
        "src/API/Synchronization.c",
        "src/API/Terminal.c",
        "src/API/Thread.c",
        "src/Allocator.c",
        "src/ArgParse.c",
        "src/Bitset.c",
        "src/Format.c",
        "src/List.c",
        "src/String.c",
        "src/Vector.c",
        "src/Zycore.c",
    };
    inline for (zycore_sources) |source| {
        zydis_module.addCSourceFile(.{ .file = zycore.path(source), .flags = zycore_flags });
    }

    zydis_module.addCSourceFile(.{ .file = b.path("src/executable/x86/zydis_bridge.c"), .flags = zydis_flags });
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

    const lint_cmd = b.step("lint", "Lint source code.");
    lint_cmd.dependOn(step: {
        var builder = zlinter.builder(b, .{});
        builder.addPaths(.{
            .exclude_files = &.{b.path("test_runner.zig")},
        });
        builder.addRule(.{
            .custom = .{
                .name = "df.module_level_imports",
                .path = "lint/module_level_imports.zig",
            },
        }, .{ .severity = .@"error" });
        builder.addRule(.{
            .custom = .{
                .name = "df.prefer_expect_equal",
                .path = "lint/prefer_expect_equal.zig",
            },
        }, .{ .severity = .@"error" });
        builder.addRule(.{
            .custom = .{
                .name = "df.test_name_prefix",
                .path = "lint/test_name_prefix.zig",
            },
        }, .{ .severity = .@"error" });
        builder.addRule(.{
            .custom = .{
                .name = "df.trailing_comma_over_four",
                .path = "lint/trailing_comma_over_four.zig",
            },
        }, .{ .severity = .@"error" });
        builder.addRule(.{
            .custom = .{
                .name = "df.multiline_boolean",
                .path = "lint/multiline_boolean.zig",
            },
        }, .{ .severity = .@"error" });
        builder.addRule(.{
            .custom = .{
                .name = "df.no_tuple_types",
                .path = "lint/no_tuple_types.zig",
            },
        }, .{ .severity = .@"error" });
        builder.addRule(.{
            .custom = .{
                .name = "df.no_large_inline_for_list",
                .path = "lint/no_large_inline_for_list.zig",
            },
        }, .{ .severity = .@"error" });
        builder.addRule(.{
            .custom = .{
                .name = "df.max_line_length",
                .path = "lint/max_line_length.zig",
            },
        }, .{ .severity = .warning, .max = 120 });
        builder.addRule(.{
            .custom = .{
                .name = "df.function_metrics",
                .path = "lint/function_metrics.zig",
            },
        }, .{ .severity = .warning, .max_lines = 120, .max_nesting = 5 });
        builder.addRule(.{ .builtin = .require_fmt }, .{ .severity = .@"error" });
        builder.addRule(.{
            .custom = .{
                .name = "df.require_doc_comment",
                .path = "lint/require_doc_comment.zig",
            },
        }, .{
            .public_severity = .@"error",
            .private_severity = .warning,
            .file_severity = .off,
        });
        builder.addRule(.{ .builtin = .no_unused }, .{ .container_declaration = .@"error" });
        builder.addRule(.{ .builtin = .no_deprecated }, .{});
        builder.addRule(.{ .builtin = .no_swallow_error }, .{
            .detect_catch_unreachable = .@"error",
            .detect_empty_catch = .@"error",
            .detect_empty_else = .@"error",
            .detect_else_unreachable = .@"error",
        });
        builder.addRule(.{ .builtin = .no_orelse_unreachable }, .{ .severity = .@"error" });
        builder.addRule(.{ .builtin = .no_unsafe_undefined }, .{
            .return_value = .@"error",
            .break_value = .@"error",
            .const_value = .@"error",
            .optional_value = .@"error",
            .pointer_value = .@"error",
            .enum_or_union_value = .@"error",
            .primitive_scalar_value = .@"error",
        });
        builder.addRule(.{ .builtin = .require_errdefer_dealloc }, .{ .severity = .@"error" });
        break :step builder.build();
    });
}
