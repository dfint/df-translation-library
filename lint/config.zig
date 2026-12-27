//! Configures `zlinter` paths, built-in rules, and custom project rules.

const std = @import("std");
const zlinter = @import("zlinter");

/// Builds and returns the `zlinter` step configured for this repository.
pub fn buildStep(b: *std.Build) *std.Build.Step {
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
    }, .{ .severity = .@"error", .max_inline_items = 4 });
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

    return builder.build();
}
