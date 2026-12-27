//! Require doc comments for functions and type declarations (`struct`, `enum`, `union`, `opaque`).
//!
//! Plain constant declarations (such as opcode constants or aliases) are intentionally excluded.

const std = @import("std");
const zlinter = @import("zlinter");
const Ast = std.zig.Ast;

/// Config for custom `require_doc_comment` rule.
pub const Config = struct {
    /// The severity when missing doc comments on public declarations (`off`, `warning`, `error`).
    public_severity: zlinter.rules.LintProblemSeverity = .warning,

    /// The severity when missing doc comments on private declarations (`off`, `warning`, `error`).
    private_severity: zlinter.rules.LintProblemSeverity = .off,

    /// The severity when missing doc comments on top of the file (`off`, `warning`, `error`).
    file_severity: zlinter.rules.LintProblemSeverity = .off,
};

/// Builds and returns the custom `require_doc_comment` rule.
pub fn buildRule(options: zlinter.rules.RuleOptions) zlinter.rules.LintRule {
    _ = options;

    return zlinter.rules.LintRule{
        .rule_id = "df.require_doc_comment",
        .run = &run,
    };
}

/// Runs the custom `require_doc_comment` rule on a single document.
fn run(
    rule: zlinter.rules.LintRule,
    session: *zlinter.session.LintSession,
    doc: *const zlinter.session.LintDocument,
    options: zlinter.rules.RunOptions,
) zlinter.rules.RunError!?zlinter.results.LintResult {
    const config = options.getConfig(Config);
    const session_arena = session.runtime.sessionArena();
    const rule_arena = session.runtime.ruleArena();

    var lint_problems = std.ArrayList(zlinter.results.LintProblem).empty;
    errdefer lint_problems.deinit(session_arena);

    const tree = doc.tree(session);
    const root: Ast.Node.Index = .root;

    if (config.file_severity != .off) {
        if (!hasDocComments(tree, root)) {
            try lint_problems.append(session_arena, .{
                .rule_id = rule.rule_id,
                .severity = config.file_severity,
                .start = .startOfNode(tree, root),
                .end = .startOfNode(tree, root),
                .message = try session_arena.dupe(u8, "File is missing a doc comment"),
            });
        }
    }

    const should_check_decls = config.private_severity != .off or config.public_severity != .off;
    if (should_check_decls) {
        var it = try doc.nodeLineageIterator(root, rule_arena);
        var fn_decl_buffer: [1]Ast.Node.Index = undefined;

        nodes: while (try it.next()) |tuple| {
            const node, const connections = tuple;

            if (!zlinter.ast.isContainerMember(tree, connections)) continue :nodes;

            if (tree.fullFnProto(&fn_decl_buffer, node)) |fn_decl| {
                const severity, const label = switch (zlinter.ast.fnProtoVisibility(tree, fn_decl)) {
                    .private => .{ config.private_severity, "Private" },
                    .public => .{ config.public_severity, "Public" },
                };
                if (severity == .off) continue :nodes;
                if (hasDocComments(tree, node)) continue :nodes;

                try lint_problems.append(session_arena, .{
                    .rule_id = rule.rule_id,
                    .severity = severity,
                    .start = .startOfToken(tree, tree.firstToken(node)),
                    .end = .endOfNode(tree, fn_decl.ast.proto_node),
                    .message = try session_arena.print("{s} function is missing a doc comment", .{label}),
                });
                continue :nodes;
            }

            if (tree.fullVarDecl(node)) |var_decl| {
                const init_node = var_decl.ast.init_node.unwrap() orelse continue :nodes;
                if (!isTypeDecl(tree, init_node)) continue :nodes;

                const severity, const label = switch (zlinter.ast.varDeclVisibility(tree, var_decl)) {
                    .private => .{ config.private_severity, "Private" },
                    .public => .{ config.public_severity, "Public" },
                };
                if (severity == .off) continue :nodes;
                if (hasDocComments(tree, node)) continue :nodes;

                try lint_problems.append(session_arena, .{
                    .rule_id = rule.rule_id,
                    .severity = severity,
                    .start = .startOfToken(tree, tree.firstToken(node)),
                    .end = .endOfToken(tree, var_decl.ast.mut_token + 1),
                    .message = try session_arena.print("{s} type declaration is missing a doc comment", .{label}),
                });
            }
        }
    }

    return if (lint_problems.items.len > 0)
        try zlinter.results.LintResult.init(
            doc.file_id,
            lint_problems.items,
        )
    else
        null;
}

/// Returns true when `node` defines a container type (`struct`, `enum`, `union`, or `opaque`).
fn isTypeDecl(tree: Ast, node: Ast.Node.Index) bool {
    return switch (tree.nodeTag(node)) {
        .container_decl,
        .container_decl_trailing,
        .container_decl_two,
        .container_decl_two_trailing,
        .container_decl_arg,
        .container_decl_arg_trailing,
        .tagged_union,
        .tagged_union_trailing,
        .tagged_union_two,
        .tagged_union_two_trailing,
        .tagged_union_enum_tag,
        .tagged_union_enum_tag_trailing,
        => true,
        else => false,
    };
}

/// Checks whether a root or declaration AST node has a doc comment.
fn hasDocComments(tree: Ast, node: Ast.Node.Index) bool {
    return switch (tree.nodeTag(node)) {
        .root => tree.tokenTag(0) == .container_doc_comment,
        .global_var_decl,
        .local_var_decl,
        .aligned_var_decl,
        .simple_var_decl,
        .fn_decl,
        .fn_proto,
        .fn_proto_multi,
        .fn_proto_one,
        .fn_proto_simple,
        => hasAttachedDocComment(tree, node),
        else => false,
    };
}

/// Checks whether a declaration node has an immediately preceding `///` doc comment without blank lines.
fn hasAttachedDocComment(tree: Ast, node: Ast.Node.Index) bool {
    return switch (tree.nodeTag(node)) {
        .global_var_decl,
        .local_var_decl,
        .aligned_var_decl,
        .simple_var_decl,
        .fn_decl,
        .fn_proto,
        .fn_proto_multi,
        .fn_proto_one,
        .fn_proto_simple,
        => has_doc_comments: {
            const first = tree.firstToken(node);
            if (first == 0) break :has_doc_comments false;
            if (tree.tokenTag(first - 1) != .doc_comment) break :has_doc_comments false;

            const prev_end = tree.tokenStart(first - 1) + tree.tokenSlice(first - 1).len;
            const first_start = tree.tokenStart(first);
            if (prev_end >= first_start) break :has_doc_comments true;

            break :has_doc_comments !containsBlankLine(tree.source[prev_end..first_start]);
        },
        else => false,
    };
}

/// Returns true when `bytes` contains at least one blank line.
fn containsBlankLine(bytes: []const u8) bool {
    var line_has_non_whitespace = false;
    var saw_newline = false;

    var i: usize = 0;
    while (i < bytes.len) : (i += 1) {
        switch (bytes[i]) {
            '\n' => {
                if (saw_newline and !line_has_non_whitespace) return true;
                saw_newline = true;
                line_has_non_whitespace = false;
            },
            '\r' => {
                if (saw_newline and !line_has_non_whitespace) return true;
                saw_newline = true;
                line_has_non_whitespace = false;
                if (i + 1 < bytes.len and bytes[i + 1] == '\n') i += 1;
            },
            ' ', '\t' => {},
            else => line_has_non_whitespace = true,
        }
    }

    return false;
}
