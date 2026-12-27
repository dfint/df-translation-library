//! Enforces that `@import` calls appear only at module scope, or as local `const` declarations inside `test` blocks.

const std = @import("std");
const zlinter = @import("zlinter");
const Ast = std.zig.Ast;

/// Config for `df.module_level_imports` rule.
pub const Config = struct {
    /// Severity (`off`, `warning`, `error`).
    severity: zlinter.rules.LintProblemSeverity = .warning,
};

/// Builds and returns the `df.module_level_imports` rule.
pub fn buildRule(options: zlinter.rules.RuleOptions) zlinter.rules.LintRule {
    _ = options;

    return zlinter.rules.LintRule{
        .rule_id = "df.module_level_imports",
        .run = &run,
    };
}

/// Runs the `df.module_level_imports` rule on a single document.
fn run(
    rule: zlinter.rules.LintRule,
    session: *zlinter.session.LintSession,
    doc: *const zlinter.session.LintDocument,
    options: zlinter.rules.RunOptions,
) zlinter.rules.RunError!?zlinter.results.LintResult {
    const config = options.getConfig(Config);
    if (config.severity == .off) return null;

    const session_arena = session.runtime.sessionArena();
    const rule_arena = session.runtime.ruleArena();
    var lint_problems = std.ArrayList(zlinter.results.LintProblem).empty;
    errdefer lint_problems.deinit(session_arena);

    const tree = doc.tree(session);
    var it = try doc.nodeLineageIterator(.root, rule_arena);
    while (try it.next()) |tuple| {
        const node, _ = tuple;
        if (!isImportCall(tree, node)) continue;
        if (isAllowedImport(tree, doc, node)) continue;

        try lint_problems.append(session_arena, .{
            .rule_id = rule.rule_id,
            .severity = config.severity,
            .start = .startOfNode(tree, node),
            .end = .endOfNode(tree, node),
            .message = try session_arena.dupe(
                u8,
                "Imports must be declared at module scope or as local `const` inside a `test` block",
            ),
        });
    }

    return if (lint_problems.items.len > 0)
        try zlinter.results.LintResult.init(doc.file_id, lint_problems.items)
    else
        null;
}

/// Returns true when `node` is a `@import(...)` builtin call.
fn isImportCall(tree: Ast, node: Ast.Node.Index) bool {
    return switch (tree.nodeTag(node)) {
        .builtin_call,
        .builtin_call_comma,
        .builtin_call_two,
        .builtin_call_two_comma,
        => std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(node)), "@import"),
        else => false,
    };
}

/// Returns true when `node` is a function or container boundary that cannot be crossed.
fn isBoundaryNode(tree: Ast, node: Ast.Node.Index) bool {
    return switch (tree.nodeTag(node)) {
        .fn_decl,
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
        .root,
        => true,
        else => false,
    };
}

/// Checks whether `@import` is a module-level `const` or a local `const` inside a `test` block.
fn isAllowedImport(tree: Ast, doc: *const zlinter.session.LintDocument, import_node: Ast.Node.Index) bool {
    var ancestors = doc.nodeAncestorIterator(import_node);

    var current = ancestors.next() orelse return false;
    while (tree.fullVarDecl(current) == null) {
        if (tree.nodeTag(current) == .test_decl or isBoundaryNode(tree, current)) return false;
        current = ancestors.next() orelse return false;
    }

    const var_decl = tree.fullVarDecl(current).?;
    if (tree.tokenTag(var_decl.ast.mut_token) != .keyword_const) return false;

    var decl_parent = ancestors.next() orelse return false;
    if (decl_parent == .root) return true;

    while (true) {
        if (tree.nodeTag(decl_parent) == .test_decl) return true;
        if (isBoundaryNode(tree, decl_parent)) return false;
        decl_parent = ancestors.next() orelse return false;
    }
}
