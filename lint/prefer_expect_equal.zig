//! Enforces `std.testing.expectEqual(expected, actual)` over `std.testing.expect(a == b)` for value equality.
//!
//! Keeps `expect(value == null)` and pointer-identity checks `expect(left.ptr == right.ptr)`.

const std = @import("std");
const zlinter = @import("zlinter");
const Ast = std.zig.Ast;

/// Config for `df.prefer_expect_equal` rule.
pub const Config = struct {
    /// Severity (`off`, `warning`, `error`).
    severity: zlinter.rules.LintProblemSeverity = .warning,
};

/// Builds and returns the `df.prefer_expect_equal` rule.
pub fn buildRule(options: zlinter.rules.RuleOptions) zlinter.rules.LintRule {
    _ = options;

    return zlinter.rules.LintRule{
        .rule_id = "df.prefer_expect_equal",
        .run = &run,
    };
}

/// Runs the `df.prefer_expect_equal` rule on a single document.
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
    var call_buf: [1]Ast.Node.Index = undefined;
    var it = try doc.nodeLineageIterator(.root, rule_arena);
    while (try it.next()) |tuple| {
        const node, _ = tuple;
        const call = tree.fullCall(&call_buf, node) orelse continue;
        if (call.ast.params.len != 1) continue;
        if (!isTestingExpect(tree, call.ast.fn_expr)) continue;

        const arg = unwrapParens(tree, call.ast.params[0]);
        if (tree.nodeTag(arg) != .equal_equal) continue;
        const lhs, const rhs = tree.nodeData(arg).node_and_node;
        if (isNullLiteral(tree, lhs) or isNullLiteral(tree, rhs)) continue;
        if (isPtrField(tree, lhs) or isPtrField(tree, rhs)) continue;

        try lint_problems.append(session_arena, .{
            .rule_id = rule.rule_id,
            .severity = config.severity,
            .start = .startOfNode(tree, node),
            .end = .endOfNode(tree, node),
            .message = try session_arena.dupe(
                u8,
                "Prefer `std.testing.expectEqual(expected, actual)` over `std.testing.expect(a == b)`",
            ),
        });
    }

    return if (lint_problems.items.len > 0)
        try zlinter.results.LintResult.init(doc.file_id, lint_problems.items)
    else
        null;
}

/// Returns true when `fn_expr` is `expect` on `testing` or `std.testing`.
fn isTestingExpect(tree: Ast, fn_expr: Ast.Node.Index) bool {
    if (tree.nodeTag(fn_expr) != .field_access) return false;
    const base, const field_tok = tree.nodeData(fn_expr).node_and_token;
    if (!std.mem.eql(u8, tree.tokenSlice(field_tok), "expect")) return false;

    return switch (tree.nodeTag(base)) {
        .identifier => std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(base)), "testing"),
        .field_access => blk: {
            const root_node, const sub_tok = tree.nodeData(base).node_and_token;
            break :blk tree.nodeTag(root_node) == .identifier and
                std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(root_node)), "std") and
                std.mem.eql(u8, tree.tokenSlice(sub_tok), "testing");
        },
        else => false,
    };
}

/// Strips outer `.grouped_expression` wrappers from `node`.
fn unwrapParens(tree: Ast, node: Ast.Node.Index) Ast.Node.Index {
    var current = node;
    while (tree.nodeTag(current) == .grouped_expression) {
        current = tree.nodeData(current).node_and_token[0];
    }
    return current;
}

/// Returns true when `node` is the `null` identifier.
fn isNullLiteral(tree: Ast, node: Ast.Node.Index) bool {
    const unwrapped = unwrapParens(tree, node);
    return tree.nodeTag(unwrapped) == .identifier and
        std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(unwrapped)), "null");
}

/// Returns true when `node` accesses a `.ptr` field.
fn isPtrField(tree: Ast, node: Ast.Node.Index) bool {
    const unwrapped = unwrapParens(tree, node);
    if (tree.nodeTag(unwrapped) != .field_access) return false;
    _, const field_tok = tree.nodeData(unwrapped).node_and_token;
    return std.mem.eql(u8, tree.tokenSlice(field_tok), "ptr");
}
