//! Enforces that multiline boolean conditions place each top-level operand on its own line
//! with `and` or `or` at the start of the line before the next operand.

const std = @import("std");
const zlinter = @import("zlinter");
const Ast = std.zig.Ast;

/// Config for `df.multiline_boolean` rule.
pub const Config = struct {
    /// Severity (`off`, `warning`, `error`).
    severity: zlinter.rules.LintProblemSeverity = .warning,
};

/// Builds and returns the `df.multiline_boolean` rule.
pub fn buildRule(options: zlinter.rules.RuleOptions) zlinter.rules.LintRule {
    _ = options;

    return zlinter.rules.LintRule{
        .rule_id = "df.multiline_boolean",
        .run = &run,
    };
}

/// Runs the `df.multiline_boolean` rule on a single document.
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
        if (!isBoolOp(tree, node)) continue;
        if (!isInMultilineBoolChain(tree, doc, node)) continue;

        const lhs, const rhs = tree.nodeData(node).node_and_node;
        const op_tok = tree.nodeMainToken(node);
        const lhs_end_tok = tree.lastToken(lhs);
        const rhs_start_tok = tree.firstToken(rhs);

        const op_on_new_line = hasNewlineBetween(tree, lhs_end_tok, op_tok);
        const rhs_on_op_line = !hasNewlineBetween(tree, op_tok, rhs_start_tok);
        if (op_on_new_line and rhs_on_op_line) continue;

        try lint_problems.append(session_arena, .{
            .rule_id = rule.rule_id,
            .severity = config.severity,
            .start = .startOfToken(tree, op_tok),
            .end = .endOfToken(tree, op_tok),
            .message = try session_arena.dupe(
                u8,
                "In multiline boolean conditions, put `and`/`or` at the start of the line before the next operand",
            ),
            .fix = try buildFix(session_arena, tree, lhs_end_tok, op_tok, rhs_start_tok),
        });
    }

    return if (lint_problems.items.len > 0)
        try zlinter.results.LintResult.init(doc.file_id, lint_problems.items)
    else
        null;
}

/// Builds an autofix moving `and`/`or` to the start of the line before the next operand,
/// or returns `null` when a comment lies between the operands.
fn buildFix(
    session_arena: std.mem.Allocator,
    tree: Ast,
    lhs_end_tok: Ast.TokenIndex,
    op_tok: Ast.TokenIndex,
    rhs_start_tok: Ast.TokenIndex,
) !?zlinter.results.LintProblemFix {
    const start_byte = tree.tokenStart(lhs_end_tok) + tree.tokenSlice(lhs_end_tok).len;
    const end_byte = tree.tokenStart(rhs_start_tok);
    if (end_byte <= start_byte) return null;

    if (std.mem.find(u8, tree.source[start_byte..end_byte], "//") != null) return null;

    const op_slice = tree.tokenSlice(op_tok);
    return .{
        .start = start_byte,
        .end = end_byte,
        .text = try std.fmt.allocPrint(session_arena, "\n{s} ", .{op_slice}),
    };
}

/// Returns true when `node` is a `.bool_and` or `.bool_or` expression.
fn isBoolOp(tree: Ast, node: Ast.Node.Index) bool {
    return switch (tree.nodeTag(node)) {
        .bool_and, .bool_or => true,
        else => false,
    };
}

/// Returns true when `node` itself or its enclosing unparenthesized boolean chain spans multiple lines.
fn isInMultilineBoolChain(tree: Ast, doc: *const zlinter.session.LintDocument, node: Ast.Node.Index) bool {
    var top = node;
    var ancestors = doc.nodeAncestorIterator(node);
    while (ancestors.next()) |parent| {
        if (!isBoolOp(tree, parent)) break;
        top = parent;
    }
    return hasNewlineBetween(tree, tree.firstToken(top), tree.lastToken(top));
}

/// Returns true when there is at least one newline character between `start_tok` and `end_tok`.
fn hasNewlineBetween(tree: Ast, start_tok: Ast.TokenIndex, end_tok: Ast.TokenIndex) bool {
    const start_byte = tree.tokenStart(start_tok);
    const end_byte = tree.tokenStart(end_tok);
    if (end_byte <= start_byte) return false;
    return std.mem.findScalar(u8, tree.source[start_byte..end_byte], '\n') != null;
}
