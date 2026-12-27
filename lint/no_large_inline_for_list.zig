//! Flags large multiline array/slice literals placed directly in `for (...)` headers
//! instead of declaring them as named constants before the loop.

const std = @import("std");
const zlinter = @import("zlinter");
const Ast = std.zig.Ast;

/// Config for `df.no_large_inline_for_list` rule.
pub const Config = struct {
    /// Severity (`off`, `warning`, `error`).
    severity: zlinter.rules.LintProblemSeverity = .warning,
};

/// Builds and returns the `df.no_large_inline_for_list` rule.
pub fn buildRule(options: zlinter.rules.RuleOptions) zlinter.rules.LintRule {
    _ = options;

    return zlinter.rules.LintRule{
        .rule_id = "df.no_large_inline_for_list",
        .run = &run,
    };
}

/// Runs the `df.no_large_inline_for_list` rule on a single document.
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
        const for_node = tree.fullFor(node) orelse continue;
        for (for_node.ast.inputs) |input| {
            const expr = unwrapInput(tree, input);
            if (!isArrayLiteral(tree, expr)) continue;
            if (!isMultiline(tree, expr)) continue;

            try lint_problems.append(session_arena, .{
                .rule_id = rule.rule_id,
                .severity = config.severity,
                .start = .startOfNode(tree, expr),
                .end = .endOfNode(tree, expr),
                .message = try session_arena.dupe(
                    u8,
                    "Declare large multiline `for` iteration lists as named constants before the loop",
                ),
            });
        }
    }

    return if (lint_problems.items.len > 0)
        try zlinter.results.LintResult.init(doc.file_id, lint_problems.items)
    else
        null;
}

/// Strips outer parentheses and `&` address-of wrappers from a `for` input expression.
fn unwrapInput(tree: Ast, node: Ast.Node.Index) Ast.Node.Index {
    var current = node;
    while (true) {
        switch (tree.nodeTag(current)) {
            .grouped_expression => current = tree.nodeData(current).node_and_token[0],
            .address_of => current = tree.nodeData(current).node,
            else => return current,
        }
    }
}

/// Returns true when `node` is an inline array/slice initializer literal.
fn isArrayLiteral(tree: Ast, node: Ast.Node.Index) bool {
    return switch (tree.nodeTag(node)) {
        .array_init,
        .array_init_comma,
        .array_init_one,
        .array_init_one_comma,
        .array_init_dot,
        .array_init_dot_comma,
        .array_init_dot_two,
        .array_init_dot_two_comma,
        => true,
        else => false,
    };
}

/// Returns true when `node` spans multiple source lines.
fn isMultiline(tree: Ast, node: Ast.Node.Index) bool {
    const start_byte = tree.tokenStart(tree.firstToken(node));
    const end_byte = tree.tokenStart(tree.lastToken(node));
    if (end_byte <= start_byte) return false;
    return std.mem.findScalar(u8, tree.source[start_byte..end_byte], '\n') != null;
}
