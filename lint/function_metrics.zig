//! Warns when a function exceeds configured line-count or control-flow nesting limits.

const std = @import("std");
const zlinter = @import("zlinter");
const Ast = std.zig.Ast;

/// Config for `df.function_metrics` rule.
pub const Config = struct {
    /// Severity (`off`, `warning`, `error`).
    severity: zlinter.rules.LintProblemSeverity = .warning,

    /// Maximum allowed lines for a function (signature + body).
    max_lines: usize = 120,

    /// Maximum allowed control-flow nesting depth inside a function body.
    max_nesting: usize = 6,
};

/// Builds and returns the `df.function_metrics` rule.
pub fn buildRule(options: zlinter.rules.RuleOptions) zlinter.rules.LintRule {
    _ = options;

    return zlinter.rules.LintRule{
        .rule_id = "df.function_metrics",
        .run = &run,
    };
}

/// Runs the `df.function_metrics` rule on a single document.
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
    var fn_buf: [1]Ast.Node.Index = undefined;
    var it = try doc.nodeLineageIterator(.root, rule_arena);
    while (try it.next()) |tuple| {
        const node, _ = tuple;
        if (tree.nodeTag(node) != .fn_decl) continue;
        const fn_proto = tree.fullFnProto(&fn_buf, node) orelse continue;
        _, const body = tree.nodeData(node).node_and_node;

        const lines = countNodeLines(tree, node);
        if (lines > config.max_lines) {
            try lint_problems.append(session_arena, .{
                .rule_id = rule.rule_id,
                .severity = config.severity,
                .start = .startOfToken(tree, tree.firstToken(node)),
                .end = .endOfNode(tree, fn_proto.ast.proto_node),
                .message = try session_arena.print(
                    "Function is {d} lines long (max {d}); consider breaking it into smaller functions",
                    .{ lines, config.max_lines },
                ),
            });
        }

        const nesting = try maxNestingDepth(tree, doc, body, rule_arena);
        if (nesting > config.max_nesting) {
            try lint_problems.append(session_arena, .{
                .rule_id = rule.rule_id,
                .severity = config.severity,
                .start = .startOfToken(tree, tree.firstToken(node)),
                .end = .endOfNode(tree, fn_proto.ast.proto_node),
                .message = try session_arena.print(
                    "Function nesting depth is {d} (max {d}); consider early returns or helper functions",
                    .{ nesting, config.max_nesting },
                ),
            });
        }
    }

    return if (lint_problems.items.len > 0)
        try zlinter.results.LintResult.init(doc.file_id, lint_problems.items)
    else
        null;
}

/// Counts the number of source lines spanned by `node`.
fn countNodeLines(tree: Ast, node: Ast.Node.Index) usize {
    const start_byte = tree.tokenStart(tree.firstToken(node));
    const last_tok = tree.lastToken(node);
    const end_byte = tree.tokenStart(last_tok) + tree.tokenSlice(last_tok).len;
    if (end_byte <= start_byte) return 1;
    return std.mem.count(u8, tree.source[start_byte..end_byte], "\n") + 1;
}

/// Computes the maximum control-flow nesting depth inside a function body.
fn maxNestingDepth(
    tree: Ast,
    doc: *const zlinter.session.LintDocument,
    body: Ast.Node.Index,
    rule_arena: std.mem.Allocator,
) !usize {
    var max_depth: usize = 0;
    var it = try doc.nodeLineageIterator(body, rule_arena);
    while (try it.next()) |tuple| {
        const node, _ = tuple;
        if (!isNestingNode(tree, node)) continue;

        var depth: usize = 0;
        var current = node;
        var inside_nested_fn = false;
        while (current != body) {
            if (current != node and tree.nodeTag(current) == .fn_decl) {
                inside_nested_fn = true;
                break;
            }
            if (isNestingNode(tree, current) and !isElseIf(tree, doc, current)) {
                depth += 1;
            }
            current = parentOf(doc, current) orelse break;
        }
        if (!inside_nested_fn and depth > max_depth) max_depth = depth;
    }
    return max_depth;
}

/// Returns true when `node` introduces a control-flow nesting level.
fn isNestingNode(tree: Ast, node: Ast.Node.Index) bool {
    if (tree.fullIf(node) != null) return true;
    if (tree.fullWhile(node) != null) return true;
    if (tree.fullFor(node) != null) return true;
    return switch (tree.nodeTag(node)) {
        .@"switch", .switch_comma => true,
        else => false,
    };
}

/// Returns true when `node` is an `else if` branch of an enclosing `if`.
fn isElseIf(tree: Ast, doc: *const zlinter.session.LintDocument, node: Ast.Node.Index) bool {
    if (tree.fullIf(node) == null) return false;
    const parent = parentOf(doc, node) orelse return false;
    const parent_if = tree.fullIf(parent) orelse return false;
    return parent_if.ast.else_expr.unwrap() == node;
}

/// Returns the direct parent of `node` in `doc`.
fn parentOf(doc: *const zlinter.session.LintDocument, node: Ast.Node.Index) ?Ast.Node.Index {
    var ancestors = doc.nodeAncestorIterator(node);
    return ancestors.next();
}
