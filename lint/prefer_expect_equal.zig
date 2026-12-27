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
            .fix = try buildFix(
                session_arena,
                tree,
                node,
                call.ast.fn_expr,
                lhs,
                rhs,
            ),
        });
    }

    return if (lint_problems.items.len > 0)
        try zlinter.results.LintResult.init(doc.file_id, lint_problems.items)
    else
        null;
}

/// Builds an autofix rewriting `expect(lhs == rhs)` to `expectEqual(lhs, rhs)`,
/// or returns `null` when a comment lies inside the rewritten span.
fn buildFix(
    session_arena: std.mem.Allocator,
    tree: Ast,
    call_node: Ast.Node.Index,
    fn_expr: Ast.Node.Index,
    lhs: Ast.Node.Index,
    rhs: Ast.Node.Index,
) !?zlinter.results.LintProblemFix {
    if (tree.nodeTag(fn_expr) != .field_access) return null;
    _, const field_tok = tree.nodeData(fn_expr).node_and_token;

    const start_byte = tree.tokenStart(field_tok);
    const last_tok = tree.lastToken(call_node);
    const end_byte = tree.tokenStart(last_tok) + tree.tokenSlice(last_tok).len;
    if (end_byte <= start_byte) return null;
    if (std.mem.find(u8, tree.source[start_byte..end_byte], "//") != null) return null;

    const lhs_start = tree.tokenStart(tree.firstToken(lhs));
    const lhs_last = tree.lastToken(lhs);
    const lhs_end = tree.tokenStart(lhs_last) + tree.tokenSlice(lhs_last).len;
    const rhs_start = tree.tokenStart(tree.firstToken(rhs));
    const rhs_last = tree.lastToken(rhs);
    const rhs_end = tree.tokenStart(rhs_last) + tree.tokenSlice(rhs_last).len;

    return .{
        .start = start_byte,
        .end = end_byte,
        .text = try std.fmt.allocPrint(
            session_arena,
            "expectEqual({s}, {s})",
            .{ tree.source[lhs_start..lhs_end], tree.source[rhs_start..rhs_end] },
        ),
    };
}

/// Returns true when `fn_expr` is `expect` on `std.testing` or a `testing` alias bound to `std.testing`.
fn isTestingExpect(tree: Ast, fn_expr: Ast.Node.Index) bool {
    if (tree.nodeTag(fn_expr) != .field_access) return false;
    const base, const field_tok = tree.nodeData(fn_expr).node_and_token;
    if (!std.mem.eql(u8, tree.tokenSlice(field_tok), "expect")) return false;

    return switch (tree.nodeTag(base)) {
        .identifier => std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(base)), "testing") and hasStdTestingBinding(tree, "testing"),
        .field_access => blk: {
            const root_node, const sub_tok = tree.nodeData(base).node_and_token;
            break :blk tree.nodeTag(root_node) == .identifier and std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(root_node)), "std") and std.mem.eql(u8, tree.tokenSlice(sub_tok), "testing") and hasStdImportBinding(tree, "std");
        },
        else => false,
    };
}

/// Returns true when `tree` declares `const <name> = @import("std");` at root scope.
fn hasStdImportBinding(tree: Ast, name: []const u8) bool {
    for (tree.rootDecls()) |decl| {
        const var_decl = tree.fullVarDecl(decl) orelse continue;
        if (tree.tokenTag(var_decl.ast.mut_token) != .keyword_const) continue;
        if (!std.mem.eql(u8, tree.tokenSlice(var_decl.ast.mut_token + 1), name)) continue;
        const init_node = var_decl.ast.init_node.unwrap() orelse continue;
        if (isStdImportNode(tree, init_node)) return true;
    }
    return false;
}

/// Returns true when `tree` declares `const <name> = std.testing;` or `@import("std").testing` at root scope.
fn hasStdTestingBinding(tree: Ast, name: []const u8) bool {
    for (tree.rootDecls()) |decl| {
        const var_decl = tree.fullVarDecl(decl) orelse continue;
        if (tree.tokenTag(var_decl.ast.mut_token) != .keyword_const) continue;
        if (!std.mem.eql(u8, tree.tokenSlice(var_decl.ast.mut_token + 1), name)) continue;
        const init_node = var_decl.ast.init_node.unwrap() orelse continue;
        if (tree.nodeTag(init_node) != .field_access) continue;
        const base, const field_tok = tree.nodeData(init_node).node_and_token;
        if (!std.mem.eql(u8, tree.tokenSlice(field_tok), "testing")) continue;
        if (isStdImportNode(tree, base)) return true;
        if (tree.nodeTag(base) == .identifier and std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(base)), "std") and hasStdImportBinding(tree, "std")) {
            return true;
        }
    }
    return false;
}

/// Returns true when `node` is `@import("std")`.
fn isStdImportNode(tree: Ast, node: Ast.Node.Index) bool {
    var call_buf: [1]Ast.Node.Index = undefined;
    const call = tree.fullCall(&call_buf, node) orelse return false;
    if (tree.nodeTag(call.ast.fn_expr) != .builtin_call_two and tree.nodeTag(call.ast.fn_expr) != .builtin_call_two_comma and tree.nodeTag(node) != .builtin_call_two and tree.nodeTag(node) != .builtin_call_two_comma) {
        return false;
    }
    if (!std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(node)), "@import")) return false;
    if (call.ast.params.len != 1) return false;
    const arg = call.ast.params[0];
    return tree.nodeTag(arg) == .string_literal and std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(arg)), "\"std\"");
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
    return tree.nodeTag(unwrapped) == .identifier and std.mem.eql(u8, tree.tokenSlice(tree.nodeMainToken(unwrapped)), "null");
}

/// Returns true when `node` accesses a `.ptr` field.
fn isPtrField(tree: Ast, node: Ast.Node.Index) bool {
    const unwrapped = unwrapParens(tree, node);
    if (tree.nodeTag(unwrapped) != .field_access) return false;
    _, const field_tok = tree.nodeData(unwrapped).node_and_token;
    return std.mem.eql(u8, tree.tokenSlice(field_tok), "ptr");
}
