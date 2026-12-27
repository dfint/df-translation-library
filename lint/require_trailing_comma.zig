//! Enforces trailing commas when a function declaration, call, or struct exceeds
//! the configured inline item limit (`max_inline_items`).

const std = @import("std");
const zlinter = @import("zlinter");
const Ast = std.zig.Ast;

/// Config for `df.require_trailing_comma` rule.
pub const Config = struct {
    /// Severity (`off`, `warning`, `error`).
    severity: zlinter.rules.LintProblemSeverity = .warning,

    /// Maximum parameters, arguments, or struct fields allowed without a trailing comma.
    max_inline_items: usize = 4,
};

/// Builds and returns the `df.require_trailing_comma` rule.
pub fn buildRule(options: zlinter.rules.RuleOptions) zlinter.rules.LintRule {
    _ = options;

    return zlinter.rules.LintRule{
        .rule_id = "df.require_trailing_comma",
        .run = &run,
    };
}

/// Runs the `df.require_trailing_comma` rule on a single document.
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
    var call_buf: [1]Ast.Node.Index = undefined;
    var container_buf: [2]Ast.Node.Index = undefined;

    var it = try doc.nodeLineageIterator(.root, rule_arena);
    while (try it.next()) |tuple| {
        const node, _ = tuple;

        if (tree.fullFnProto(&fn_buf, node)) |fn_proto| {
            if (fn_proto.ast.params.len > config.max_inline_items) {
                const last_param = fn_proto.ast.params[fn_proto.ast.params.len - 1];
                if (!hasTrailingComma(tree, last_param)) {
                    try appendProblem(
                        session_arena,
                        &lint_problems,
                        rule.rule_id,
                        config.severity,
                        tree,
                        last_param,
                        try session_arena.print(
                            "Function declaration with >{d} parameters must have a trailing comma",
                            .{config.max_inline_items},
                        ),
                    );
                }
            }
            continue;
        }

        if (tree.fullCall(&call_buf, node)) |call| {
            if (call.ast.params.len > config.max_inline_items) {
                const last_arg = call.ast.params[call.ast.params.len - 1];
                if (!hasTrailingComma(tree, last_arg)) {
                    try appendProblem(
                        session_arena,
                        &lint_problems,
                        rule.rule_id,
                        config.severity,
                        tree,
                        last_arg,
                        try session_arena.print(
                            "Function call with >{d} arguments must have a trailing comma",
                            .{config.max_inline_items},
                        ),
                    );
                }
            }
            continue;
        }

        if (tree.fullContainerDecl(&container_buf, node)) |container| {
            if (tree.tokenTag(container.ast.main_token) != .keyword_struct) continue;
            const fields = countStructFields(tree, container.ast.members);
            if (fields.count > config.max_inline_items) {
                const last_field = fields.last_field.?;
                if (!hasTrailingComma(tree, last_field)) {
                    try appendProblem(
                        session_arena,
                        &lint_problems,
                        rule.rule_id,
                        config.severity,
                        tree,
                        last_field,
                        try session_arena.print(
                            "Struct with >{d} fields must have a trailing comma",
                            .{config.max_inline_items},
                        ),
                    );
                }
            }
        }
    }

    return if (lint_problems.items.len > 0)
        try zlinter.results.LintResult.init(doc.file_id, lint_problems.items)
    else
        null;
}

/// Returns true when the token immediately following `node` is a comma.
fn hasTrailingComma(tree: Ast, node: Ast.Node.Index) bool {
    const next_tok = tree.lastToken(node) + 1;
    return next_tok < tree.tokens.len and tree.tokenTag(next_tok) == .comma;
}

/// Counts container field members in a `struct` and returns the last field node if any.
fn countStructFields(
    tree: Ast,
    members: []const Ast.Node.Index,
) struct { count: usize, last_field: ?Ast.Node.Index } {
    var count: usize = 0;
    var last_field: ?Ast.Node.Index = null;
    for (members) |member| {
        switch (tree.nodeTag(member)) {
            .container_field_init,
            .container_field_align,
            .container_field,
            => {
                count += 1;
                last_field = member;
            },
            else => {},
        }
    }
    return .{ .count = count, .last_field = last_field };
}

/// Appends a lint problem anchored at `node` with an autofix inserting a trailing comma.
fn appendProblem(
    session_arena: std.mem.Allocator,
    lint_problems: *std.ArrayList(zlinter.results.LintProblem),
    rule_id: []const u8,
    severity: zlinter.rules.LintProblemSeverity,
    tree: Ast,
    node: Ast.Node.Index,
    message: []const u8,
) !void {
    const last_tok = tree.lastToken(node);
    const end_byte = tree.tokenStart(last_tok) + tree.tokenSlice(last_tok).len;
    const fix: ?zlinter.results.LintProblemFix = if (tree.tokenTag(last_tok) == .multiline_string_literal_line)
        null
    else
        .{
            .start = end_byte,
            .end = end_byte,
            .text = try session_arena.dupe(u8, ","),
        };
    try lint_problems.append(session_arena, .{
        .rule_id = rule_id,
        .severity = severity,
        .start = .startOfNode(tree, node),
        .end = .endOfNode(tree, node),
        .message = message,
        .fix = fix,
    });
}
