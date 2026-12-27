//! Flags tuple struct types (`struct { T1, T2 }`) in favor of structs with named fields.

const std = @import("std");
const zlinter = @import("zlinter");
const Ast = std.zig.Ast;

/// Config for `df.no_tuple_types` rule.
pub const Config = struct {
    /// Severity (`off`, `warning`, `error`).
    severity: zlinter.rules.LintProblemSeverity = .warning,
};

/// Builds and returns the `df.no_tuple_types` rule.
pub fn buildRule(options: zlinter.rules.RuleOptions) zlinter.rules.LintRule {
    _ = options;

    return zlinter.rules.LintRule{
        .rule_id = "df.no_tuple_types",
        .run = &run,
    };
}

/// Runs the `df.no_tuple_types` rule on a single document.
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
    var container_buf: [2]Ast.Node.Index = undefined;
    var it = try doc.nodeLineageIterator(.root, rule_arena);
    while (try it.next()) |tuple| {
        const node, _ = tuple;
        const container = tree.fullContainerDecl(&container_buf, node) orelse continue;
        if (tree.tokenTag(container.ast.main_token) != .keyword_struct) continue;
        if (!isTupleStruct(tree, container.ast.members)) continue;

        try lint_problems.append(session_arena, .{
            .rule_id = rule.rule_id,
            .severity = config.severity,
            .start = .startOfNode(tree, node),
            .end = .endOfNode(tree, node),
            .message = try session_arena.dupe(
                u8,
                "Prefer a struct with descriptive field names over a tuple type",
            ),
        });
    }

    return if (lint_problems.items.len > 0)
        try zlinter.results.LintResult.init(doc.file_id, lint_problems.items)
    else
        null;
}

/// Returns true when a `struct` declaration defines two or more tuple-like fields.
fn isTupleStruct(tree: Ast, members: []const Ast.Node.Index) bool {
    var tuple_field_count: usize = 0;
    for (members) |member| {
        if (tree.fullContainerField(member)) |field| {
            if (!field.ast.tuple_like) return false;
            tuple_field_count += 1;
        }
    }
    return tuple_field_count >= 2;
}
