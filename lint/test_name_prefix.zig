//! Enforces that named `test` blocks are prefixed with `<module_name>: `.

const std = @import("std");
const zlinter = @import("zlinter");
const Ast = std.zig.Ast;

/// Config for `df.test_name_prefix` rule.
pub const Config = struct {
    /// Severity (`off`, `warning`, `error`).
    severity: zlinter.rules.LintProblemSeverity = .warning,
};

/// Builds and returns the `df.test_name_prefix` rule.
pub fn buildRule(options: zlinter.rules.RuleOptions) zlinter.rules.LintRule {
    _ = options;

    return zlinter.rules.LintRule{
        .rule_id = "df.test_name_prefix",
        .run = &run,
    };
}

/// Runs the `df.test_name_prefix` rule on a single document.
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

    const module_name = std.Io.Dir.path.stem(doc.absPath(session));
    const tree = doc.tree(session);
    var it = try doc.nodeLineageIterator(.root, rule_arena);
    while (try it.next()) |tuple| {
        const node, _ = tuple;
        if (tree.nodeTag(node) != .test_decl) continue;

        const opt_name, _ = tree.nodeData(node).opt_token_and_node;
        const name_tok = opt_name.unwrap() orelse continue;
        if (tree.tokenTag(name_tok) != .string_literal) continue;

        const raw_name = tree.tokenSlice(name_tok);
        if (raw_name.len < 2) continue;
        const decoded_name = std.zig.string_literal.parseAlloc(rule_arena, raw_name) catch continue;
        if (hasModulePrefix(decoded_name, module_name)) continue;

        try lint_problems.append(session_arena, .{
            .rule_id = rule.rule_id,
            .severity = config.severity,
            .start = .startOfToken(tree, name_tok),
            .end = .endOfToken(tree, name_tok),
            .message = try session_arena.print("Test name must start with \"{s}: \"", .{module_name}),
            .fix = try buildFix(
                session_arena,
                tree,
                name_tok,
                raw_name[1 .. raw_name.len - 1],
                module_name,
            ),
        });
    }

    return if (lint_problems.items.len > 0)
        try zlinter.results.LintResult.init(doc.file_id, lint_problems.items)
    else
        null;
}

/// Builds an autofix inserting or replacing the `<module_name>: ` prefix in a test name.
fn buildFix(
    session_arena: std.mem.Allocator,
    tree: Ast,
    name_tok: Ast.TokenIndex,
    test_name: []const u8,
    module_name: []const u8,
) !zlinter.results.LintProblemFix {
    const content_start = tree.tokenStart(name_tok) + 1;
    var replace_len: usize = 0;
    if (std.mem.find(u8, test_name, ": ")) |colon_pos| {
        if (std.mem.findScalar(u8, test_name[0..colon_pos], ' ') == null) {
            replace_len = colon_pos + 2;
        }
    }

    var escaped = std.ArrayList(u8).empty;
    errdefer escaped.deinit(session_arena);
    for (module_name) |ch| {
        switch (ch) {
            '\\' => try escaped.appendSlice(session_arena, "\\\\"),
            '"' => try escaped.appendSlice(session_arena, "\\\""),
            '\n' => try escaped.appendSlice(session_arena, "\\n"),
            '\r' => try escaped.appendSlice(session_arena, "\\r"),
            '\t' => try escaped.appendSlice(session_arena, "\\t"),
            else => try escaped.append(session_arena, ch),
        }
    }
    try escaped.appendSlice(session_arena, ": ");

    return .{
        .start = content_start,
        .end = content_start + replace_len,
        .text = try escaped.toOwnedSlice(session_arena),
    };
}

/// Returns true when `test_name` begins with `<module_name>: `.
fn hasModulePrefix(test_name: []const u8, module_name: []const u8) bool {
    if (!std.mem.startsWith(u8, test_name, module_name)) return false;
    return std.mem.startsWith(u8, test_name[module_name.len..], ": ");
}
