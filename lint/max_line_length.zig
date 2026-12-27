//! Enforces a maximum line length (120 characters by default) in Zig source files.

const std = @import("std");
const zlinter = @import("zlinter");

/// Config for `df.max_line_length` rule.
pub const Config = struct {
    /// Severity (`off`, `warning`, `error`).
    severity: zlinter.rules.LintProblemSeverity = .warning,

    /// Maximum allowed line length in characters.
    max: usize = 120,
};

/// Builds and returns the `df.max_line_length` rule.
pub fn buildRule(options: zlinter.rules.RuleOptions) zlinter.rules.LintRule {
    _ = options;

    return zlinter.rules.LintRule{
        .rule_id = "df.max_line_length",
        .run = &run,
    };
}

/// Runs the `df.max_line_length` rule on a single document.
fn run(
    rule: zlinter.rules.LintRule,
    session: *zlinter.session.LintSession,
    doc: *const zlinter.session.LintDocument,
    options: zlinter.rules.RunOptions,
) zlinter.rules.RunError!?zlinter.results.LintResult {
    const config = options.getConfig(Config);
    if (config.severity == .off) return null;

    const session_arena = session.runtime.sessionArena();
    var lint_problems = std.ArrayList(zlinter.results.LintProblem).empty;
    errdefer lint_problems.deinit(session_arena);

    const source = doc.tree(session).source;
    var offset: usize = 0;
    while (offset <= source.len) {
        const line_end = std.mem.findScalarPos(u8, source, offset, '\n') orelse source.len;
        const raw_line = source[offset..line_end];
        const line = if (raw_line.len > 0 and raw_line[raw_line.len - 1] == '\r')
            raw_line[0 .. raw_line.len - 1]
        else
            raw_line;

        const char_count = std.unicode.utf8CountCodepoints(line) catch line.len;
        if (char_count > config.max) {
            const start_col = utf8ByteOffsetAfterCodepoints(line, config.max);
            try lint_problems.append(session_arena, .{
                .rule_id = rule.rule_id,
                .severity = config.severity,
                .start = .{ .byte_offset = offset + start_col },
                .end = .{ .byte_offset = offset + line.len },
                .message = try session_arena.print(
                    "Line exceeds {d} characters ({d})",
                    .{ config.max, char_count },
                ),
            });
        }

        if (line_end == source.len) break;
        offset = line_end + 1;
    }

    return if (lint_problems.items.len > 0)
        try zlinter.results.LintResult.init(doc.file_id, lint_problems.items)
    else
        null;
}

/// Returns the byte offset immediately after `max_codepoints` UTF-8 code points in `line`.
fn utf8ByteOffsetAfterCodepoints(line: []const u8, max_codepoints: usize) usize {
    if (max_codepoints == 0) return 0;
    const view = std.unicode.Utf8View.init(line) catch return @min(max_codepoints, line.len);
    var it = view.iterator();
    var count: usize = 0;
    while (it.nextCodepointSlice()) |_| {
        count += 1;
        if (count == max_codepoints) return it.i;
    }
    return line.len;
}
