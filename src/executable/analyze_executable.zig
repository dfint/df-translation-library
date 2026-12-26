const std = @import("std");
const Dictionary = @import("../dictionary/Dictionary.zig");
const load_csv_dictionary = @import("../dictionary/load_csv_dictionary.zig");
const branch_index = @import("common/branch_index.zig");
const intersections = @import("common/trace_intersections.zig");
const elf = @import("elf/elf.zig");
const patch = @import("patch_executable.zig");
const planning = @import("patch_planning.zig");
const pe = @import("pe/pe.zig");
const tracer = @import("x86/x86_trace.zig");
const padding_patch = patch.padding_patch;
const Section = @import("common/executable_layout.zig").Section;
const relocation = @import("common/relocation_patch.zig");
const x86 = @import("x86/x86_constants.zig");
const decoder = @import("x86/x86_decoder.zig");
const encoder = @import("x86/x86_encoder.zig");
const stack = @import("x86/x86_stack_values.zig");

const Status = enum {
    patchable,
    patchable_with_padding,
    no_translation,
    unaligned,
    ambiguous,
    too_long,
    length_analysis_required,
    immediate_patch_not_supported,
    pointer_table,
    protected_interior,
    protected_lua,
    protected_comparison,
    relocated,
};

const Input = struct {
    executable: []const u8,
    section: Section,
    data: []const u8,
    refs: []const padding_patch.Reference,
    is_elf: bool,
};
const Literal = struct {
    text: []const u8,
    offset: usize,
    address: u64,
    references: []const padding_patch.Reference,
};

const LiteralIterator = struct {
    input: Input,
    strings: std.mem.SplitIterator(u8, .scalar),
    offset: usize = 0,
    ref_index: usize = 0,

    /// Starts an ordered scan of null-terminated literals and their references.
    fn init(input: Input) LiteralIterator {
        return .{ .input = input, .strings = std.mem.splitScalar(u8, input.data, 0) };
    }

    /// Returns the next complete literal with its file-relative offset and references.
    fn next(self: *LiteralIterator) ?Literal {
        const text = self.strings.next() orelse return null;
        if (text.len == self.input.data.len - self.offset) return null;
        const offset = self.offset;
        self.offset += text.len + 1;
        const address = self.input.section.address + offset;
        return .{
            .text = text,
            .offset = offset,
            .address = address,
            .references = padding_patch.referencesFor(self.input.refs, &self.ref_index, address, text.len),
        };
    }
};

const LiteralContext = struct {
    c_string_imports: patch.CStringImports,
    dictionary: *const Dictionary,
    entries: *const planning.Entries,
    shared: *const std.AutoHashMap(u64, void),
    trace_index: *const intersections.Index,
    skip_untranslated: bool,
    elf_plan: ?*const relocation.Plan,
    branches: []const branch_index.DirectBranch,
    redirects: *const std.AutoHashMap(u64, void),
    allocated_originals: *const std.AutoHashMap(u64, []const u8),
};
const Totals = struct {
    statuses: std.EnumArray(Status, usize) = .initFill(0),
    shared_literals: usize = 0,
    padding_candidates: usize = 0,
    blocked_padding: usize = 0,
    interior_strings: usize = 0,
    shorter_c_strings: usize = 0,
    assembled_string_candidates: usize = 0,
    dictionary_entries_found_by_assembly: usize = 0,
};

/// Emits an analysis report as newline-delimited JSON without changing the input.
pub fn analyzeExecutable(
    allocator: std.mem.Allocator,
    executable: []const u8,
    csv: []const u8,
    skip_untranslated: bool,
    writer: *std.Io.Writer,
) !void {
    var dictionary = try load_csv_dictionary.loadFromBytes(allocator, csv, .context_free);
    defer dictionary.deinit();

    const is_elf = std.mem.startsWith(u8, executable, std.elf.MAGIC);
    const section = if (is_elf) try elf.stringSection(executable) else try pe.stringSection(executable);
    _ = std.math.add(u64, section.address, section.size) catch return error.InvalidExecutable;

    var analysis_data: planning.AnalysisData = .{};
    defer analysis_data.deinit(allocator);
    var prepared = try planning.PreparedPlan.initWithAnalysis(
        allocator,
        executable,
        section,
        &dictionary,
        true,
        null,
        null,
        &analysis_data,
    );
    defer prepared.deinit();

    try writeReport(
        allocator,
        executable,
        section,
        &dictionary,
        &prepared,
        &analysis_data,
        skip_untranslated,
        writer,
    );
}

/// Emits an analysis report from an already-computed `PreparedPlan` and its retained `AnalysisData`.
pub fn writeReport(
    allocator: std.mem.Allocator,
    executable: []const u8,
    section: Section,
    dictionary: *const Dictionary,
    prepared: *const planning.PreparedPlan,
    analysis_data: *planning.AnalysisData,
    skip_untranslated: bool,
    writer: *std.Io.Writer,
) !void {
    const is_elf = std.mem.startsWith(u8, executable, std.elf.MAGIC);
    const data = executable[section.offset..][0..section.size];
    _ = std.math.add(u64, section.address, section.size) catch return error.InvalidExecutable;

    const immediate_matches = if (is_elf) try elf.findImmediateStrings(allocator, executable) else &.{};
    defer if (is_elf) allocator.free(immediate_matches);
    const initial_spans_len = analysis_data.trace_index.spans.items.len;
    const initial_max_span = analysis_data.trace_index.max_span_length;
    defer {
        if (immediate_matches.len != 0) {
            const matches_start = @intFromPtr(immediate_matches.ptr);
            const matches_end = @intFromPtr(immediate_matches.ptr + immediate_matches.len);
            for (analysis_data.trace_index.spans.items) |*span| {
                if (span.owner.text.len == 0) continue;
                const text_addr = @intFromPtr(span.owner.text.ptr);
                if (text_addr >= matches_start and text_addr < matches_end) {
                    span.owner.text = &.{};
                }
            }
        }
        analysis_data.trace_index.spans.shrinkRetainingCapacity(
            @min(initial_spans_len, analysis_data.trace_index.spans.items.len),
        );
        analysis_data.trace_index.max_span_length = initial_max_span;
    }
    const input: Input = .{
        .executable = executable,
        .section = section,
        .data = data,
        .refs = analysis_data.refs,
        .is_elf = is_elf,
    };
    try collectImmediateTraces(allocator, executable, is_elf, immediate_matches, &analysis_data.trace_index);

    try emit(writer, .{
        .kind = "header",
        .format = if (is_elf) "ELF64" else "PE32+",
        .address_kind = if (is_elf) "va" else "rva",
        .section_file_offset = section.offset,
        .section_address = section.address,
        .alignment = section.literal_alignment,
    });

    var seen = std.StringHashMap(void).init(allocator);
    defer seen.deinit();
    for (prepared.edits.append_edits) |*edit| {
        try seen.put(edit.original[0..edit.original_len], {});
        try emit(writer, .{
            .kind = "pe_append_copy",
            .text = edit.original[0..edit.original_len],
            .address = edit.address,
            .file_offset = edit.offset,
            .span = edit.span,
            .strategy = if (edit.needsStub()) "stub" else if (edit.payload != null) "inline_load" else "inline_stores",
        });
    }

    var shared = std.AutoHashMap(u64, void).init(allocator);
    defer shared.deinit();
    const overlap_count = try reportIntersections(
        allocator,
        writer,
        dictionary,
        &analysis_data.trace_index,
        &shared,
        skip_untranslated,
    );
    var redirects = std.AutoHashMap(u64, void).init(allocator);
    defer redirects.deinit();
    const relocation_plan = &prepared.relocation_plan;
    for (relocation_plan.replacements.items) |replacement| {
        for (replacement.edits) |edit| try redirects.put(edit.reference.source, {});
    }
    for (relocation_plan.mutation_copies.items) |copy| {
        try redirects.put(copy.candidate.ref.source, {});
    }
    var allocated_originals = std.AutoHashMap(u64, []const u8).init(allocator);
    defer allocated_originals.deinit();
    for (relocation_plan.allocated_copies.items) |copy| {
        if (copy.candidate.load_file_offset != 0) {
            if (try elf.codeSectionAt(executable, copy.candidate.address)) |code_sec| {
                if (copy.candidate.load_file_offset >= code_sec.offset and
                    copy.candidate.load_file_offset - code_sec.offset < code_sec.size)
                {
                    const source_addr = code_sec.address + (copy.candidate.load_file_offset - code_sec.offset);
                    try redirects.put(source_addr, {});
                    if (copy.candidate.rep_copy or
                        (copy.candidate.inline_paragraph == null and copy.candidate.inline_object == null))
                    {
                        if (decoder.decode(executable[copy.candidate.load_file_offset..], source_addr)) |step| {
                            if (step.rip_relative_address) |target| {
                                try allocated_originals.put(target, copy.candidate.original);
                            }
                        } else |_| {}
                    }
                }
            }
        }
    }
    for (relocation_plan.pe_heap_copies.items) |copy| {
        try recordRedirectedSpan(
            input.executable,
            copy.candidate.file_offset,
            copy.candidate.address,
            copy.candidate.span,
            &redirects,
        );
    }
    for (relocation_plan.pe_inline_copies.items) |copy| {
        try recordRedirectedSpan(
            input.executable,
            copy.candidate.file_offset,
            copy.candidate.address,
            copy.candidate.span,
            &redirects,
        );
    }
    for (relocation_plan.pe_menu_copies.items) |copy| {
        try recordRedirectedSpan(
            input.executable,
            copy.candidate.file_offset,
            copy.candidate.address,
            copy.candidate.span,
            &redirects,
        );
    }
    for (relocation_plan.switch_arms.items) |arm| try redirects.put(arm.candidate.ref.source, {});
    for (relocation_plan.pe_pair_stubs.items) |pair| {
        switch (pair.selection) {
            .branch => |candidate| {
                try redirects.put(candidate.first.source, {});
                try redirects.put(candidate.second.source, {});
            },
            .cmov => |candidate| {
                try redirects.put(candidate.first.source, {});
                try redirects.put(candidate.alternate_source, {});
            },
        }
    }
    var totals: Totals = .{};
    try reportLiterals(
        allocator,
        writer,
        input,
        .{
            .dictionary = dictionary,
            .entries = &prepared.entries,
            .shared = &shared,
            .trace_index = &analysis_data.trace_index,
            .c_string_imports = analysis_data.imports,
            .skip_untranslated = skip_untranslated,
            .elf_plan = if (is_elf) &prepared.relocation_plan else null,
            .branches = prepared.relocation_plan.branches,
            .redirects = &redirects,
            .allocated_originals = &allocated_originals,
        },
        &seen,
        &totals,
    );
    try reportImmediateStrings(
        allocator,
        writer,
        input.executable,
        dictionary,
        immediate_matches,
        &shared,
        skip_untranslated,
        &seen,
        &totals,
    );
    if (is_elf) try reportAssembledStrings(
        allocator,
        writer,
        executable,
        dictionary,
        &seen,
        &totals,
        relocation_plan,
    );
    const missing_count = try reportMissingEntries(writer, dictionary, &seen);
    try reportSummary(
        writer,
        totals,
        missing_count,
        overlap_count,
        prepared.stats(),
    );
}

/// Adds immediate stack-string instruction ranges before intersection reporting.
fn collectImmediateTraces(
    allocator: std.mem.Allocator,
    executable: []const u8,
    is_elf: bool,
    immediate_matches: []const elf.ImmediateString,
    trace_index: *intersections.Index,
) !void {
    if (!is_elf or immediate_matches.len == 0) return;
    var texts_by_address = std.AutoHashMap(u64, []const u8).init(allocator);
    defer texts_by_address.deinit();
    for (immediate_matches) |*match| {
        try texts_by_address.put(match.code_address, match.textSlice());
    }
    var covered = std.AutoHashMap(u64, void).init(allocator);
    defer covered.deinit();
    for (trace_index.spans.items) |*span| {
        if (texts_by_address.get(span.owner.address)) |text| {
            if (span.owner.text.len == 0) span.owner.text = text;
            try covered.put(span.owner.address, {});
        }
    }
    const code_section: intersections.CodeSectionLookup = &elf.codeSectionAt;
    for (immediate_matches) |*match| {
        if (covered.contains(match.code_address)) continue;
        try trace_index.collectMapped(
            allocator,
            executable,
            match.code_address,
            code_section,
            .{ .address = match.code_address, .text = match.textSlice() },
        );
    }
}

/// Reports shared instruction ranges and indexes all participating strings.
fn reportIntersections(
    allocator: std.mem.Allocator,
    writer: *std.Io.Writer,
    dictionary: *const Dictionary,
    trace_index: *intersections.Index,
    shared: *std.AutoHashMap(u64, void),
    skip_untranslated: bool,
) !usize {
    var overlapping = try trace_index.intersections(allocator);
    defer overlapping.deinit();
    var overlap_count: usize = 0;
    while (try overlapping.next()) |overlap| {
        var has_translation = false;
        for (overlap.owners) |owner| {
            try shared.put(owner.address, {});
            if (skip_untranslated and !has_translation)
                has_translation = (try dictionary.get(.{ .original_string = owner.text })) != null;
        }
        if (skip_untranslated and !has_translation) continue;
        overlap_count += 1;
        try emit(writer, .{
            .kind = "trace_intersection",
            .start = overlap.start,
            .end_exclusive = overlap.end_exclusive,
            .strings = overlap.owners,
        });
    }
    return overlap_count;
}

const ReferenceDecision = enum {
    redirected,
    literal_patched_in_place,
    ambiguous_literal,
    pointer_table,
    unsupported_reference,
    shared_pointer_instruction,
    overlapping_pointer_instruction,
    alternate_pointer_entry,
    alternate_length_entry,
    shared_length_operand,
    relocation_layout_unavailable,
    no_verified_relocation,
};

/// Returns decisions shared by both formats before checking format-specific blockers.
fn plannedReferenceDecision(
    context: LiteralContext,
    literal: Literal,
    ref: padding_patch.Reference,
) ?ReferenceDecision {
    if (context.redirects.contains(ref.source)) return .redirected;
    if (ref.target == literal.address) {
        if (context.entries.get(literal.text)) |entry| {
            if (entry.offset != literal.offset) return null;
            switch (entry.decision(literal.text.len)) {
                .ambiguous => return .ambiguous_literal,
                .pointer_table => return .pointer_table,
                .resized, .in_place => return .literal_patched_in_place,
                else => {},
            }
        }
    }
    return null;
}

/// Marks RIP-relative instructions inside a replaced PE copy span as redirected for analysis reporting.
fn recordRedirectedSpan(
    executable: []const u8,
    file_offset: usize,
    address: u64,
    span: usize,
    redirects: *std.AutoHashMap(u64, void),
) !void {
    if (file_offset >= executable.len) return;
    const code = executable[file_offset..@min(executable.len, file_offset + span)];
    var cursor: usize = 0;
    while (cursor < code.len) {
        const step = decoder.decode(code[cursor..], address + cursor) catch break;
        if (step.rip_relative_address != null) try redirects.put(address + cursor, {});
        cursor += step.length;
    }
}

/// Reports planned redirects first, then checks independently identifiable ELF blockers.
fn elfReferenceDecision(
    executable: []const u8,
    context: LiteralContext,
    literal: Literal,
    ref: padding_patch.Reference,
    target_text: []const u8,
    translation_length: usize,
) !ReferenceDecision {
    if (plannedReferenceDecision(context, literal, ref)) |decision| return decision;
    if (ref.pointer_table) return .pointer_table;
    const width = x86.RIP_LEA_SIZE;
    if (ref.kind != .rip_relative or ref.instruction_length != width or ref.code_remaining < width or
        !decoder.isRipLea(executable[ref.file_offset..][0..width])) return .unsupported_reference;
    const plan = context.elf_plan.?;
    const shared_pointer = context.trace_index.touchesOtherOwner(ref.source, width, literal.address);
    if (shared_pointer) {
        switch (plan.sharedElfPointerBoundary(ref, context.trace_index)) {
            .valid => {},
            .overlapping_instruction => return .overlapping_pointer_instruction,
            .alternate_entry => return .alternate_pointer_entry,
        }
    }

    if (plan.elf_payload) |payload| {
        const base = payload.data_only orelse return .relocation_layout_unavailable;
        if (encoder.ripLeaDisplacement(ref.source, base) == null) return .relocation_layout_unavailable;
    }
    if (try padding_patch.elfReplaceLengthOperand(executable, ref, target_text.len, &.{})) |operand| {
        if (try padding_patch.elfReplaceLengthOperand(executable, ref, target_text.len, plan.branches) == null)
            return .alternate_length_entry;
        if (translation_length != target_text.len and
            context.trace_index.touchesOtherOwner(operand.address, @sizeOf(u32), literal.address))
            return .shared_length_operand;
    }
    if (shared_pointer and try plan.sharedElfPointerLengths(
        executable,
        ref,
        context.trace_index,
        literal.address,
        target_text.len,
        translation_length,
        true,
    ) == null) return .shared_pointer_instruction;
    return .no_verified_relocation;
}

/// Reports the plan outcome or the existing structural diagnosis for a PE reference.
fn peReferenceDecision(
    executable: []const u8,
    context: LiteralContext,
    literal: Literal,
    ref: padding_patch.Reference,
) ![]const u8 {
    if (plannedReferenceDecision(context, literal, ref)) |decision| return @tagName(decision);
    const suffix_offset: usize = @intCast(ref.target - literal.address);
    const assessment = try patch.assessPeTarget(
        executable,
        ref,
        context.trace_index,
        literal.address,
        ref.target,
        literal.text.len - suffix_offset,
        context.branches,
    );
    return if (assessment == .supported) "no_verified_relocation" else @tagName(assessment);
}

/// Emits records for each literal and its references in file order.
fn reportLiterals(
    allocator: std.mem.Allocator,
    writer: *std.Io.Writer,
    input: Input,
    context: LiteralContext,
    seen: *std.StringHashMap(void),
    totals: *Totals,
) !void {
    var literals = LiteralIterator.init(input);
    while (literals.next()) |literal| {
        const text = literal.text;
        const address = literal.address;

        const translation = try context.dictionary.get(.{ .original_string = text });
        const include_parent = translation != null or (!context.skip_untranslated and isPrintable(text));
        totals.interior_strings += try reportInteriorStrings(
            writer,
            context.dictionary,
            seen,
            literal,
            input.section.offset + literal.offset,
            translation != null,
            include_parent,
        );
        if (include_parent) {
            try reportLiteral(
                writer,
                input,
                context,
                seen,
                totals,
                literal,
                translation,
            );
        }
        for (literal.references) |ref| {
            const target_text = text[@intCast(ref.target - address)..];
            const target_translation = if (ref.target == address)
                translation
            else
                try context.dictionary.get(.{ .original_string = target_text });
            if (!include_parent and target_translation == null) continue;
            try emit(writer, .{
                .kind = "reference",
                .text = text,
                .target_text = target_text,
                .reference_kind = ref.kind,
                .elf_relocation = if (input.is_elf and target_translation != null)
                    @tagName(try elfReferenceDecision(
                        input.executable,
                        context,
                        literal,
                        ref,
                        target_text,
                        target_translation.?.len,
                    ))
                else
                    null,
                .pe_reference_decision = if (!input.is_elf and target_translation != null)
                    try peReferenceDecision(input.executable, context, literal, ref)
                else
                    null,
                .pe_relocation = if (!input.is_elf and translation != null and translation.?.len > text.len)
                    @tagName(try patch.assessPeReference(
                        input.executable,
                        ref,
                        context.trace_index,
                        address,
                        text.len,
                        context.branches,
                    ))
                else
                    null,
                .pointer_table = ref.pointer_table,
                .string_address = address,
                .source_address = ref.source,
                .source_file_offset = ref.file_offset,
                .target_address = ref.target,
                .offset_in_string = ref.target - address,
                .instruction_length = ref.instruction_length,
            });
            if (ref.kind == .rip_relative) {
                try emitTrace(
                    allocator,
                    writer,
                    input.executable[ref.file_offset..][0..ref.code_remaining],
                    ref.source,
                    address,
                    text,
                    target_text,
                );
            }
        }
    }
}

/// Reports each distinct interior target and remembers matching suffix translations.
fn reportInteriorStrings(
    writer: *std.Io.Writer,
    dictionary: *const Dictionary,
    seen: *std.StringHashMap(
        void,
    ),
    literal: Literal,
    file_offset: usize,
    parent_has_translation: bool,
    include_parent: bool,
) !usize {
    const text = literal.text;
    const address = literal.address;
    const references = literal.references;
    var interior_strings: usize = 0;
    var first_in_group: usize = 0;
    while (first_in_group < references.len) {
        const first = references[first_in_group];
        var end_of_group = first_in_group + 1;
        while (end_of_group < references.len and
            references[end_of_group].target == first.target) : (end_of_group += 1)
        {}
        const reference_count = end_of_group - first_in_group;
        first_in_group = end_of_group;
        if (first.target == address) continue;

        const relative: usize = @intCast(first.target - address);
        const suffix = text[relative..];
        const suffix_translation = try dictionary.get(.{ .original_string = suffix });
        if (!include_parent and suffix_translation == null) continue;
        if (suffix_translation != null) try seen.put(suffix, {});
        interior_strings += 1;
        try emit(writer, .{
            .kind = "interior_string",
            .text = suffix,
            .parent_text = text,
            .parent_address = address,
            .target_address = first.target,
            .target_file_offset = file_offset + relative,
            .offset_in_string = relative,
            .original_bytes = suffix.len,
            .translation_bytes = if (suffix_translation) |value| value.len else null,
            .parent_has_translation = parent_has_translation,
            .first_source_address = first.source,
            .reference_count = reference_count,
        });
    }
    return interior_strings;
}

/// Classifies and emits one full literal.
fn reportLiteral(
    writer: *std.Io.Writer,
    input: Input,
    context: LiteralContext,
    seen: *std.StringHashMap(void),
    totals: *Totals,
    literal: Literal,
    translation: ?[]const u8,
) !void {
    const text = literal.text;
    const offset = literal.offset;
    const address = literal.address;
    if (translation != null) try seen.put(text, {});
    const tail = input.data[offset + text.len + 1 ..];
    const padding = std.mem.indexOfNone(u8, tail, &.{0}) orelse tail.len;
    const entry = if (offset % input.section.literal_alignment == 0) context.entries.get(text) else null;
    const status: Status = if (translation == null) .no_translation else if (entry) |planned|
        switch (planned.decision(text.len)) {
            .in_place => .patchable,
            .resized => if (planned.translation.len > text.len) .patchable_with_padding else .patchable,
            .relocated => .relocated,
            .ambiguous => .ambiguous,
            .too_long => if (context.allocated_originals.get(address)) |orig|
                if (std.mem.eql(u8, orig, text)) .relocated else .too_long
            else
                .too_long,
            .pointer_table => .pointer_table,
            .protected_interior => .protected_interior,
            .protected_lua => .protected_lua,
            .protected_comparison => .protected_comparison,
        }
    else
        .unaligned;
    const shared_code = context.shared.contains(address) or if (entry) |e| e.padding_operand_shared else false;
    const padding_candidate = translation != null and translation.?.len > text.len and
        translation.?.len - text.len <= padding;
    const needs_length_analysis = padding_candidate and (status == .too_long or status == .patchable_with_padding);
    if (needs_length_analysis) totals.padding_candidates += 1;
    if (shared_code) totals.shared_literals += 1;
    if (shared_code and padding_candidate and status == .too_long) totals.blocked_padding += 1;
    const shorter_c_string = status == .patchable and translation.?.len < text.len and try patch.canShortenCString(
        input.executable,
        input.refs,
        address,
        text.len,
        context.c_string_imports,
    );
    if (shorter_c_string) totals.shorter_c_strings += 1;
    totals.statuses.getPtr(status).* += 1;
    try emit(writer, .{
        .kind = "literal",
        .text = text,
        .status = status,
        .address = address,
        .file_offset = input.section.offset + offset,
        .original_bytes = text.len,
        .translation_bytes = if (translation) |value| value.len else null,
        .zero_padding_bytes = padding,
        .shorter_c_string = shorter_c_string,
        .reference_count = literal.references.len,
        .shared_code = shared_code,
        .length_operand_file_offset = if (entry) |e| e.length_operand else null,
        .status_without_overlap = if (needs_length_analysis)
            Status.length_analysis_required
        else
            status,
    });
}

/// Emits recognized immediate strings and traces their stack values.
fn reportImmediateStrings(
    allocator: std.mem.Allocator,
    writer: *std.Io.Writer,
    executable: []const u8,
    dictionary: *const Dictionary,
    immediate_matches: []const elf.ImmediateString,
    shared: *const std.AutoHashMap(u64, void),
    skip_untranslated: bool,
    seen: *std.StringHashMap(void),
    totals: *Totals,
) !void {
    for (immediate_matches) |*match| {
        const text = match.textSlice();
        const entry = dictionary.entries.getEntry(.{ .original_string = text });
        if (entry == null and skip_untranslated) continue;
        if (entry) |found| try seen.put(found.key_ptr.original_string, {});
        totals.statuses.getPtr(.immediate_patch_not_supported).* += 1;
        try emit(writer, .{
            .kind = "immediate_string",
            .text = text,
            .status = Status.immediate_patch_not_supported,
            .shared_code = shared.contains(match.code_address),
            .translation_bytes = if (entry) |found| found.value_ptr.len else null,
            .code_address = match.code_address,
            .code_file_offset = match.code_file_offset,
            .code_size = match.code_size,
            .fragments = match.fragmentSlice(),
        });
        try emitStackTrace(
            allocator,
            writer,
            executable[match.code_file_offset..][0..match.code_bytes_remaining],
            match.code_address,
            text,
        );
    }
}

/// Reports assembled ELF candidates and counts dictionary keys newly found by this scan.
fn reportAssembledStrings(
    allocator: std.mem.Allocator,
    writer: *std.Io.Writer,
    executable: []const u8,
    dictionary: *const Dictionary,
    seen: *std.StringHashMap(void),
    totals: *Totals,
    plan: *const relocation.Plan,
) !void {
    const matches = try elf.findAssembledStrings(allocator, executable, dictionary);
    defer allocator.free(matches);
    var short_stores = std.AutoHashMap(u64, void).init(allocator);
    defer short_stores.deinit();
    for (plan.allocated_copies.items) |copy| {
        if (copy.candidate.sso_dword_store) |address| try short_stores.put(address, {});
    }
    for (matches) |match| {
        const entry = try seen.getOrPut(match.text);
        if (!entry.found_existing) totals.dictionary_entries_found_by_assembly += 1;
        totals.assembled_string_candidates += 1;
        const status: Status = if (short_stores.contains(match.first_store) and !match.multiple_text_stores)
            .patchable
        else
            .immediate_patch_not_supported;
        totals.statuses.getPtr(status).* += 1;
        try emit(writer, .{
            .kind = "assembled_string",
            .status = status,
            .text = match.text,
            .translation_bytes = match.translation_bytes,
            .first_store = match.first_store,
            .last_store = match.last_store,
            .base_register_slot = match.base_register_slot,
            .displacement = match.displacement,
            .terminated = match.terminated,
            .multiple_text_stores = match.multiple_text_stores,
        });
    }
}

/// Emits dictionary originals absent from the discovered strings.
fn reportMissingEntries(
    writer: *std.Io.Writer,
    dictionary: *const Dictionary,
    seen: *const std.StringHashMap(void),
) !usize {
    var missing: usize = 0;
    var dictionary_entries = dictionary.entries.iterator();
    while (dictionary_entries.next()) |entry| {
        const text = entry.key_ptr.original_string;
        if (seen.contains(text)) continue;
        missing += 1;
        try emit(writer, .{ .kind = "dictionary_entry", .text = text, .status = "not_found" });
    }
    return missing;
}

/// Emits report totals after all detail records.
fn reportSummary(
    writer: *std.Io.Writer,
    totals: Totals,
    missing: usize,
    overlap_count: usize,
    patch_stats: planning.Stats,
) !void {
    try emit(writer, .{
        .kind = "summary",
        .patch_stats = patch_stats,
        .patchable = totals.statuses.get(.patchable),
        .patchable_with_padding = totals.statuses.get(.patchable_with_padding),
        .no_translation = totals.statuses.get(.no_translation),
        .unaligned = totals.statuses.get(.unaligned),
        .ambiguous = totals.statuses.get(.ambiguous),
        .too_long = totals.statuses.get(.too_long),
        .length_analysis_required = totals.padding_candidates,
        .immediate_patch_not_supported = totals.statuses.get(.immediate_patch_not_supported),
        .dictionary_entries_not_found = missing,
        .assembled_string_candidates = totals.assembled_string_candidates,
        .dictionary_entries_found_by_assembly = totals.dictionary_entries_found_by_assembly,
        .shared_code = totals.shared_literals,
        .pointer_table = totals.statuses.get(.pointer_table),
        .relocated = totals.statuses.get(.relocated),
        .protected_interior = totals.statuses.get(.protected_interior),
        .protected_lua = totals.statuses.get(.protected_lua),
        .protected_comparison = totals.statuses.get(.protected_comparison),
        .trace_intersections = overlap_count,
        .interior_strings = totals.interior_strings,
        .shorter_c_strings = totals.shorter_c_strings,
        .padding_candidates_blocked_by_shared_code = totals.blocked_padding,
    });
}

/// Recognizes ASCII text outside the dictionary for the inventory.
fn isPrintable(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |byte| {
        if (byte < ' ' or byte > '~') return false;
    }
    return true;
}

/// Writes a single JSON Lines record.
fn emit(writer: *std.Io.Writer, row: anytype) !void {
    try std.json.Stringify.value(row, .{}, writer);
    try writer.writeByte('\n');
}

/// Traces forward from a reference and marks values equal to the referenced suffix length.
fn emitTrace(
    allocator: std.mem.Allocator,
    writer: *std.Io.Writer,
    code: []const u8,
    source: u64,
    string: u64,
    text: []const u8,
    target_text: []const u8,
) !void {
    const result = tracer.trace(
        allocator,
        code,
        source,
        source,
        intersections.options,
    ) catch |err| switch (err) {
        error.PathLimitExceeded => return emit(writer, .{
            .kind = "trace",
            .text = text,
            .target_text = target_text,
            .source_address = source,
            .string_address = string,
            .end = "path_limit",
        }),
        else => return err,
    };
    defer result.deinit(allocator);
    for (result.paths, 0..) |path, index| {
        try emit(writer, .{
            .kind = "trace",
            .text = text,
            .target_text = target_text,
            .source_address = source,
            .string_address = string,
            .path = index,
            .end = path.end,
            .end_address = path.end_address,
            .instructions = path.steps.len,
        });
        for (path.steps) |step| {
            if (step.instruction.flow != .next) continue;
            for (step.instruction.immediates) |value| {
                const immediate = value orelse continue;
                if (immediate.value == target_text.len) try emit(writer, .{
                    .kind = "length_candidate",
                    .text = text,
                    .target_text = target_text,
                    .string_address = string,
                    .source_address = source,
                    .path = index,
                    .instruction_address = step.address,
                    .operand = immediate,
                });
            }
        }
    }
}

/// Recovers the stack buffer of the recognized ELF stack-string pattern along each path.
fn emitStackTrace(
    allocator: std.mem.Allocator,
    writer: *std.Io.Writer,
    code: []const u8,
    source: u64,
    text: []const u8,
) !void {
    const result = tracer.trace(
        allocator,
        code,
        source,
        source,
        intersections.options,
    ) catch |err| switch (err) {
        error.PathLimitExceeded => return emit(
            writer,
            .{ .kind = "stack_trace", .text = text, .code_address = source, .end = "path_limit" },
        ),
        else => return err,
    };
    defer result.deinit(allocator);
    for (result.paths) |path| {
        var values: [12]?stack.Byte = undefined;
        try stack.recover(path, .rsp, 0xa0, &values);
        try emit(writer, .{
            .kind = "stack_trace",
            .text = text,
            .code_address = source,
            .end = path.end,
            .end_address = path.end_address,
            .bytes = values,
        });
    }
}

test "analyze_executable: rejects a truncated image before writing report records" {
    var output: std.Io.Writer.Allocating = .init(std.testing.allocator);
    defer output.deinit();
    try std.testing.expectError(error.InvalidExecutable, analyzeExecutable(
        std.testing.allocator,
        "",
        "",
        false,
        &output.writer,
    ));
    try std.testing.expectEqual(@as(usize, 0), output.written().len);
}

test "analyze_executable: ELF interior references protect equal-length replacements" {
    const fixture = @import("elf/elf_fixture.zig");
    const allocator = std.testing.allocator;
    const csv = "Hello,World";
    for ([_]bool{ false, true }) |interior| {
        var bytes: [1024]u8 = undefined;
        try fixture.buildCStringCandidate(&bytes, "", interior, false);
        var output: std.Io.Writer.Allocating = .init(allocator);
        defer output.deinit();
        try analyzeExecutable(
            allocator,
            &bytes,
            csv,
            true,
            &output.writer,
        );
        const stats = try patch.patch(allocator, &bytes, csv);
        const status = if (interior) "\"status\":\"protected_interior\"" else "\"status\":\"patchable\"";
        try std.testing.expect(std.mem.indexOf(u8, output.written(), status) != null);
        try std.testing.expectEqual(@intFromBool(interior), stats.protected_interior);
        try std.testing.expectEqual(@intFromBool(!interior), stats.patched);
    }
}

test "analyze_executable: PE report filters preserve full patch statistics" {
    const fixture = @import("pe/pe_fixture.zig");
    const allocator = std.testing.allocator;
    var bytes: [768]u8 = undefined;
    try fixture.buildPointerTable(&bytes);
    const original = bytes;
    const csv = "One,Ones\nTwo,Do\nThree,Threes\nFour,Cinq";
    const result = try patch.patchWithRelocation(allocator, &bytes, csv);
    defer if (result.expanded_image) |image| allocator.free(image);
    for ([_]bool{ false, true }) |filtered| {
        var output: std.Io.Writer.Allocating = .init(allocator);
        defer output.deinit();
        try analyzeExecutable(
            allocator,
            &original,
            csv,
            filtered,
            &output.writer,
        );
        var lines = std.mem.tokenizeScalar(u8, output.written(), '\n');
        var table_count: usize = 0;
        var patchable_count: usize = 0;
        var summary_count: usize = 0;
        var protected_references: usize = 0;
        while (lines.next()) |line| {
            const record = try std.json.parseFromSlice(struct {
                kind: []const u8,
                status: ?[]const u8 = null,
                patch_stats: ?planning.Stats = null,
                pe_reference_decision: ?[]const u8 = null,
            }, allocator, line, .{ .ignore_unknown_fields = true });
            defer record.deinit();
            if (std.mem.eql(u8, record.value.kind, "summary")) {
                try std.testing.expectEqualDeep(result.stats, record.value.patch_stats.?);
                summary_count += 1;
            } else if (std.mem.eql(u8, record.value.kind, "reference")) {
                if (record.value.pe_reference_decision) |decision| {
                    if (std.mem.eql(u8, decision, "pointer_table")) protected_references += 1;
                }
            } else if (std.mem.eql(u8, record.value.kind, "literal")) {
                const status = record.value.status.?;
                if (std.mem.eql(u8, status, "pointer_table")) table_count += 1;
                if (std.mem.eql(u8, status, "patchable")) patchable_count += 1;
            }
        }
        try std.testing.expectEqual(@as(usize, 1), summary_count);
        try std.testing.expect(protected_references > 0);
        try std.testing.expectEqual(result.stats.pointer_table, table_count);
        try std.testing.expectEqual(result.stats.patched, patchable_count);
    }
}

test "analyze_executable: PE partial relocation redirects verified references and keeps source bytes" {
    const fixture = @import("pe/pe_fixture.zig");
    const allocator = std.testing.allocator;
    const csv = "Other,Other longer text";
    for ([_]bool{ false, true }) |before| {
        var bytes: [768]u8 = undefined;
        try fixture.buildJoinedStringCalls(&bytes, pe.STRING_APPEND_PREFIX);
        if (before) {
            // Place mov r8d, 5 before lea rdx, [rip+0xfff] -> "Other".
            @memcpy(bytes[640..646], "A\xb8\x05\x00\x00\x00");
            @memcpy(bytes[646..653], "H\x8d\x15\xff\x0f\x00\x00");
        }
        // Point the second reference to "Other" via RAX so only the first reference can be relocated.
        @memcpy(bytes[655..662], "H\x8d\x05\xf6\x0f\x00\x00");
        const original = bytes;

        var output: std.Io.Writer.Allocating = .init(allocator);
        defer output.deinit();
        try analyzeExecutable(
            allocator,
            &original,
            csv,
            true,
            &output.writer,
        );

        const result = try patch.patchWithRelocation(allocator, &bytes, csv);
        const patched = result.expanded_image.?;
        defer allocator.free(patched);

        var redirected_count: usize = 0;
        var unsupported_count: usize = 0;
        var relocated_literals: usize = 0;
        var summary_count: usize = 0;
        var lines = std.mem.tokenizeScalar(u8, output.written(), '\n');
        while (lines.next()) |line| {
            const record = try std.json.parseFromSlice(struct {
                kind: []const u8,
                status: ?[]const u8 = null,
                patch_stats: ?planning.Stats = null,
                pe_reference_decision: ?[]const u8 = null,
            }, allocator, line, .{ .ignore_unknown_fields = true });
            defer record.deinit();
            if (std.mem.eql(u8, record.value.kind, "summary")) {
                try std.testing.expectEqualDeep(result.stats, record.value.patch_stats.?);
                summary_count += 1;
            } else if (std.mem.eql(u8, record.value.kind, "literal")) {
                if (std.mem.eql(u8, record.value.status.?, "relocated")) relocated_literals += 1;
            } else if (std.mem.eql(u8, record.value.kind, "reference")) {
                if (record.value.pe_reference_decision) |decision| {
                    if (std.mem.eql(u8, decision, "redirected")) redirected_count += 1;
                    if (std.mem.eql(u8, decision, "unsupported_pointer")) unsupported_count += 1;
                }
            }
        }

        try std.testing.expectEqual(@as(usize, 1), summary_count);
        try std.testing.expectEqual(@as(usize, 1), relocated_literals);
        try std.testing.expectEqual(@as(usize, 1), redirected_count);
        try std.testing.expectEqual(@as(usize, 1), unsupported_count);
        try std.testing.expectEqual(@as(usize, 1), result.stats.relocated);
        try std.testing.expectEqual(@as(usize, 0), result.stats.too_long);
        // Original literal bytes and unverified reference remain intact; verified reference and length are updated.
        try std.testing.expectEqualStrings("Other\x00", patched[524..530]);
        try std.testing.expectEqualSlices(u8, original[655..662], patched[655..662]);
        const lea_offset: usize = if (before) 646 else 640;
        const len_offset: usize = if (before) 642 else 649;
        try std.testing.expect(!std.mem.eql(
            u8,
            original[lea_offset..][0..7],
            patched[lea_offset..][0..7],
        ));
        try std.testing.expectEqual(@as(u32, 17), std.mem.readInt(u32, patched[len_offset..][0..4], .little));
    }
}
