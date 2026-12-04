const std = @import("std");
const Dictionary = @import("Dictionary.zig");
const load_csv_dictionary = @import("load_csv_dictionary.zig");
const planning = @import("executable/patch_planning.zig");
const patch = @import("patch_executable.zig");
const elf = @import("executable/elf/elf.zig");
const pe = @import("executable/pe/pe.zig");
const tracer = @import("executable/x86/x86_trace.zig");
const intersections = @import("executable/common/trace_intersections.zig");
const padding_patch = patch.padding_patch;
const stack = @import("executable/x86/x86_stack_values.zig");
const Section = @import("executable/common/executable_layout.zig").Section;

const Status = enum {
    patchable,
    patchable_with_padding,
    no_translation,
    unaligned,
    ambiguous,
    too_long,
    length_analysis_required,
    immediate_patch_not_supported,
    shared_code,
    pointer_table,
    protected_interior,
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
};
const Totals = struct {
    statuses: std.EnumArray(Status, usize) = .initFill(0),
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
    const data = executable[section.offset..][0..section.size];
    _ = std.math.add(u64, section.address, section.size) catch return error.InvalidExecutable;

    const refs = try padding_patch.collectReferences(allocator, executable, section, is_elf);
    defer allocator.free(refs);

    const immediate_matches = if (is_elf) try elf.findImmediateStrings(allocator, executable) else &.{};
    defer if (is_elf) allocator.free(immediate_matches);
    var trace_index: intersections.Index = .{};
    defer trace_index.deinit(allocator);

    var entries = planning.Entries.init(allocator);
    defer entries.deinit();
    try planning.findLiterals(data, section.literal_alignment, &dictionary, &entries);
    const input: Input = .{
        .executable = executable,
        .section = section,
        .data = data,
        .refs = refs,
        .is_elf = is_elf,
    };
    try collectTraces(allocator, input, immediate_matches, &trace_index);

    if (needsRelocationPreview(input, &entries)) try planning.previewElfRelocations(
        allocator,
        executable,
        section,
        &dictionary,
        &entries,
    );

    try emit(writer, .{
        .kind = "header",
        .format = if (is_elf) "ELF64" else "PE32+",
        .address_kind = if (is_elf) "va" else "rva",
        .section_file_offset = section.offset,
        .section_address = section.address,
        .alignment = section.literal_alignment,
    });

    var shared = std.AutoHashMap(u64, void).init(allocator);
    defer shared.deinit();
    const overlap_count = try reportIntersections(
        allocator,
        writer,
        &dictionary,
        &trace_index,
        &shared,
        skip_untranslated,
    );
    var seen = std.StringHashMap(void).init(allocator);
    defer seen.deinit();
    var totals: Totals = .{};
    try reportLiterals(
        allocator,
        writer,
        input,
        .{
            .dictionary = &dictionary,
            .entries = &entries,
            .shared = &shared,
            .trace_index = &trace_index,
            .c_string_imports = try patch.findCStringImports(executable),
            .skip_untranslated = skip_untranslated,
        },
        &seen,
        &totals,
    );
    try reportImmediateStrings(
        allocator,
        writer,
        input.executable,
        &dictionary,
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
        &dictionary,
        &seen,
        &totals,
    );
    const missing_count = try reportMissingEntries(writer, &dictionary, &seen);
    try reportSummary(writer, totals, missing_count, overlap_count);
}

/// Selects ELF reports with a longer translation and a reference into the original literal.
fn needsRelocationPreview(input: Input, entries: *const planning.Entries) bool {
    if (!input.is_elf) return false;
    var iterator = entries.iterator();
    while (iterator.next()) |item| {
        const entry = item.value_ptr;
        const length = item.key_ptr.len;
        if (entry.ambiguous or entry.translation.len <= length) continue;
        if (padding_patch.hasInteriorReference(input.refs, input.section.address + entry.offset, length)) return true;
    }
    return false;
}

/// Collects instruction ranges before reporting.
fn collectTraces(
    allocator: std.mem.Allocator,
    input: Input,
    immediate_matches: []const elf.ImmediateString,
    trace_index: *intersections.Index,
) !void {
    const code_section: intersections.CodeSectionLookup = if (input.is_elf)
        &elf.codeSectionAt
    else
        &pe.codeSectionAt;
    var literals = LiteralIterator.init(input);
    while (literals.next()) |literal| {
        const text = literal.text;
        const address = literal.address;
        for (literal.references) |ref| {
            if (ref.kind == .rip_relative)
                try trace_index.collectMapped(
                    allocator,
                    input.executable,
                    ref.source,
                    code_section,
                    .{ .address = address, .text = text },
                );
        }
    }
    for (immediate_matches) |*match| {
        try trace_index.collectMapped(
            allocator,
            input.executable,
            match.code_address,
            code_section,
            .{ .address = match.code_address, .text = &match.text },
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
            if (!include_parent and (try context.dictionary.get(.{ .original_string = target_text })) == null) continue;
            try emit(writer, .{
                .kind = "reference",
                .text = text,
                .target_text = target_text,
                .reference_kind = ref.kind,
                .pe_relocation = if (!input.is_elf and translation != null and translation.?.len > text.len)
                    @tagName(try patch.assessPeReference(
                        input.executable,
                        ref,
                        context.trace_index,
                        address,
                        text.len,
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
    const original_status: Status = if (translation == null)
        .no_translation
    else if (offset % input.section.literal_alignment != 0)
        .unaligned
    else if (context.entries.get(text).?.ambiguous)
        .ambiguous
    else if (input.is_elf and padding_patch.hasInteriorReference(literal.references, address, text.len))
        if (context.entries.get(text).?.relocated) .relocated else .protected_interior
    else if (translation.?.len <= text.len)
        .patchable
    else if (translation.?.len - text.len <= padding)
        .length_analysis_required
    else
        .too_long;
    const has_shared_code = context.shared.contains(address);
    const blocked_by_table = original_status != .no_translation and original_status != .unaligned and
        original_status != .ambiguous and padding_patch.hasPointerTableReference(literal.references);
    const shorter_c_string = !blocked_by_table and original_status == .patchable and
        translation.?.len < text.len and try patch.canShortenCString(
        input.executable,
        input.refs,
        address,
        text.len,
        context.c_string_imports,
    );
    if (shorter_c_string) totals.shorter_c_strings += 1;
    if (has_shared_code and original_status == .length_analysis_required) totals.blocked_padding += 1;
    const proposed_edit = if (!blocked_by_table and !has_shared_code and original_status == .length_analysis_required)
        try padding_patch.lengthOperand(
            input.executable,
            input.is_elf,
            input.section,
            input.refs,
            offset,
            text.len,
            translation.?.len,
        )
    else
        null;
    const edit_blocked = if (proposed_edit) |edit| context.trace_index.touchesOtherOwner(
        edit.address,
        4,
        address,
    ) else false;
    if (edit_blocked) totals.blocked_padding += 1;
    const status: Status = if (blocked_by_table)
        .pointer_table
    else if (edit_blocked or has_shared_code and (original_status == .patchable or
        original_status == .length_analysis_required))
        .shared_code
    else if (proposed_edit != null)
        .patchable_with_padding
    else
        original_status;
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
        .shared_code = has_shared_code or edit_blocked,
        .length_operand_file_offset = if (!edit_blocked) (if (proposed_edit) |edit|
            edit.file_offset
        else
            null) else null,
        .status_without_overlap = original_status,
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
    for (immediate_matches) |match| {
        const entry = dictionary.entries.getEntry(.{ .original_string = &match.text });
        if (entry == null and skip_untranslated) continue;
        if (entry) |found| try seen.put(found.key_ptr.original_string, {});
        totals.statuses.getPtr(.immediate_patch_not_supported).* += 1;
        try emit(writer, .{
            .kind = "immediate_string",
            .text = &match.text,
            .status = Status.immediate_patch_not_supported,
            .shared_code = shared.contains(match.code_address),
            .translation_bytes = if (entry) |found| found.value_ptr.len else null,
            .code_address = match.code_address,
            .code_file_offset = match.code_file_offset,
            .code_size = match.code_size,
            .fragments = match.fragments,
        });
        try emitStackTrace(
            allocator,
            writer,
            executable[match.code_file_offset..][0..match.code_bytes_remaining],
            match.code_address,
            &match.text,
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
) !void {
    const matches = try elf.findAssembledStrings(allocator, executable, dictionary);
    defer allocator.free(matches);
    for (matches) |match| {
        const entry = try seen.getOrPut(match.text);
        if (!entry.found_existing) totals.dictionary_entries_found_by_assembly += 1;
        totals.assembled_string_candidates += 1;
        try emit(writer, .{
            .kind = "assembled_string",
            .status = Status.immediate_patch_not_supported,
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
fn reportSummary(writer: *std.Io.Writer, totals: Totals, missing: usize, overlap_count: usize) !void {
    try emit(writer, .{
        .kind = "summary",
        .patchable = totals.statuses.get(.patchable),
        .patchable_with_padding = totals.statuses.get(.patchable_with_padding),
        .no_translation = totals.statuses.get(.no_translation),
        .unaligned = totals.statuses.get(.unaligned),
        .ambiguous = totals.statuses.get(.ambiguous),
        .too_long = totals.statuses.get(.too_long),
        .length_analysis_required = totals.statuses.get(.length_analysis_required),
        .immediate_patch_not_supported = totals.statuses.get(.immediate_patch_not_supported),
        .dictionary_entries_not_found = missing,
        .assembled_string_candidates = totals.assembled_string_candidates,
        .dictionary_entries_found_by_assembly = totals.dictionary_entries_found_by_assembly,
        .shared_code = totals.statuses.get(.shared_code),
        .pointer_table = totals.statuses.get(.pointer_table),
        .relocated = totals.statuses.get(.relocated),
        .protected_interior = totals.statuses.get(.protected_interior),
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
    const fixture = @import("executable/elf/elf_fixture.zig");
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
