const std = @import("std");
const library = @import("df_translation_library");
const tracer = library.x86_trace;
const intersections = library.trace_intersections;
const padding_patch = library.patch_executable.padding_patch;
const stack = library.x86_stack_values;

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
};

/// Emits an analysis report as newline-delimited JSON without changing the input.
pub fn analyzeExecutable(io: std.Io, allocator: std.mem.Allocator, source: []const u8, dictionary_path: []const u8, skip_untranslated: bool) !void {
    const cwd = std.Io.Dir.cwd();
    const executable = try cwd.readFileAlloc(io, source, allocator, .unlimited);
    defer allocator.free(executable);
    const csv = try cwd.readFileAlloc(io, dictionary_path, allocator, .unlimited);
    defer allocator.free(csv);
    var dictionary = try library.load_csv_dictionary.loadFromBytes(allocator, csv, .context_free);
    defer dictionary.deinit();

    const is_elf = std.mem.startsWith(u8, executable, std.elf.MAGIC);
    const section = if (is_elf) try library.elf.stringSection(executable) else try library.pe.stringSection(executable);
    const data = executable[section.offset..][0..section.size];
    _ = std.math.add(u64, section.address, section.size) catch return error.InvalidExecutable;

    const refs = try padding_patch.collectReferences(allocator, executable, section, is_elf);
    defer allocator.free(refs);

    const immediate_matches = if (is_elf) try library.elf.findImmediateStrings(allocator, executable) else &.{};
    defer if (is_elf) allocator.free(immediate_matches);
    var trace_index: intersections.Index = .{};
    defer trace_index.deinit(allocator);

    var counts = std.StringHashMap(usize).init(allocator);
    defer counts.deinit();
    var literals = std.mem.splitScalar(u8, data, 0);
    var offset: usize = 0;
    var ref_index: usize = 0;
    while (literals.next()) |text| {
        if (text.len == data.len - offset) break;
        defer offset += text.len + 1;
        const address = section.address + offset;
        const references = padding_patch.referencesFor(refs, &ref_index, address, text.len);
        const translation = try dictionary.get(.{ .original_string = text });
        if (translation != null and offset % section.literal_alignment == 0) {
            const count = try counts.getOrPut(text);
            if (!count.found_existing) count.value_ptr.* = 0;
            count.value_ptr.* += 1;
        }
        for (references) |ref| {
            if (ref.kind == .rip_relative)
                try trace_index.collect(allocator, executable[ref.file_offset..][0..ref.code_remaining], ref.source, .{ .address = address, .text = text });
        }
    }
    for (immediate_matches) |*match| {
        try trace_index.collect(allocator, executable[match.code_file_offset..][0..match.code_bytes_remaining], match.code_address, .{ .address = match.code_address, .text = &match.text });
    }

    var write_buffer: [8192]u8 = undefined;
    var stdout = std.Io.File.stdout().writer(io, &write_buffer);
    const writer = &stdout.interface;
    try emit(writer, .{ .kind = "header", .format = if (is_elf) "ELF64" else "PE32+", .address_kind = if (is_elf) "va" else "rva", .section_file_offset = section.offset, .section_address = section.address, .alignment = section.literal_alignment });

    var shared = std.AutoHashMap(u64, void).init(allocator);
    defer shared.deinit();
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
        try emit(writer, .{ .kind = "trace_intersection", .start = overlap.start, .end_exclusive = overlap.end_exclusive, .strings = overlap.owners });
    }
    var blocked_padding: usize = 0;
    var interior_strings: usize = 0;
    var totals = std.EnumArray(Status, usize).initFill(0);
    var seen = std.StringHashMap(void).init(allocator);
    defer seen.deinit();
    literals.reset();
    offset = 0;
    ref_index = 0;
    while (literals.next()) |text| {
        if (text.len == data.len - offset) break;
        defer offset += text.len + 1;
        const address = section.address + offset;
        const references = padding_patch.referencesFor(refs, &ref_index, address, text.len);

        const translation = try dictionary.get(.{ .original_string = text });
        const include_parent = translation != null or (!skip_untranslated and isPrintable(text));
        var first_in_group: usize = 0;
        while (first_in_group < references.len) {
            const first = references[first_in_group];
            var end_of_group = first_in_group + 1;
            while (end_of_group < references.len and references[end_of_group].target == first.target) : (end_of_group += 1) {}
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
                .target_file_offset = section.offset + offset + relative,
                .offset_in_string = relative,
                .original_bytes = suffix.len,
                .translation_bytes = if (suffix_translation) |value| value.len else null,
                .parent_has_translation = translation != null,
                .first_source_address = first.source,
                .reference_count = reference_count,
            });
        }
        if (include_parent) {
            if (translation != null) try seen.put(text, {});
            const tail = data[offset + text.len + 1 ..];
            const padding = std.mem.indexOfNone(u8, tail, &.{0}) orelse tail.len;
            const original_status: Status = if (translation == null) .no_translation else if (offset % section.literal_alignment != 0) .unaligned else if (counts.get(text).? > 1) .ambiguous else if (translation.?.len <= text.len) .patchable else if (translation.?.len - text.len <= padding) .length_analysis_required else .too_long;
            const has_shared_code = shared.contains(address);
            if (has_shared_code and original_status == .length_analysis_required) blocked_padding += 1;
            const proposed_edit = if (!has_shared_code and original_status == .length_analysis_required)
                try padding_patch.lengthOperand(executable, is_elf, section, refs, offset, text.len, translation.?.len)
            else
                null;
            const edit_blocked = if (proposed_edit) |edit| trace_index.touchesOtherOwner(edit.address, 4, address) else false;
            if (edit_blocked) blocked_padding += 1;
            const status: Status = if (edit_blocked or has_shared_code and (original_status == .patchable or original_status == .length_analysis_required))
                .shared_code
            else if (proposed_edit != null)
                .patchable_with_padding
            else
                original_status;
            totals.getPtr(status).* += 1;
            try emit(writer, .{
                .kind = "literal",
                .text = text,
                .status = status,
                .address = address,
                .file_offset = section.offset + offset,
                .original_bytes = text.len,
                .translation_bytes = if (translation) |value| value.len else null,
                .zero_padding_bytes = padding,
                .reference_count = references.len,
                .shared_code = has_shared_code or edit_blocked,
                .length_operand_file_offset = if (!edit_blocked) (if (proposed_edit) |edit| edit.file_offset else null) else null,
                .status_without_overlap = original_status,
            });
        }
        for (references) |ref| {
            const target_text = text[@intCast(ref.target - address)..];
            if (!include_parent and (try dictionary.get(.{ .original_string = target_text })) == null) continue;
            try emit(writer, .{
                .kind = "reference",
                .text = text,
                .target_text = target_text,
                .reference_kind = ref.kind,
                .string_address = address,
                .source_address = ref.source,
                .source_file_offset = ref.file_offset,
                .target_address = ref.target,
                .offset_in_string = ref.target - address,
                .instruction_length = ref.instruction_length,
            });
            if (ref.kind == .rip_relative) {
                try emitTrace(allocator, writer, executable[ref.file_offset..][0..ref.code_remaining], ref.source, address, text, target_text);
            }
        }
    }

    if (is_elf) {
        for (immediate_matches) |match| {
            const entry = dictionary.entries.getEntry(.{ .original_string = &match.text });
            if (entry == null and skip_untranslated) continue;
            if (entry) |found| try seen.put(found.key_ptr.original_string, {});
            totals.getPtr(.immediate_patch_not_supported).* += 1;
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
            try emitStackTrace(allocator, writer, executable[match.code_file_offset..][0..match.code_bytes_remaining], match.code_address, &match.text);
        }
    }

    var missing: usize = 0;
    var dictionary_entries = dictionary.entries.iterator();
    while (dictionary_entries.next()) |entry| {
        const text = entry.key_ptr.original_string;
        if (seen.contains(text)) continue;
        missing += 1;
        try emit(writer, .{ .kind = "dictionary_entry", .text = text, .status = "not_found" });
    }
    try emit(writer, .{
        .kind = "summary",
        .patchable = totals.get(.patchable),
        .patchable_with_padding = totals.get(.patchable_with_padding),
        .no_translation = totals.get(.no_translation),
        .unaligned = totals.get(.unaligned),
        .ambiguous = totals.get(.ambiguous),
        .too_long = totals.get(.too_long),
        .length_analysis_required = totals.get(.length_analysis_required),
        .immediate_patch_not_supported = totals.get(.immediate_patch_not_supported),
        .dictionary_entries_not_found = missing,
        .shared_code = totals.get(.shared_code),
        .trace_intersections = overlap_count,
        .interior_strings = interior_strings,
        .padding_candidates_blocked_by_shared_code = blocked_padding,
    });
    try writer.flush();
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
fn emitTrace(allocator: std.mem.Allocator, writer: *std.Io.Writer, code: []const u8, source: u64, string: u64, text: []const u8, target_text: []const u8) !void {
    const result = tracer.trace(allocator, code, source, source, intersections.options) catch |err| switch (err) {
        error.PathLimitExceeded => return emit(writer, .{ .kind = "trace", .text = text, .target_text = target_text, .source_address = source, .string_address = string, .end = "path_limit" }),
        else => return err,
    };
    defer result.deinit(allocator);
    for (result.paths, 0..) |path, index| {
        try emit(writer, .{ .kind = "trace", .text = text, .target_text = target_text, .source_address = source, .string_address = string, .path = index, .end = path.end, .end_address = path.end_address, .instructions = path.steps.len });
        for (path.steps) |step| {
            if (step.instruction.flow != .next) continue;
            for (step.instruction.immediates) |value| {
                const immediate = value orelse continue;
                if (immediate.value == target_text.len) try emit(writer, .{ .kind = "length_candidate", .text = text, .target_text = target_text, .string_address = string, .source_address = source, .path = index, .instruction_address = step.address, .operand = immediate });
            }
        }
    }
}

/// Recovers the stack buffer of the recognized ELF stack-string pattern along each path.
fn emitStackTrace(allocator: std.mem.Allocator, writer: *std.Io.Writer, code: []const u8, source: u64, text: []const u8) !void {
    const result = tracer.trace(allocator, code, source, source, intersections.options) catch |err| switch (err) {
        error.PathLimitExceeded => return emit(writer, .{ .kind = "stack_trace", .text = text, .code_address = source, .end = "path_limit" }),
        else => return err,
    };
    defer result.deinit(allocator);
    for (result.paths) |path| {
        var values: [12]?stack.Byte = undefined;
        try stack.recover(path, .rsp, 0xa0, &values);
        try emit(writer, .{ .kind = "stack_trace", .text = text, .code_address = source, .end = path.end, .end_address = path.end_address, .bytes = values });
    }
}
