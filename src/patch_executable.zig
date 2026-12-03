//! In-place localization of null-delimited literals in ELF64 and PE32+ files.

const branch_index = @import("executable/common/branch_index.zig");
const BranchIndex = branch_index.BranchIndex;
const std = @import("std");
const Dictionary = @import("Dictionary.zig");
const load_csv_dictionary = @import("load_csv_dictionary.zig");

const elf = @import("executable/elf/elf.zig");
const pe = @import("executable/pe/pe.zig");
const pe_heap = @import("executable/pe/pe_heap_copy.zig");
const pe_inline = @import("executable/pe/pe_inline_copy.zig");
const pe_menu = @import("executable/pe/pe_menu_copy.zig");
const pe_append = @import("executable/pe/pe_append_copy.zig");
const switch_length = @import("executable/pe/pe_switch_length.zig");
const pe_cmov = @import("executable/pe/pe_cmov_length.zig");
const pe_pair = @import("executable/pe/pe_paired_length.zig");
const relocation = @import("executable/common/relocation_patch.zig");
pub const assessPeReference = relocation.assessPeReference;
const checked_append = @import("executable/elf/elf_checked_append.zig");
const inline_copy = @import("executable/elf/elf_inline_copy.zig");
const allocated_copy = @import("executable/elf/elf_allocated_copy.zig");
const mutation_copy = @import("executable/elf/elf_branch_mutation.zig");
const elf_relocation = @import("executable/elf/elf_relocation_patch.zig");
const trace_intersections = @import("executable/common/trace_intersections.zig");
const executable_layout = @import("executable/common/executable_layout.zig");
pub const padding_patch = @import("executable/common/padding_patch.zig");
const pe_spec = @import("executable/pe/pe_constants.zig");

/// Locates the string section from the format headers.
fn stringSection(bytes: []const u8) executable_layout.FormatError!executable_layout.Section {
    if (std.mem.startsWith(u8, bytes, std.elf.MAGIC)) return elf.stringSection(bytes);
    if (std.mem.startsWith(u8, bytes, pe_spec.DOS_MAGIC)) return pe.stringSection(bytes);
    return error.UnsupportedExecutable;
}

pub const Stats = struct {
    patched: usize = 0,
    patched_with_padding: usize = 0,
    relocated: usize = 0,
    inline_copies: usize = 0,
    out_of_line_copies: usize = 0,
    shortened_with_spaces: usize = 0,
    shortened_without_spaces: usize = 0,
    too_long: usize = 0,
    ambiguous: usize = 0,
    pointer_table: usize = 0,

    /// Returns the number of matched originals that were skipped.
    pub fn skipped(self: Stats) usize {
        return self.too_long + self.ambiguous + self.pointer_table;
    }

    /// Returns the number of distinct dictionary originals found in the executable.
    pub fn total(self: Stats) usize {
        return self.patched + self.skipped();
    }
};

const Entry = struct {
    translation: []const u8,
    offset: usize,
    ambiguous: bool = false,
    pointer_table: bool = false,
    length_operand: ?usize = null,
    relocated: bool = false,
    shorten_at_nul: bool = false,
};

const Entries = std.StringHashMap(Entry);

/// Searches complete null-delimited literals and records duplicate occurrences.
fn findLiterals(data: []const u8, alignment: usize, dictionary: *const Dictionary, entries: *Entries) !void {
    var start: usize = 0;
    while (std.mem.indexOfScalarPos(u8, data, start, 0)) |end| {
        defer start = end + 1;
        if (start % alignment != 0) continue;
        if (dictionary.entries.getEntry(.{ .original_string = data[start..end] })) |translation| {
            const item = try entries.getOrPut(translation.key_ptr.original_string);
            if (item.found_existing) {
                item.value_ptr.ambiguous = true;
            } else {
                item.value_ptr.* = .{ .translation = translation.value_ptr.*, .offset = start };
            }
        }
    }
}

/// Patches unique, complete literals that fit, preserving the file length and using padding at verified sites.
pub fn patch(allocator: std.mem.Allocator, executable: []u8, csv: []const u8) !Stats {
    return (try patchImage(
        allocator,
        executable,
        csv,
        false,
        null,
    )).stats;
}

pub const PatchResult = struct {
    stats: Stats,
    expanded_image: ?[]u8 = null,
};

/// Applies translations and returns an owned expanded executable image when strings are moved.
pub fn patchWithRelocation(allocator: std.mem.Allocator, executable: []u8, csv: []const u8) !PatchResult {
    return patchImage(
        allocator,
        executable,
        csv,
        true,
        null,
    );
}

pub const Timings = struct {
    io: std.Io,
    references: std.Io.Duration = .zero,
    traces: std.Io.Duration = .zero,
    intersections: std.Io.Duration = .zero,
    planning: std.Io.Duration = .zero,
};

/// Applies relocations and optionally measures the reference and trace passes.
pub fn patchWithRelocationTimed(
    allocator: std.mem.Allocator,
    executable: []u8,
    csv: []const u8,
    timings: *Timings,
) !PatchResult {
    timings.* = .{ .io = timings.io };
    return patchImage(
        allocator,
        executable,
        csv,
        true,
        timings,
    );
}

/// Reads a monotonic timestamp when timing has been requested.
fn timestamp(timings: ?*const Timings) std.Io.Timestamp {
    return if (timings) |profile| .now(profile.io, .awake) else .zero;
}

/// Plans all edits against the original image before applying them.
fn patchImage(
    allocator: std.mem.Allocator,
    executable: []u8,
    csv: []const u8,
    allow_relocation: bool,
    timings: ?*Timings,
) !PatchResult {
    const section = try stringSection(executable);
    const data = executable[section.offset..][0..section.size];
    var dictionary = try load_csv_dictionary.loadFromBytes(allocator, csv, .context_free);
    defer dictionary.deinit();
    var entries = Entries.init(allocator);
    defer entries.deinit();
    try findLiterals(data, section.literal_alignment, &dictionary, &entries);

    const is_elf = std.mem.startsWith(u8, executable, std.elf.MAGIC);
    var plan: relocation.Plan = .{ .allocator = allocator };
    defer plan.deinit();
    if (allow_relocation and !is_elf) plan.pe_layout = try pe.translationLayout(executable);
    const relocation_plan = if (allow_relocation and (is_elf or plan.pe_layout != null)) &plan else null;
    var branches: BranchIndex = .{ .collect = if (is_elf) elf.collectBranches else pe.collectBranches };
    defer branches.deinit(allocator);
    var short_edits: std.ArrayList(ShorteningEdit) = .empty;
    defer short_edits.deinit(allocator);
    const suffix_count = try planEdits(
        allocator,
        &branches,
        executable,
        section,
        &entries,
        &dictionary,
        relocation_plan,
        timings,
        &short_edits,
    );
    if (is_elf and allow_relocation) {
        try planInlineCopies(
            allocator,
            &branches,
            executable,
            section,
            &dictionary,
            &plan,
        );
        try planAllocatedCopies(
            allocator,
            &branches,
            executable,
            section,
            &dictionary,
            &plan,
        );
    }
    if (plan.pe_layout != null) {
        const heap_copies = try pe_heap.find(
            allocator,
            &branches,
            executable,
            section,
            &dictionary,
        );
        defer allocator.free(heap_copies);
        for (heap_copies) |candidate| {
            const translation = (try dictionary.get(.{ .original_string = candidate.original })) orelse continue;
            try plan.recordPeHeapCopy(candidate, translation);
        }
        try planPeInlineCopies(
            allocator,
            &branches,
            executable,
            &dictionary,
            &plan,
        );
        try planPeMenuCopies(
            allocator,
            &branches,
            executable,
            section,
            &dictionary,
            &plan,
        );
    }
    const append_edits = if (allow_relocation and !is_elf)
        try pe_append.plan(
            allocator,
            &branches,
            executable,
            section,
            &dictionary,
            if (plan.pe_layout) |layout| layout.has_code_header else false,
        )
    else
        &.{};
    defer if (allow_relocation and !is_elf) allocator.free(append_edits);
    for (append_edits) |edit| {
        if (edit.needsStub()) try plan.recordPeAppendStub(edit);
    }
    const expanded = try plan.apply(executable);
    const destination = expanded orelse executable;
    for (append_edits) |edit| {
        if (!edit.needsStub())
            @memcpy(destination[edit.offset..][0..edit.span], edit.code[0..edit.span]);
    }

    for (short_edits.items) |edit|
        edit.fields.apply(destination, edit.length);

    var stats = applyTranslations(destination, destination[section.offset..][0..section.size], &entries);
    stats.out_of_line_copies = plan.stub_count + plan.pe_append_stubs.items.len;
    const copied = plan.inline_copies.items.len + plan.allocated_copies.items.len +
        plan.pe_inline_copies.items.len + plan.pe_menu_copies.items.len + plan.pe_heap_copies.items.len;
    stats.inline_copies = copied + plan.mutation_copies.items.len + append_edits.len - stats.out_of_line_copies;
    stats.patched += suffix_count + copied + append_edits.len;
    stats.relocated += suffix_count + copied;
    return .{ .stats = stats, .expanded_image = expanded };
}

/// Looks up translations for verified literals assembled in ELF instructions.
fn planInlineCopies(
    allocator: std.mem.Allocator,
    branches: *BranchIndex,
    executable: []const u8,
    section: executable_layout.Section,
    dictionary: *const Dictionary,
    plan: *relocation.Plan,
) !void {
    const candidates = try inline_copy.find(allocator, branches, executable, section);
    defer allocator.free(candidates);
    for (candidates) |candidate| {
        const original = candidate.original[0..candidate.original_len];
        const translation = (try dictionary.get(.{ .original_string = original })) orelse continue;
        _ = try plan.recordInlineCopy(candidate, translation);
    }
}

/// Looks up short translations for verified heap-backed ELF string objects.
fn planAllocatedCopies(
    allocator: std.mem.Allocator,
    branches: *BranchIndex,
    executable: []const u8,
    section: executable_layout.Section,
    dictionary: *const Dictionary,
    plan: *relocation.Plan,
) !void {
    const candidates = try allocated_copy.find(
        allocator,
        branches,
        executable,
        section,
        dictionary,
    );
    defer allocator.free(candidates);
    for (candidates) |candidate| {
        const translation = (try dictionary.get(.{ .original_string = candidate.original })) orelse continue;
        _ = try plan.recordAllocatedCopy(candidate, translation);
    }
}

/// Looks up translations for verified PE inline string objects.
fn planPeInlineCopies(
    allocator: std.mem.Allocator,
    branches: *BranchIndex,
    executable: []const u8,
    dictionary: *const Dictionary,
    plan: *relocation.Plan,
) !void {
    const candidates = try pe_inline.find(allocator, branches, executable);
    defer allocator.free(candidates);
    for (candidates) |candidate| {
        const original = candidate.original[0..candidate.original_len];
        const translation = (try dictionary.get(.{ .original_string = original })) orelse continue;
        _ = try plan.recordPeInlineCopy(candidate, translation);
    }
}

/// Looks up translations for verified copies into the PE menu scratch buffer.
fn planPeMenuCopies(
    allocator: std.mem.Allocator,
    branches: *BranchIndex,
    executable: []const u8,
    section: executable_layout.Section,
    dictionary: *const Dictionary,
    plan: *relocation.Plan,
) !void {
    const candidates = try pe_menu.find(allocator, branches, executable, section);
    defer allocator.free(candidates);
    for (candidates) |candidate| {
        const translation = (try dictionary.get(
            .{ .original_string = candidate.original[0..candidate.original_len] },
        )) orelse continue;
        try plan.recordPeMenuCopy(candidate, translation);
    }
}

/// Writes planned translations and records each outcome.
fn applyTranslations(executable: []u8, data: []u8, entries: *const Entries) Stats {
    var stats: Stats = .{};
    var iterator = entries.iterator();
    while (iterator.next()) |item| {
        const entry = item.value_ptr.*;
        const offset = entry.offset;
        const size = item.key_ptr.len;
        if (entry.ambiguous) {
            stats.ambiguous += 1;
        } else if (entry.pointer_table) {
            stats.pointer_table += 1;
        } else if (entry.relocated) {
            stats.patched += 1;
            stats.relocated += 1;
        } else if (entry.length_operand != null or entry.shorten_at_nul) {
            const destination = data[offset..][0 .. @max(size, entry.translation.len) + 1];
            @memcpy(destination[0..entry.translation.len], entry.translation);
            @memset(destination[entry.translation.len..], 0);
            if (entry.length_operand) |length_operand|
                std.mem.writeInt(u32, executable[length_operand..][0..4], @intCast(entry.translation.len), .little);
            stats.patched += 1;
            if (entry.translation.len > size) {
                stats.patched_with_padding += 1;
            } else if (entry.translation.len < size) {
                stats.shortened_without_spaces += 1;
            }
        } else if (entry.translation.len > size) {
            stats.too_long += 1;
        } else {
            const destination = data[offset..][0..size];
            @memcpy(destination[0..entry.translation.len], entry.translation);
            @memset(destination[entry.translation.len..], ' ');
            if (entry.translation.len < size) stats.shortened_with_spaces += 1;
            stats.patched += 1;
        }
    }
    return stats;
}

const ShorteningEdit = struct { fields: padding_patch.RelocationLengths, length: u32 };

/// Plans code and data edits against the original bytes before any writes.
fn planEdits(
    allocator: std.mem.Allocator,
    branches: *BranchIndex,
    executable: []const u8,
    section: executable_layout.Section,
    entries: *Entries,
    dictionary: *const Dictionary,
    relocation_plan: ?*relocation.Plan,
    timings: ?*Timings,
    short_edits: *std.ArrayList(ShorteningEdit),
) !usize {
    const data = executable[section.offset..][0..section.size];
    const is_elf = std.mem.startsWith(u8, executable, std.elf.MAGIC);
    const needs_resize = relocation_plan != null or hasResizeCandidates(data, entries);
    if (relocation_plan == null and (entries.count() == 0 or (is_elf and !needs_resize))) return 0;
    var started = timestamp(timings);
    var direct_branches: std.ArrayList(branch_index.DirectBranch) = .empty;
    defer direct_branches.deinit(allocator);
    const refs = try padding_patch.collectReferencesAndBranches(
        allocator,
        executable,
        section,
        is_elf,
        if (relocation_plan != null) &direct_branches else null,
    );
    defer allocator.free(refs);
    if (timings) |profile| profile.references = started.durationTo(timestamp(timings));
    if (!is_elf) markTableEntries(section, refs, entries);
    if (!needs_resize) return 0;
    if (relocation_plan) |plan| {
        if (section.size != 0 or is_elf) try branches.adopt(allocator, &direct_branches);
        if (is_elf) try checked_append.plan(
            allocator,
            branches,
            executable,
            section,
            dictionary,
            plan,
        );
    }
    var index: trace_intersections.Index = .{};
    defer index.deinit(allocator);
    started = timestamp(timings);
    try collectPaddingTraces(
        allocator,
        executable,
        section,
        is_elf,
        refs,
        &index,
    );
    if (timings) |profile| profile.traces = started.durationTo(timestamp(timings));
    started = timestamp(timings);
    var shared = try collectSharedAddresses(allocator, &index);
    defer shared.deinit();
    if (timings) |profile| profile.intersections = started.durationTo(timestamp(timings));
    started = timestamp(timings);
    defer if (timings) |profile| {
        profile.planning = started.durationTo(timestamp(timings));
    };

    const imports = try findCStringImports(executable);
    if (relocation_plan) |plan| {
        if (is_elf) plan.elf_branches = branches.branches.?;
        plan.elf_relocation_imports = .{
            .strlen = imports.strlen,
            .allocate = imports.allocate,
            .memcpy = imports.memcpy,
            .ostream_insert = imports.ostream_insert,
            .counted_ostream_insert = imports.counted_ostream_insert,
        };
    }
    var iterator = entries.iterator();
    while (iterator.next()) |item| {
        const entry = item.value_ptr;
        const address = section.address + entry.offset;
        const old_length = item.key_ptr.len;
        if (entry.ambiguous or entry.pointer_table or entry.translation.len == old_length) continue;
        const shared_code = shared.contains(address);
        if (entry.translation.len < old_length) {
            var cursor = std.sort.lowerBound(padding_patch.Reference, refs, address, compareTarget);
            const matching = padding_patch.referencesFor(refs, &cursor, address, old_length + 1);
            const edit_count = short_edits.items.len;
            if (try planShortening(
                allocator,
                executable,
                matching,
                &index,
                address,
                old_length,
                @intCast(
                    entry.translation.len,
                ),
                imports,
                shared_code,
                short_edits,
            )) {
                entry.shorten_at_nul = true;
            } else {
                short_edits.shrinkRetainingCapacity(edit_count);
            }
            continue;
        }
        if (relocation_plan) |plan| {
            var cursor = std.sort.lowerBound(padding_patch.Reference, refs, address, compareTarget);
            const full = padding_patch.referencesFor(refs, &cursor, address, 1);
            if (full.len != 0 and cursor < refs.len and refs[cursor].target - address <= old_length) {
                // Keep the source bytes for interior consumers and redirect only independent full-string uses.
                entry.relocated = try plan.recordLongIndependentReferences(
                    executable,
                    full,
                    &index,
                    address,
                    old_length,
                    entry.translation,
                );
                if (is_elf or entry.relocated) continue;
            }
        }
        if (shared_code and (is_elf or relocation_plan == null)) continue;
        if (!shared_code) {
            if (try padding_patch.lengthOperand(
                executable,
                is_elf,
                section,
                refs,
                entry.offset,
                old_length,
                entry.translation.len,
            )) |edit| {
                if (!index.touchesOtherOwner(edit.address, 4, address)) {
                    entry.length_operand = edit.file_offset;
                    continue;
                }
            }
        }
        if (relocation_plan) |plan| {
            var cursor = std.sort.lowerBound(padding_patch.Reference, refs, address, compareTarget);
            const matching = padding_patch.referencesFor(refs, &cursor, address, old_length + 1);
            entry.relocated = try plan.record(
                executable,
                matching,
                &index,
                address,
                address,
                old_length,
                entry.translation,
            );
        }
    }
    if (is_elf) {
        if (relocation_plan) |plan| {
            try planBranchMutations(
                allocator,
                branches,
                executable,
                section,
                refs,
                &index,
                entries,
                dictionary,
                plan,
            );
            try planElfAssignments(
                executable,
                section,
                refs,
                &index,
                entries,
                plan,
            );
            return planSuffixes(
                executable,
                section,
                refs,
                &index,
                &shared,
                dictionary,
                plan,
                imports,
                entries,
            );
        }
    } else if (relocation_plan) |plan| {
        try planSwitchArms(
            allocator,
            branches,
            executable,
            section,
            refs,
            &index,
            entries,
            plan,
        );
        try planPePairs(
            allocator,
            branches,
            executable,
            section,
            refs,
            entries,
            plan,
        );
        try planPeCmovPairs(
            allocator,
            branches,
            executable,
            section,
            refs,
            entries,
            plan,
        );
        return planSuffixes(
            executable,
            section,
            refs,
            &index,
            &shared,
            dictionary,
            plan,
            imports,
            entries,
        );
    }
    return 0;
}

/// Redirects verified C-string assignments left over after full-literal planning.
fn planElfAssignments(
    executable: []const u8,
    section: executable_layout.Section,
    refs: []const padding_patch.Reference,
    index: *const trace_intersections.Index,
    entries: *Entries,
    plan: *relocation.Plan,
) !void {
    var iterator = entries.iterator();
    while (iterator.next()) |item| {
        const entry = item.value_ptr;
        const old_length = item.key_ptr.len;
        if (entry.relocated or entry.ambiguous or entry.length_operand != null or
            entry.translation.len <= old_length) continue;
        const address = section.address + entry.offset;
        var cursor = std.sort.lowerBound(padding_patch.Reference, refs, address, compareTarget);
        const matching = padding_patch.referencesFor(refs, &cursor, address, 1);
        entry.relocated = try plan.recordElfAssignments(
            executable,
            matching,
            index,
            address,
            old_length,
            entry.translation,
        );
    }
}

/// Relocates longer literals in branches with a verified inherited length.
fn planSwitchArms(
    allocator: std.mem.Allocator,
    branches: *BranchIndex,
    executable: []const u8,
    section: executable_layout.Section,
    refs: []const padding_patch.Reference,
    index: *const trace_intersections.Index,
    entries: *Entries,
    plan: *relocation.Plan,
) !void {
    var candidates: std.ArrayList(switch_length.Candidate) = .empty;
    defer candidates.deinit(allocator);
    var iterator = entries.iterator();
    while (iterator.next()) |item| {
        const entry = item.value_ptr;
        const length = item.key_ptr.len;
        if (entry.translation.len <= length or entry.ambiguous or entry.pointer_table or
            entry.relocated or entry.length_operand != null) continue;
        const address = section.address + entry.offset;
        var cursor = std.sort.lowerBound(padding_patch.Reference, refs, address, compareTarget);
        for (padding_patch.referencesFor(refs, &cursor, address, length + 1)) |ref| {
            if (ref.target != address or ref.kind != .rip_relative or ref.instruction_length != 7) continue;
            if (ref.source >= 3 and !index.touchesOtherOwner(ref.source - 3, 15, address)) {
                if (try switch_length.recognize(executable, ref, length)) |candidate|
                    try candidates.append(allocator, candidate);
            }
            const shared_candidate = try switch_length.recognizeSharedLength(executable, ref, length) orelse
                try switch_length.recognizeFallthroughSharedLength(executable, ref, length) orelse
                try switch_length.recognizeR15Length(executable, ref, length);
            if (shared_candidate) |candidate| {
                if (!index.touchesOtherOwner(ref.source, candidate.shared_arm_size, address)) try candidates.append(
                    allocator,
                    candidate,
                );
            }
        }
    }
    if (candidates.items.len == 0) return;
    try branches.markInlineBranchEntries(allocator, executable, switch_length.Candidate, candidates.items);
    for (candidates.items) |candidate| {
        const offset = section.offset + candidate.ref.target - section.address;
        const original = std.mem.sliceTo(executable[offset..], 0);
        const entry = entries.getPtr(original) orelse continue;
        if (entry.relocated) continue;
        var cursor = std.sort.lowerBound(padding_patch.Reference, refs, candidate.ref.target, compareTarget);
        const matching = padding_patch.referencesFor(refs, &cursor, candidate.ref.target, original.len + 1);
        entry.relocated = try plan.recordSwitchArm(
            candidate,
            executable,
            matching,
            index,
            original.len,
            entry.translation,
        );
    }
}

/// Finds both alternatives and commits their length and pointer changes together.
fn planPePairs(
    allocator: std.mem.Allocator,
    branches: *BranchIndex,
    executable: []const u8,
    section: executable_layout.Section,
    refs: []const padding_patch.Reference,
    entries: *Entries,
    plan: *relocation.Plan,
) !void {
    const data = executable[section.offset..][0..section.size];
    var candidates: std.ArrayList(pe_pair.Candidate) = .empty;
    defer candidates.deinit(allocator);
    var iterator = entries.iterator();
    while (iterator.next()) |item| {
        const entry = item.value_ptr;
        const original = item.key_ptr.*;
        if (entry.relocated or entry.ambiguous or entry.pointer_table or
            entry.length_operand != null or entry.shorten_at_nul) continue;
        const first = uniqueReference(refs, section.address + entry.offset, original.len) orelse continue;
        const choice = pe_pair.alternate(executable, first) orelse continue;
        if (choice.target < section.address or choice.target - section.address >= data.len) continue;
        const offset: usize = @intCast(choice.target - section.address);
        const alternate = std.mem.sliceTo(data[offset..], 0);
        if (alternate.len != original.len) continue;
        const other = entries.get(alternate) orelse continue;
        if (other.offset != offset or other.relocated or other.ambiguous or other.pointer_table or
            other.length_operand != null or other.shorten_at_nul) continue;
        const second = uniqueReference(refs, choice.target, alternate.len) orelse continue;
        if (try pe_pair.verify(executable, first, second, original.len)) |candidate|
            try candidates.append(allocator, candidate);
    }

    if (candidates.items.len == 0) return;
    try branches.markInlineBranchEntries(allocator, executable, pe_pair.Candidate, candidates.items);
    for (candidates.items) |candidate| {
        const first = entries.getPtr(std.mem.sliceTo(
            data[@intCast(candidate.first.target - section.address)..],
            0,
        )) orelse continue;
        const second = entries.getPtr(std.mem.sliceTo(
            data[@intCast(candidate.second.target - section.address)..],
            0,
        )) orelse continue;
        if (first.relocated or second.relocated) continue;
        if (!try plan.recordPePair(candidate, first.translation, second.translation)) continue;
        first.relocated = true;
        second.relocated = true;
    }
}

/// Plans both translations for a confirmed conditional pointer and length selection.
fn planPeCmovPairs(
    allocator: std.mem.Allocator,
    branches: *BranchIndex,
    executable: []const u8,
    section: executable_layout.Section,
    refs: []const padding_patch.Reference,
    entries: *Entries,
    plan: *relocation.Plan,
) !void {
    const data = executable[section.offset..][0..section.size];
    var candidates: std.ArrayList(pe_cmov.Candidate) = .empty;
    defer candidates.deinit(allocator);
    var iterator = entries.iterator();
    while (iterator.next()) |item| {
        const entry = item.value_ptr;
        const original = item.key_ptr.*;
        if (entry.relocated or entry.ambiguous or entry.pointer_table or
            entry.length_operand != null or entry.shorten_at_nul) continue;
        const first = uniqueReference(refs, section.address + entry.offset, original.len) orelse continue;
        const candidate = (try pe_cmov.recognize(executable, first, original.len)) orelse continue;
        if (candidate.alternate_target < section.address or
            candidate.alternate_target - section.address >= data.len) continue;
        const offset: usize = @intCast(candidate.alternate_target - section.address);
        const alternate = std.mem.sliceTo(data[offset..], 0);
        if (alternate.len != candidate.alternate_length) continue;
        const other = entries.get(alternate) orelse continue;
        if (other.offset != offset or other.relocated or other.ambiguous or other.pointer_table or
            other.length_operand != null or other.shorten_at_nul) continue;
        const second = uniqueReference(refs, candidate.alternate_target, alternate.len) orelse continue;
        if (second.source != candidate.alternate_source or second.source == first.source or
            second.target == first.target) continue;
        try candidates.append(allocator, candidate);
    }
    try branches.markInlineBranchEntries(allocator, executable, pe_cmov.Candidate, candidates.items);
    for (candidates.items) |candidate| {
        const first = entries.getPtr(std.mem.sliceTo(
            data[@intCast(candidate.first.target - section.address)..],
            0,
        )) orelse continue;
        const second = entries.getPtr(std.mem.sliceTo(
            data[@intCast(candidate.alternate_target - section.address)..],
            0,
        )) orelse continue;
        if (first.relocated or second.relocated) continue;
        if (!try plan.recordPeCmovPair(candidate, first.translation, second.translation)) continue;
        first.relocated = true;
        second.relocated = true;
    }
}

/// Returns the only reference when it addresses the complete literal.
fn uniqueReference(refs: []const padding_patch.Reference, address: u64, length: usize) ?padding_patch.Reference {
    var cursor = std.sort.lowerBound(padding_patch.Reference, refs, address, compareTarget);
    const matching = padding_patch.referencesFor(refs, &cursor, address, length + 1);
    return if (matching.len == 1 and matching[0].target == address) matching[0] else null;
}

/// Plans verified appends where both the inline copy and _M_mutate use the same literal.
fn planBranchMutations(
    allocator: std.mem.Allocator,
    branches: *BranchIndex,
    executable: []const u8,
    section: executable_layout.Section,
    refs: []const padding_patch.Reference,
    index: *const trace_intersections.Index,
    entries: *Entries,
    dictionary: *const Dictionary,
    plan: *relocation.Plan,
) !void {
    var candidates: std.ArrayList(mutation_copy.Candidate) = .empty;
    defer candidates.deinit(allocator);
    var iterator = entries.iterator();
    while (iterator.next()) |item| {
        const entry = item.value_ptr;
        const original = item.key_ptr.*;
        if (entry.relocated or entry.ambiguous or entry.length_operand != null or entry.translation.len <= original.len)
            continue;
        const address = section.address + entry.offset;
        var cursor = std.sort.lowerBound(padding_patch.Reference, refs, address, compareTarget);
        const matching = padding_patch.referencesFor(refs, &cursor, address, original.len + 1);
        if (matching.len != 1 or matching[0].target != address) continue;
        if (try mutation_copy.find(
            allocator,
            executable,
            section,
            matching[0],
            original,
            entry.translation,
            dictionary,
            index,
        )) |candidate|
            try candidates.append(allocator, candidate);
    }
    if (candidates.items.len == 0) return;
    try branches.markInlineBranchEntries(allocator, executable, mutation_copy.Candidate, candidates.items);
    for (candidates.items) |candidate| {
        if (candidate.blocked) continue;
        const offset: usize = @intCast(candidate.ref.target - section.address);
        const original = std.mem.sliceTo(executable[section.offset + offset ..][0 .. section.size - offset], 0);
        const entry = entries.getPtr(original) orelse continue;
        try plan.recordMutationCopy(candidate, entry.translation);
        entry.relocated = true;
    }
}

/// Protects full literals even when a table points at one of their interior bytes.
fn markTableEntries(section: executable_layout.Section, refs: []const padding_patch.Reference, entries: *Entries) void {
    var iterator = entries.iterator();
    while (iterator.next()) |item| {
        const entry = item.value_ptr;
        const address = section.address + entry.offset;
        var cursor = std.sort.lowerBound(padding_patch.Reference, refs, address, compareTarget);
        const matching = padding_patch.referencesFor(refs, &cursor, address, item.key_ptr.len);
        entry.pointer_table = padding_patch.hasPointerTableReference(matching);
    }
}

/// Plans all explicit length changes and verifies the remaining C-string consumers.
fn planShortening(
    allocator: std.mem.Allocator,
    executable: []const u8,
    refs: []const padding_patch.Reference,
    index: *const trace_intersections.Index,
    address: u64,
    old_length: usize,
    new_length: u32,
    imports: elf_relocation.CStringImports,
    shared_code: bool,
    edits: *std.ArrayList(ShorteningEdit),
) !bool {
    const is_elf = std.mem.startsWith(u8, executable, std.elf.MAGIC);
    if (refs.len == 0) return false;
    for (refs) |ref| {
        if (!isFullLiteralReference(ref, address)) return false;
        if (is_elf) {
            if (try elf_relocation.mutationLengths(
                executable,
                ref,
                index,
                address,
                old_length,
                new_length,
            )) |fields| {
                try edits.append(allocator, .{ .fields = fields, .length = new_length });
                continue;
            }
        }
        const operand = if (is_elf)
            (try padding_patch.elfReplaceLengthOperand(executable, ref, old_length)) orelse
                if (refs.len == 1 and !shared_code)
                    try padding_patch.elfLengthOperand(executable, ref, old_length)
                else
                    null
        else
            try padding_patch.peLengthOperand(executable, ref, old_length);
        if (operand) |edit| {
            if (index.touchesOtherOwner(edit.address, 4, address)) return false;
            try edits.append(allocator, .{ .fields = .{ .argument = edit.file_offset }, .length = new_length });
        } else if (!try usesNullTerminator(executable, is_elf, ref, imports)) return false;
    }
    return true;
}

/// Resolves platform imports for repeated C-string analysis.
pub fn findCStringImports(executable: []const u8) !elf_relocation.CStringImports {
    return if (std.mem.startsWith(u8, executable, std.elf.MAGIC))
        elf_relocation.findCStringImports(executable)
    else
        .{};
}

pub const CStringImports = elf_relocation.CStringImports;

/// Checks that every reference consumes the full literal through a recognized C-string call.
pub fn canShortenCString(
    executable: []const u8,
    refs: []const padding_patch.Reference,
    address: u64,
    old_length: usize,
    imports: elf_relocation.CStringImports,
) !bool {
    var cursor = std.sort.lowerBound(padding_patch.Reference, refs, address, compareTarget);
    const matching = padding_patch.referencesFor(refs, &cursor, address, old_length + 1);
    if (matching.len == 0) return false;
    const is_elf = std.mem.startsWith(u8, executable, std.elf.MAGIC);
    for (matching) |ref| {
        if (!isFullLiteralReference(
            ref,
            address,
        ) or !try usesNullTerminator(executable, is_elf, ref, imports)) return false;
    }
    return true;
}

/// Requires a direct reference to the start of the literal.
fn isFullLiteralReference(ref: padding_patch.Reference, address: u64) bool {
    return ref.kind == .rip_relative and ref.instruction_length == 7 and ref.target == address;
}

/// Checks the platform's calling convention and known null-terminated consumers.
fn usesNullTerminator(
    executable: []const u8,
    is_elf: bool,
    ref: padding_patch.Reference,
    imports: elf_relocation.CStringImports,
) !bool {
    return if (is_elf)
        elf_relocation.usesNullTerminatorWithImports(executable, ref, imports)
    else
        pe.usesNullTerminator(executable, ref.source, executable[ref.file_offset..][0..ref.code_remaining]);
}

/// Compares a literal address with the target of an ordered reference.
fn compareTarget(address: u64, ref: padding_patch.Reference) std.math.Order {
    return std.math.order(address, ref.target);
}

/// Plans verified references to shared literals and their suffixes.
fn planSuffixes(
    executable: []const u8,
    section: executable_layout.Section,
    refs: []const padding_patch.Reference,
    index: *const trace_intersections.Index,
    shared: *const std.AutoHashMap(u64, void),
    dictionary: *const Dictionary,
    plan: *relocation.Plan,
    imports: CStringImports,
    entries: *const Entries,
) !usize {
    const data = executable[section.offset..][0..section.size];
    var literals = std.mem.splitScalar(u8, data, 0);
    var offset: usize = 0;
    var cursor: usize = 0;
    var count: usize = 0;
    while (literals.next()) |text| {
        if (text.len == data.len - offset) break;
        defer offset += text.len + 1;
        const owner = section.address + offset;
        const references = padding_patch.referencesFor(refs, &cursor, owner, text.len);
        if (plan.pe_layout == null and references.len != 0 and references[references.len - 1].target != owner) {
            const entry = entries.get(text);
            const translate_parent = if (entry) |parent|
                !parent.ambiguous and !parent.relocated and !parent.shorten_at_nul and parent.offset == offset
            else
                false;
            const parent_written = if (entry) |parent|
                !parent.ambiguous and !parent.relocated and
                    (parent.translation.len <= text.len or parent.length_operand != null)
            else
                false;
            count += try planSharedElfReferences(
                executable,
                text,
                references,
                index,
                owner,
                dictionary,
                plan,
                imports,
                translate_parent,
                shared.contains(owner),
                parent_written,
            );
            continue;
        }
        if (shared.contains(owner)) continue;
        if (plan.pe_layout != null and padding_patch.hasPointerTableReference(references)) continue;
        // A suffix with further interior references does not establish one string span.
        var first = references.len;
        while (first > 0 and references[first - 1].target == references[references.len - 1].target) first -= 1;
        if (references.len == 0 or references[first].target == owner) continue;
        const address = references[first].target;
        const suffix = text[@intCast(address - owner)..];
        const translation = (try dictionary.get(.{ .original_string = suffix })) orelse continue;
        if (translation.len <= suffix.len) continue;
        if (try plan.record(
            executable,
            references[first..],
            index,
            owner,
            address,
            suffix.len,
            translation,
        )) count += 1;
    }
    return count;
}

/// Redirects confirmed uses of the parent and independently consumed ELF suffixes.
fn planSharedElfReferences(
    executable: []const u8,
    text: []const u8,
    refs: []const padding_patch.Reference,
    index: *const trace_intersections.Index,
    owner: u64,
    dictionary: *const Dictionary,
    plan: *relocation.Plan,
    imports: CStringImports,
    translate_parent: bool,
    shared_code: bool,
    parent_written: bool,
) !usize {
    var count: usize = 0;
    var cursor: usize = 0;
    while (cursor < refs.len) {
        const address = refs[cursor].target;
        const matching = padding_patch.referencesFor(refs, &cursor, address, 1);
        if (address == owner and !translate_parent) continue;
        const suffix = text[@intCast(address - owner)..];
        const translation = (try dictionary.get(.{ .original_string = suffix })) orelse continue;
        if (translation.len < suffix.len) {
            if (try plan.recordShortElfReferences(
                executable,
                matching,
                index,
                owner,
                suffix.len,
                translation,
                imports,
            )) count += 1;
        } else if (address != owner) {
            const longer = translation.len > suffix.len;
            const relocated = longer and !shared_code and cursor == refs.len and
                try plan.record(
                    executable,
                    matching,
                    index,
                    owner,
                    address,
                    suffix.len,
                    translation,
                );
            if (relocated or try plan.recordElfReplaceSuffix(
                executable,
                matching,
                index,
                owner,
                suffix.len,
                translation,
            ) or
                (longer and !parent_written and try plan.recordLongIndependentReferences(
                    executable,
                    matching,
                    index,
                    owner,
                    suffix.len,
                    translation,
                ))) count += 1;
        }
    }
    return count;
}

/// Checks whether any unique literal can shrink or grow in place with a verified length operand.
fn hasResizeCandidates(data: []const u8, entries: *const Entries) bool {
    var iterator = entries.iterator();
    while (iterator.next()) |item| {
        const entry = item.value_ptr.*;
        const old_length = item.key_ptr.len;
        if (!entry.ambiguous and (entry.translation.len < old_length or
            padding_patch.fits(data, entry.offset, old_length, entry.translation.len))) return true;
    }
    return false;
}

/// Collects instruction ranges reached from data literals and known ELF stack strings.
fn collectPaddingTraces(
    allocator: std.mem.Allocator,
    executable: []const u8,
    section: executable_layout.Section,
    is_elf: bool,
    refs: []const padding_patch.Reference,
    index: *trace_intersections.Index,
) !void {
    const data = executable[section.offset..][0..section.size];
    var literals = std.mem.splitScalar(u8, data, 0);
    var offset: usize = 0;
    var cursor: usize = 0;
    while (literals.next()) |text| {
        if (text.len == data.len - offset) break;
        defer offset += text.len + 1;
        const address = section.address + offset;
        for (padding_patch.referencesFor(refs, &cursor, address, text.len)) |ref| {
            if (ref.kind == .rip_relative)
                try index.collect(allocator, executable[ref.file_offset..][0..ref.code_remaining], ref.source, .{
                    .address = address,
                    .text = text,
                });
        }
    }
    if (is_elf) {
        const matches = try elf.findImmediateStrings(allocator, executable);
        defer allocator.free(matches);
        for (matches) |*match| {
            try index.collect(
                allocator,
                executable[match.code_file_offset..][0..match.code_bytes_remaining],
                match.code_address,
                .{ .address = match.code_address, .text = &.{} },
            );
        }
    }
}

/// Returns the string addresses whose traces share instruction bytes.
fn collectSharedAddresses(allocator: std.mem.Allocator, index: *trace_intersections.Index) !std.AutoHashMap(u64, void) {
    var shared = std.AutoHashMap(u64, void).init(allocator);
    errdefer shared.deinit();
    var overlaps = try index.intersections(allocator);
    defer overlaps.deinit();
    while (try overlaps.next()) |overlap| {
        for (overlap.owners) |owner| try shared.put(owner.address, {});
    }
    return shared;
}

test "patch_executable: patches unique literals in a moved section without changing terminators" {
    const pe_fixture = @import("executable/pe/pe_fixture.zig");
    const originals = "Hello\x00\x00\x00Game\x00\x00\x00\x00No\x00\x00Dup\x00Dup\x00empty\x00\x00\x00pr" ++
        "efixSuffix\x00Game\x00";
    const csv = "Hello,\x91\x92\r\nGame,Play\r\nNo,Long\r\nDup,OK\r\nempty,\r\nSuffix,Text";
    for ([_]usize{ 256, 289 }) |offset| {
        var bytes: [384]u8 = undefined;
        pe_fixture.build(&bytes, @intCast(offset), originals);
        const before = bytes;
        const stats = try patch(std.testing.allocator, &bytes, csv);
        try std.testing.expectEqualDeep(
            Stats{ .patched = 2, .shortened_with_spaces = 1, .too_long = 1, .ambiguous = 1 },
            stats,
        );
        try std.testing.expectEqual(@as(usize, 4), stats.total());
        try std.testing.expectEqual(@as(usize, 2), stats.skipped());
        try std.testing.expectEqualSlices(u8, before[0..offset], bytes[0..offset]);
        try std.testing.expectEqualSlices(
            u8,
            "\x91\x92   \x00\x00\x00Play\x00\x00\x00\x00No\x00\x00Dup\x00Dup\x00" ++
                "empty\x00\x00\x00prefixSuffix\x00Game\x00",
            bytes[offset..][0..originals.len],
        );
        try std.testing.expectEqualSlices(u8, before[offset + originals.len ..], bytes[offset + originals.len ..]);
    }
}

test "patch_executable: rejects a truncated string section before altering the image" {
    const pe_fixture = @import("executable/pe/pe_fixture.zig");
    var bytes: [264]u8 = undefined;
    pe_fixture.build(&bytes, 256, "Hello\x00");
    const before = bytes;
    try std.testing.expectError(error.InvalidExecutable, patch(std.testing.allocator, bytes[0..260], "Hello,Hi"));
    try std.testing.expectEqualSlices(u8, &before, &bytes);
}

test "patch_executable: finds an unaligned ELF literal using the section name table" {
    const elf_fixture = @import("executable/elf/elf_fixture.zig");
    const offset = 288;
    const strings = "\x00Hello\x00Game\x00";
    var bytes: [336]u8 = undefined;
    elf_fixture.build(&bytes, offset, strings);

    const stats = try patch(std.testing.allocator, &bytes, "Hello,Hi");
    try std.testing.expectEqualDeep(Stats{ .patched = 1, .shortened_with_spaces = 1 }, stats);
    try std.testing.expectEqualSlices(u8, "\x00Hi   \x00Game\x00", bytes[offset..][0..strings.len]);
}

test "patch_executable: applies both replacement types within their planned byte ranges" {
    var executable = "Other\x00Long\x00\x00\x00\x00!\x04\x00\x00\x00!".*;
    var entries = Entries.init(std.testing.allocator);
    defer entries.deinit();
    try entries.put("Other", .{ .translation = "OK", .offset = 0 });
    try entries.put("Long", .{ .translation = "Longer", .offset = 6, .length_operand = 15 });

    const stats = applyTranslations(&executable, executable[0..14], &entries);
    try std.testing.expectEqualDeep(
        Stats{ .patched = 2, .patched_with_padding = 1, .shortened_with_spaces = 1 },
        stats,
    );
    try std.testing.expectEqualSlices(u8, "OK   \x00Longer\x00\x00!\x06\x00\x00\x00!", &executable);
}

test "patch_executable: protects every PE table target while translating an isolated pointer target" {
    const pe_fixture = @import("executable/pe/pe_fixture.zig");
    var bytes: [768]u8 = undefined;
    try pe_fixture.buildPointerTable(&bytes);

    const stats = try patch(std.testing.allocator, &bytes, "One,Uno\nTwo,Dos\nThree,Third\nFour,Cinq");
    try std.testing.expectEqualDeep(Stats{ .patched = 1, .pointer_table = 3 }, stats);
    try std.testing.expectEqualSlices(u8, "One\x00Two\x00Three\x00\x00\x00Cinq\x00", bytes[512..533]);
}

test "patch_executable: splits a checked append from other references to a short suffix" {
    const allocator = std.testing.allocator;
    const lea = "\x48\x8d\x35\x00\x00\x00\x00";
    const executable = lea ++ lea;
    const owner = 0x2000;
    const refs = [_]padding_patch.Reference{
        .{ .kind = .rip_relative, .source = 0x1000, .file_offset = 0, .target = owner +
            1, .instruction_length = lea.len, .code_remaining = lea.len },
        .{ .kind = .rip_relative, .source = 0x1007, .file_offset = lea.len, .target = owner +
            1, .instruction_length = lea.len, .code_remaining = lea.len },
    };
    var dictionary = try load_csv_dictionary.loadFromBytes(allocator, " and , X ", .context_free);
    defer dictionary.deinit();
    var plan: relocation.Plan = .{ .allocator = allocator };
    defer plan.deinit();
    const index: trace_intersections.Index = .{};

    try plan.checked_appends.put(allocator, refs[0].source, 2);
    try std.testing.expectEqual(
        @as(usize, 0),
        try planSharedElfReferences(
            executable,
            "% and ",
            &refs,
            &index,
            owner,
            &dictionary,
            &plan,
            .{},
            true,
            false,
            false,
        ),
    );
    try plan.checked_appends.put(allocator, refs[0].source, 3);
    try std.testing.expectEqual(
        @as(usize, 1),
        try planSharedElfReferences(
            executable,
            "% and ",
            &refs,
            &index,
            owner,
            &dictionary,
            &plan,
            .{},
            true,
            false,
            false,
        ),
    );
    try std.testing.expectEqualSlices(u8, " X \x00", plan.payload.items);
    try std.testing.expectEqual(refs[0].source, plan.replacements.items[0].edits[0].reference.source);
}
