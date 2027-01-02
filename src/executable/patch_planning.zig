//! Plans translation edits against the original ELF or PE image.

const branch_index = @import("common/branch_index.zig");
const BranchIndex = branch_index.BranchIndex;
const std = @import("std");
const Dictionary = @import("../dictionary/Dictionary.zig");

const executable_layout = @import("common/executable_layout.zig");
const lua_protection = @import("common/lua_protection.zig");
const padding_patch = @import("common/padding_patch.zig");
const path_protection = @import("common/path_protection.zig");
const relocation = @import("common/relocation_patch.zig");
const trace_intersections = @import("common/trace_intersections.zig");
const xml_protection = @import("common/xml_protection.zig");
const elf = @import("elf/elf.zig");
const allocated_copy = @import("elf/elf_allocated_copy.zig");
const mutation_copy = @import("elf/elf_branch_mutation.zig");
const checked_append = @import("elf/elf_checked_append.zig");
const elf_function_cfg = @import("elf/elf_function_cfg.zig");
const inline_copy = @import("elf/elf_inline_copy.zig");
const elf_relocation = @import("elf/elf_relocation_patch.zig");
const elf_translation_section = @import("elf/elf_translation_section.zig");
const pe = @import("pe/pe.zig");
const pe_append = @import("pe/pe_append_copy.zig");
const pe_cmov = @import("pe/pe_cmov_length.zig");
const pe_heap = @import("pe/pe_heap_copy.zig");
const pe_immediate = @import("pe/pe_immediate_strings.zig");
const pe_inline = @import("pe/pe_inline_copy.zig");
const pe_menu = @import("pe/pe_menu_copy.zig");
const pe_pair = @import("pe/pe_paired_length.zig");
const switch_length = @import("pe/pe_switch_length.zig");
const x86_constants = @import("x86/x86_constants.zig");

const LiteralIterator = @import("common/LiteralIterator.zig");

/// Final classification assigned to a dictionary literal during patch planning.
pub const LiteralDecision = enum {
    ambiguous,
    pointer_table,
    relocated,
    protected_interior,
    protected_lua,
    protected_path,
    protected_xml,
    protected_import,
    protected_comparison,
    protected_consumer,
    resized,
    too_long,
    in_place,
};

const Entry = struct {
    translation: []const u8,
    offset: usize,
    ambiguous: bool = false,
    occurrences: usize = 1,
    pointer_table: bool = false,
    technical_table: bool = false,
    technical_table_external_ref: bool = false,
    protected_interior: bool = false,
    protected_lua: bool = false,
    protected_path: bool = false,
    protected_xml: bool = false,
    protected_import: bool = false,
    protected_comparison: bool = false,
    protected_consumer: bool = false,
    protected_lua_keyword: bool = false,
    protected_path_shared: bool = false,
    protected_xml_shared: bool = false,
    protected_import_shared: bool = false,
    length_operand: ?usize = null,
    relocated: bool = false,
    partial_payload_offset: ?usize = null,
    copied_in_text: bool = false,
    shorten_at_nul: bool = false,
    padding_operand_shared: bool = false,

    /// Returns whether in-place rewriting is forbidden due to Lua, path, XML, import, comparison, or consumer protection.
    pub fn isProtected(self: Entry) bool {
        return self.protected_lua or self.protected_path or self.protected_xml or self.protected_import or self.protected_comparison or self.protected_consumer;
    }

    /// Resolves the final action after all planning passes have updated this literal.
    pub fn decision(self: Entry, size: usize) LiteralDecision {
        if (self.ambiguous) return .ambiguous;
        if (self.relocated) return .relocated;
        if (self.protected_lua) return if (self.copied_in_text) .relocated else .protected_lua;
        if (self.protected_path) return if (self.copied_in_text) .relocated else .protected_path;
        if (self.protected_xml) return if (self.copied_in_text) .relocated else .protected_xml;
        if (self.protected_import) return if (self.copied_in_text) .relocated else .protected_import;
        if (self.protected_comparison) return if (self.copied_in_text) .relocated else .protected_comparison;
        if (self.protected_consumer) return if (self.copied_in_text) .relocated else .protected_consumer;
        if (self.technical_table) return if (self.copied_in_text) .relocated else .pointer_table;
        if (self.protected_interior) return if (self.copied_in_text) .relocated else .protected_interior;
        if (self.length_operand != null or self.shorten_at_nul) return .resized;
        if (self.translation.len <= size) return .in_place;
        if (self.copied_in_text) return .relocated;
        if (self.pointer_table) return .pointer_table;
        return .too_long;
    }

    /// Returns whether this entry should be written to the untranslated CSV report.
    pub fn shouldReportUntranslated(self: Entry, size: usize) bool {
        switch (self.decision(size)) {
            .relocated, .resized, .in_place => return false,
            .ambiguous,
            .pointer_table,
            .protected_interior,
            .protected_lua,
            .protected_path,
            .protected_xml,
            .protected_import,
            .protected_comparison,
            .protected_consumer,
            .too_long,
            => {},
        }
        if (self.isProtected() and !self.protected_lua_keyword and !self.protected_path_shared and !self.protected_xml_shared and !self.protected_import_shared) return false;
        if (self.technical_table and !self.technical_table_external_ref) return false;
        return true;
    }
};

pub const Entries = std.StringHashMap(Entry);

/// Searches complete null-delimited literals and records duplicate occurrences.
fn findLiterals(data: []const u8, alignment: usize, dictionary: *const Dictionary, entries: *Entries) !void {
    var literals: LiteralIterator = .{ .data = data, .alignment = alignment };
    while (literals.next()) |literal| {
        if (dictionary.entries.getEntry(.{ .original_string = literal.text })) |translation| {
            const item = try entries.getOrPut(translation.key_ptr.original_string);
            if (item.found_existing) {
                item.value_ptr.ambiguous = true;
                item.value_ptr.occurrences += 1;
            } else {
                item.value_ptr.* = .{ .translation = translation.value_ptr.*, .offset = literal.offset };
            }
        }
    }
}

/// Shared inputs for planning edits against the original executable.
pub const PatchPlanningContext = struct {
    branches: *BranchIndex,
    executable: []const u8,
    section: executable_layout.Section,
    dictionary: *const Dictionary,
};

/// Per-stage timing measurements collected during executable patching.
pub const Timings = struct {
    io: std.Io,
    dictionary: std.Io.Duration = .zero,
    literals: std.Io.Duration = .zero,
    references: std.Io.Duration = .zero,
    protection: std.Io.Duration = .zero,
    branches: std.Io.Duration = .zero,
    checked_append: std.Io.Duration = .zero,
    traces: std.Io.Duration = .zero,
    intersections: std.Io.Duration = .zero,
    planning: std.Io.Duration = .zero,
    extra_copies: std.Io.Duration = .zero,
    apply: std.Io.Duration = .zero,
};

/// Reads a monotonic timestamp when timing has been requested.
pub fn timestamp(timings: ?*const Timings) std.Io.Timestamp {
    return if (timings) |profile| .now(profile.io, .awake) else .zero;
}

const PlannedEdits = struct {
    extra_relocations: usize,
    append_edits: []const pe_append.Edit,
};

/// Retains references, traces, and imports from a planning pass for analysis reporting.
pub const AnalysisData = struct {
    refs: []const padding_patch.Reference = &.{},
    trace_index: trace_intersections.Index = .{},
    imports: CStringImports = .{},
    immediate_matches: []const elf.ImmediateString = &.{},

    /// Releases retained analysis buffers.
    pub fn deinit(self: *AnalysisData, allocator: std.mem.Allocator) void {
        allocator.free(self.refs);
        self.trace_index.deinit(allocator);
        allocator.free(self.immediate_matches);
    }
};

/// Plans edits before the image is mutated and returns the owned PE append edits.
fn planEdits(
    allocator: std.mem.Allocator,
    context: *const PatchPlanningContext,
    entries: *Entries,
    plan: *relocation.Plan,
    allow_relocation: bool,
    timings: ?*Timings,
    short_edits: *std.ArrayList(ShorteningEdit),
    immediate_edits: *std.ArrayList(pe_immediate.Edit),
    analysis_data: ?*AnalysisData,
) !PlannedEdits {
    const is_elf = std.mem.startsWith(u8, context.executable, std.elf.MAGIC);
    const can_relocate = if (is_elf)
        plan.elf_payload != null and plan.elf_payload.?.data_only != null
    else
        plan.pe_layout != null;
    const relocation_plan = if (allow_relocation and can_relocate) plan else null;
    var lua_protected: lua_protection.Protected = .{};
    defer lua_protected.deinit(allocator);
    var path_protected: path_protection.Protected = .{};
    defer path_protected.deinit(allocator);
    var xml_protected: xml_protection.Protected = .{};
    defer xml_protected.deinit(allocator);
    var elf_cfg_cache: elf_function_cfg.CfgCache = .empty;
    defer elf_cfg_cache.deinit(allocator);
    const extra_relocations = try planLiteralEdits(
        allocator,
        context,
        entries,
        relocation_plan,
        &plan.pe_cstring_cache,
        &plan.elf_cstring_cache,
        &elf_cfg_cache,
        allow_relocation and !is_elf,
        &lua_protected,
        &path_protected,
        &xml_protected,
        timings,
        short_edits,
        immediate_edits,
        analysis_data,
    );
    const extra_started = timestamp(timings);
    if (is_elf and relocation_plan != null) {
        try planInlineCopies(
            allocator,
            context,
            plan,
            &lua_protected,
            &path_protected,
            &xml_protected,
        );
        try planAllocatedCopies(
            allocator,
            context,
            plan,
            &lua_protected,
            &path_protected,
            &xml_protected,
            &elf_cfg_cache,
        );
        discardUnreachableMirrors(context, entries, plan);
    }
    if (plan.pe_layout != null) {
        const heap_copies = try pe_heap.find(
            allocator,
            context.branches,
            context.executable,
            context.section,
            context.dictionary,
        );
        defer allocator.free(heap_copies);
        for (heap_copies) |candidate| {
            const original = candidate.original;
            if (lua_protected.isLuaCode(candidate.address) or path_protected.isPathCode(candidate.address) or xml_protected.isXmlCode(candidate.address) or path_protection.isExplicitPath(original) or xml_protection.isExplicitXml(original)) continue;
            const translation = (try context.dictionary.get(.{ .original_string = original })) orelse continue;
            if (try plan.recordPeHeapCopy(candidate, translation)) {
                markCopiedInText(entries, original);
            }
        }
        try planPeInlineCopies(
            allocator,
            context,
            entries,
            plan,
            &lua_protected,
            &path_protected,
            &xml_protected,
        );
        try planPeMenuCopies(
            allocator,
            context,
            entries,
            plan,
            &lua_protected,
            &path_protected,
            &xml_protected,
        );
    }
    const append_edits = if (allow_relocation and !is_elf)
        try pe_append.plan(
            allocator,
            context.branches,
            context.executable,
            context.section,
            context.dictionary,
            if (plan.pe_layout) |layout| layout.has_code_header else false,
        )
    else
        @as([]pe_append.Edit, &.{});
    errdefer allocator.free(append_edits);
    var accepted: usize = 0;
    for (append_edits) |candidate| {
        var edit = candidate;
        const original = edit.original[0..edit.original_len];
        if (lua_protected.isLuaCode(edit.address) or path_protected.isPathCode(edit.address) or xml_protected.isXmlCode(edit.address) or path_protection.isExplicitPath(original) or xml_protection.isExplicitXml(original)) continue;
        if (!try plan.recordPeAppendPayload(&edit)) continue;
        if (edit.needsStub()) {
            if (!try plan.canRecordPeStub(edit.address, null, false)) continue;
            try plan.recordPeAppendStub(edit);
        }
        append_edits[accepted] = edit;
        accepted += 1;
        try plan.recordKey(original);
        markCopiedInText(entries, original);
    }
    var kept_immediate: usize = 0;
    for (immediate_edits.items) |edit| {
        if (plan.overlapsPeCopySpan(edit.file_offset)) continue;
        var overlaps_append = false;
        for (append_edits[0..accepted]) |ae| {
            if (edit.file_offset + 2 > ae.offset and edit.file_offset < ae.offset + ae.span) {
                overlaps_append = true;
                break;
            }
        }
        if (overlaps_append) continue;
        immediate_edits.items[kept_immediate] = edit;
        kept_immediate += 1;
        try plan.recordKey(edit.original_key);
        markCopiedInText(entries, edit.original_key);
    }
    immediate_edits.shrinkRetainingCapacity(kept_immediate);
    if (timings) |profile| profile.extra_copies = extra_started.durationTo(timestamp(timings));
    return .{
        .extra_relocations = extra_relocations,
        .append_edits = try allocator.realloc(append_edits, accepted),
    };
}

/// Summary counters for every literal outcome during patch planning.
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
    protected_interior: usize = 0,
    protected_lua: usize = 0,
    protected_path: usize = 0,
    protected_xml: usize = 0,
    protected_import: usize = 0,
    protected_comparison: usize = 0,
    protected_consumer: usize = 0,

    /// Counts final decisions for complete dictionary literals, including duplicate occurrences.
    pub fn fromLiterals(entries: *const Entries) Stats {
        var result: Stats = .{};
        var iterator = entries.iterator();
        while (iterator.next()) |item| {
            const entry = item.value_ptr;
            const size = item.key_ptr.len;
            switch (entry.decision(size)) {
                .ambiguous => result.ambiguous += entry.occurrences,
                .pointer_table => result.pointer_table += 1,
                .protected_interior => result.protected_interior += 1,
                .protected_lua => result.protected_lua += 1,
                .protected_path => result.protected_path += 1,
                .protected_xml => result.protected_xml += 1,
                .protected_import => result.protected_import += 1,
                .protected_comparison => result.protected_comparison += 1,
                .protected_consumer => result.protected_consumer += 1,
                .too_long => result.too_long += 1,
                .relocated => {
                    if (!entry.copied_in_text or entry.relocated) {
                        result.patched += 1;
                        result.relocated += 1;
                    }
                },
                .resized => {
                    result.patched += 1;
                    if (entry.translation.len > size) result.patched_with_padding += 1;
                    if (entry.translation.len < size) result.shortened_without_spaces += 1;
                },
                .in_place => {
                    result.patched += 1;
                    if (entry.translation.len < size) result.shortened_with_spaces += 1;
                },
            }
        }
        return result;
    }

    /// Returns the number of matched originals that were skipped.
    pub fn skipped(self: Stats) usize {
        return self.too_long + self.ambiguous + self.pointer_table +
            self.protected_interior + self.protected_lua + self.protected_path +
            self.protected_xml + self.protected_import + self.protected_comparison + self.protected_consumer;
    }

    /// Returns the total number of patched and skipped positions.
    pub fn total(self: Stats) usize {
        return self.patched + self.skipped();
    }
};

/// Owns the decisions and edit buffers for one read-only planning pass.
pub const PreparedPlan = struct {
    entries: Entries,
    relocation_plan: relocation.Plan,
    branches: BranchIndex,
    short_edits: std.ArrayList(ShorteningEdit) = .empty,
    immediate_edits: std.ArrayList(pe_immediate.Edit) = .empty,
    edits: PlannedEdits = .{ .extra_relocations = 0, .append_edits = &.{} },

    /// Plans against the original image; borrowed image and dictionary data must outlive the plan.
    pub fn init(
        allocator: std.mem.Allocator,
        executable: []const u8,
        section: executable_layout.Section,
        dictionary: *const Dictionary,
        allow_relocation: bool,
        timings: ?*Timings,
        coverage: ?*relocation.Coverage,
    ) !PreparedPlan {
        return initWithAnalysis(
            allocator,
            executable,
            section,
            dictionary,
            allow_relocation,
            timings,
            coverage,
            null,
        );
    }

    /// Plans against the original image and optionally retains analysis data for reporting.
    pub fn initWithAnalysis(
        allocator: std.mem.Allocator,
        executable: []const u8,
        section: executable_layout.Section,
        dictionary: *const Dictionary,
        allow_relocation: bool,
        timings: ?*Timings,
        coverage: ?*relocation.Coverage,
        analysis_data: ?*AnalysisData,
    ) !PreparedPlan {
        const is_elf = std.mem.startsWith(u8, executable, std.elf.MAGIC);
        var result: PreparedPlan = .{
            .entries = Entries.init(allocator),
            .relocation_plan = .{ .allocator = allocator, .coverage = coverage },
            .branches = .{ .collect = if (is_elf) elf.collectBranches else pe.collectBranches },
        };
        errdefer result.deinit();
        const data = executable[section.offset..][0..section.size];
        const literals_started = timestamp(timings);
        try findLiterals(data, section.literal_alignment, dictionary, &result.entries);
        if (allow_relocation) {
            if (is_elf) {
                result.relocation_plan.setElfPayload(executable);
            } else {
                result.relocation_plan.pe_layout = try pe.translationLayout(executable);
                result.relocation_plan.pe_source = executable;
            }
        }
        if (timings) |profile| profile.literals = literals_started.durationTo(timestamp(timings));
        result.edits = try planEdits(
            allocator,
            &.{ .branches = &result.branches, .executable = executable, .section = section, .dictionary = dictionary },
            &result.entries,
            &result.relocation_plan,
            allow_relocation,
            timings,
            &result.short_edits,
            &result.immediate_edits,
            analysis_data,
        );
        return result;
    }

    /// Counts all planned patches, including suffix and instruction-level edits.
    pub fn stats(self: *const PreparedPlan) Stats {
        const plan = &self.relocation_plan;
        const edits = self.edits;
        var result = Stats.fromLiterals(&self.entries);
        result.out_of_line_copies = plan.stub_count + plan.pe_append_stubs.items.len;
        const copied = plan.inline_copies.items.len + plan.allocated_copies.items.len +
            plan.pe_inline_copies.items.len + plan.pe_menu_copies.items.len + plan.pe_heap_copies.items.len;
        result.inline_copies = copied + plan.mutation_copies.items.len + edits.append_edits.len - result.out_of_line_copies;
        result.patched += edits.extra_relocations + copied + edits.append_edits.len + self.immediate_edits.items.len;
        result.relocated += edits.extra_relocations + copied;
        return result;
    }

    /// Releases all planning buffers without touching the input image.
    pub fn deinit(self: *PreparedPlan) void {
        const allocator = self.relocation_plan.allocator;
        allocator.free(self.edits.append_edits);
        self.short_edits.deinit(allocator);
        self.immediate_edits.deinit(allocator);
        self.relocation_plan.deinit();
        self.branches.deinit(allocator);
        self.entries.deinit();
    }
};

/// Relocates remaining long PE literals whose merged branches can be split via `.dfcp` stubs.
fn planPeBranchMutations(
    context: *const PatchPlanningContext,
    refs: []const padding_patch.Reference,
    index: *const trace_intersections.Index,
    entries: *Entries,
    plan: *relocation.Plan,
) !void {
    var iterator = entries.iterator();
    while (iterator.next()) |item| {
        const entry = item.value_ptr;
        if (entry.isProtected() or entry.ambiguous or entry.pointer_table) continue;
        if (entry.relocated and entry.partial_payload_offset == null) continue;
        if (entry.translation.len <= item.key_ptr.len) continue;
        const address = context.section.address + entry.offset;
        var cursor = std.sort.lowerBound(padding_patch.Reference, refs, address, compareTarget);
        const full = padding_patch.referencesFor(refs, &cursor, address, item.key_ptr.len);
        if (entry.partial_payload_offset) |payload_offset| {
            _ = try plan.recordRemainingPeBranchMutations(
                context.executable,
                full,
                index,
                address,
                item.key_ptr.len,
                payload_offset,
                entry.translation.len,
            );
        } else if (try plan.recordPeBranchMutations(
            context.executable,
            full,
            index,
            address,
            item.key_ptr.len,
            entry.translation,
        )) {
            entry.relocated = true;
        }
    }
}

/// Relocates equal-length 3-byte PE scalar `mov` + `movzx` copies for protected or partially relocated literals.
fn planPeEqualLengthScalarCopies(
    context: *const PatchPlanningContext,
    refs: []const padding_patch.Reference,
    index: *const trace_intersections.Index,
    entries: *Entries,
    plan: *relocation.Plan,
    lua_protected: *const lua_protection.Protected,
    path_protected: *const path_protection.Protected,
    xml_protected: *const xml_protection.Protected,
) !void {
    var iterator = entries.iterator();
    while (iterator.next()) |item| {
        const entry = item.value_ptr;
        if (entry.ambiguous or entry.pointer_table) continue;
        if (item.key_ptr.len != 3 or entry.translation.len != 3) continue;
        if (entry.isProtected() and !entry.protected_lua_keyword and !entry.protected_path_shared and !entry.protected_xml_shared and !entry.protected_import_shared) continue;
        if (!entry.relocated and !entry.protected_interior and !entry.isProtected()) continue;
        if (entry.relocated and entry.partial_payload_offset == null) continue;
        const address = context.section.address + entry.offset;
        var cursor = std.sort.lowerBound(padding_patch.Reference, refs, address, compareTarget);
        const full = padding_patch.referencesFor(refs, &cursor, address, 1);
        if (try plan.recordPeEqualLengthScalarCopies(
            context.executable,
            full,
            index,
            address,
            item.key_ptr.len,
            entry.translation,
            entry.partial_payload_offset,
            lua_protected,
            path_protected,
            xml_protected,
        )) {
            entry.relocated = true;
        }
    }
}

/// Looks up translations for verified literals assembled in ELF instructions.
fn planInlineCopies(
    allocator: std.mem.Allocator,
    context: *const PatchPlanningContext,
    plan: *relocation.Plan,
    lua_protected: *const lua_protection.Protected,
    path_protected: *const path_protection.Protected,
    xml_protected: *const xml_protection.Protected,
) !void {
    const candidates = try inline_copy.find(allocator, context.branches, context.executable, context.section);
    defer allocator.free(candidates);
    for (candidates) |candidate| {
        const original = candidate.original[0..candidate.original_len];
        if (lua_protected.isLuaCode(candidate.address) or path_protected.isPathCode(candidate.address) or xml_protected.isXmlCode(candidate.address) or path_protection.isExplicitPath(original) or xml_protection.isExplicitXml(original)) continue;
        const translation = (try context.dictionary.get(.{ .original_string = original })) orelse continue;
        _ = try plan.recordInlineCopy(candidate, translation);
    }
}

/// Looks up short translations for verified heap-backed ELF string objects.
fn planAllocatedCopies(
    allocator: std.mem.Allocator,
    context: *const PatchPlanningContext,
    plan: *relocation.Plan,
    lua_protected: *const lua_protection.Protected,
    path_protected: *const path_protection.Protected,
    xml_protected: *const xml_protection.Protected,
    elf_cfg_cache: *elf_function_cfg.CfgCache,
) !void {
    const candidates = try allocated_copy.findWithCfgCache(
        allocator,
        context.branches,
        context.executable,
        context.section,
        context.dictionary,
        elf_cfg_cache,
    );
    defer allocator.free(candidates);
    for (candidates) |candidate| {
        if (lua_protected.isLuaCode(candidate.address) or path_protected.isPathCode(candidate.address) or xml_protected.isXmlCode(candidate.address) or path_protection.isExplicitPath(candidate.original) or xml_protection.isExplicitXml(candidate.original)) continue;
        const translation = (try context.dictionary.get(.{ .original_string = candidate.original })) orelse continue;
        _ = try plan.recordAllocatedCopy(candidate, translation);
    }
}

/// Marks a matched `.rdata` entry as covered by a `.text` copy so it is not reported as `too_long`.
/// Consistent with partial relocations, any verified `.text` copy suppresses `--untranslated` for the key.
fn markCopiedInText(entries: *Entries, original: []const u8) void {
    if (entries.getPtr(original)) |entry| {
        entry.copied_in_text = true;
    }
}

/// Looks up translations for verified PE inline string objects.
fn planPeInlineCopies(
    allocator: std.mem.Allocator,
    context: *const PatchPlanningContext,
    entries: *Entries,
    plan: *relocation.Plan,
    lua_protected: *const lua_protection.Protected,
    path_protected: *const path_protection.Protected,
    xml_protected: *const xml_protection.Protected,
) !void {
    const candidates = try pe_inline.find(
        allocator,
        context.branches,
        context.executable,
        context.section,
        context.dictionary,
    );
    defer allocator.free(candidates);
    for (candidates) |candidate| {
        const original = candidate.original[0..candidate.original_len];
        if (lua_protected.isLuaCode(candidate.address) or path_protected.isPathCode(candidate.address) or xml_protected.isXmlCode(candidate.address) or path_protection.isExplicitPath(original) or xml_protection.isExplicitXml(original)) continue;
        const translation = (try context.dictionary.get(.{ .original_string = original })) orelse continue;
        if (try plan.recordPeInlineCopy(candidate, translation)) {
            markCopiedInText(entries, original);
        }
    }
}

/// Looks up translations for verified copies into the PE menu scratch buffer.
fn planPeMenuCopies(
    allocator: std.mem.Allocator,
    context: *const PatchPlanningContext,
    entries: *Entries,
    plan: *relocation.Plan,
    lua_protected: *const lua_protection.Protected,
    path_protected: *const path_protection.Protected,
    xml_protected: *const xml_protection.Protected,
) !void {
    const candidates = try pe_menu.find(allocator, context.branches, context.executable, context.section);
    defer allocator.free(candidates);
    for (candidates) |candidate| {
        const original = candidate.original[0..candidate.original_len];
        if (lua_protected.isLuaCode(candidate.address) or path_protected.isPathCode(candidate.address) or xml_protected.isXmlCode(candidate.address) or path_protection.isExplicitPath(original) or xml_protection.isExplicitXml(original)) continue;
        const translation = (try context.dictionary.get(.{ .original_string = original })) orelse continue;
        if (try plan.recordPeMenuCopy(candidate, translation)) {
            markCopiedInText(entries, original);
        }
    }
}

/// Planned update to a relocated string's stored length fields.
pub const ShorteningEdit = struct { fields: padding_patch.RelocationLengths, length: u32 };

/// Populates `AnalysisData` with trace intersections when no resizing or relocation edits are needed.
fn populateAnalysisOnlyData(
    allocator: std.mem.Allocator,
    executable: []const u8,
    section: executable_layout.Section,
    is_elf: bool,
    refs: []const padding_patch.Reference,
    imports: CStringImports,
    keep_refs: *bool,
    analysis_data: ?*AnalysisData,
) !void {
    const out = analysis_data orelse return;
    out.refs = refs;
    out.imports = imports;
    keep_refs.* = true;
    try collectPaddingTraces(
        allocator,
        executable,
        section,
        is_elf,
        refs,
        &out.trace_index,
        &out.immediate_matches,
    );
}

/// Plans format-specific relocations (ELF branch mutations/long literals or PE switch/pair/branch edits).
fn planFormatSpecificRelocations(
    allocator: std.mem.Allocator,
    context: *const PatchPlanningContext,
    is_elf: bool,
    refs: []const padding_patch.Reference,
    index: *const trace_intersections.Index,
    shared: *const std.AutoHashMap(u64, void),
    imports: CStringImports,
    entries: *Entries,
    analysis: *const LiteralAnalysis,
    plan: *relocation.Plan,
    elf_cfg_cache: *elf_function_cfg.CfgCache,
    lua_protected: *const lua_protection.Protected,
    path_protected: *const path_protection.Protected,
    xml_protected: *const xml_protection.Protected,
    import_addresses: []const u64,
) !usize {
    if (is_elf) {
        if (plan.allowsElfCode()) {
            try planBranchMutations(
                allocator,
                context,
                refs,
                index,
                entries,
                plan,
                elf_cfg_cache,
            );
        }
        try planElfRemainingLongLiterals(context, analysis, entries, plan);
        return planSuffixes(
            allocator,
            context,
            refs,
            index,
            shared,
            plan,
            imports,
            entries,
            lua_protected,
            path_protected,
            xml_protected,
            import_addresses,
        );
    }

    try planSwitchArms(
        allocator,
        context,
        refs,
        index,
        entries,
        plan,
    );
    try planPePairs(
        allocator,
        context,
        refs,
        entries,
        plan,
    );
    try planPeCmovPairs(
        allocator,
        context,
        refs,
        entries,
        plan,
    );
    const selected = try planPeSetccPairs(
        allocator,
        context,
        refs,
        plan,
        lua_protected,
        path_protected,
        xml_protected,
        import_addresses,
    );
    try planPeBranchMutations(
        context,
        refs,
        index,
        entries,
        plan,
    );
    try planPeEqualLengthScalarCopies(
        context,
        refs,
        index,
        entries,
        plan,
        lua_protected,
        path_protected,
        xml_protected,
    );
    return selected + try planSuffixes(
        allocator,
        context,
        refs,
        index,
        shared,
        plan,
        imports,
        entries,
        lua_protected,
        path_protected,
        xml_protected,
        import_addresses,
    );
}

/// Plans code and data edits against the original bytes before any writes.
fn planLiteralEdits(
    allocator: std.mem.Allocator,
    context: *const PatchPlanningContext,
    entries: *Entries,
    relocation_plan: ?*relocation.Plan,
    pe_cache: ?*pe.CStringClassificationCache,
    elf_cache: ?*elf_relocation.CStringCache,
    elf_cfg_cache: *elf_function_cfg.CfgCache,
    needs_lua_protection: bool,
    lua_protected: *lua_protection.Protected,
    path_protected: *path_protection.Protected,
    xml_protected: *xml_protection.Protected,
    timings: ?*Timings,
    short_edits: *std.ArrayList(ShorteningEdit),
    immediate_edits: *std.ArrayList(pe_immediate.Edit),
    analysis_data: ?*AnalysisData,
) !usize {
    const branches = context.branches;
    const executable = context.executable;
    const section = context.section;
    const dictionary = context.dictionary;
    const data = executable[section.offset..][0..section.size];
    const is_elf = std.mem.startsWith(u8, executable, std.elf.MAGIC);
    const needs_resize = relocation_plan != null or hasResizeCandidates(data, entries);
    const may_have_pe_immediate = !is_elf and dictionary.entries.count() != 0;
    if (relocation_plan == null and entries.count() == 0 and !needs_lua_protection and !may_have_pe_immediate and analysis_data == null) return 0;

    var started = timestamp(timings);
    var direct_branches: std.ArrayList(branch_index.DirectBranch) = .empty;
    defer direct_branches.deinit(allocator);
    const refs = try padding_patch.collectReferencesBranchesAndStarts(
        allocator,
        executable,
        section,
        is_elf,
        if (is_elf or relocation_plan != null) &direct_branches else null,
        if (is_elf) &branches.text_instruction_starts else null,
    );
    var keep_refs = false;
    defer if (!keep_refs) allocator.free(refs);
    if (timings) |profile| profile.references = started.durationTo(timestamp(timings));

    started = timestamp(timings);
    lua_protected.* = try lua_protection.findProtected(allocator, executable, section, refs);
    path_protected.* = try path_protection.findProtected(
        allocator,
        executable,
        section,
        is_elf,
        refs,
    );
    xml_protected.* = try xml_protection.findProtected(
        allocator,
        executable,
        section,
        is_elf,
        refs,
    );
    if (relocation_plan == null and entries.count() == 0) {
        if (!is_elf and context.dictionary.entries.count() != 0) {
            try collectPeImmediateEdits(
                allocator,
                executable,
                context.dictionary,
                lua_protected,
                path_protected,
                xml_protected,
                immediate_edits,
            );
        }
        if (analysis_data != null) {
            try populateAnalysisOnlyData(
                allocator,
                executable,
                section,
                is_elf,
                refs,
                try findCStringImports(executable),
                &keep_refs,
                analysis_data,
            );
        }
        return 0;
    }

    const imports = try findCStringImports(executable);
    const import_addresses = if (!is_elf) try pe.collectImportStringAddresses(allocator, executable) else &.{};
    defer if (import_addresses.len != 0) allocator.free(import_addresses);
    const debug_ranges = if (!is_elf) try pe.collectDebugRanges(allocator, executable) else &.{};
    defer if (debug_ranges.len != 0) allocator.free(debug_ranges);
    markLuaProtectedEntries(
        section,
        lua_protected,
        path_protected,
        xml_protected,
        refs,
        entries,
    );
    markPathProtectedEntries(
        section,
        lua_protected,
        path_protected,
        xml_protected,
        refs,
        entries,
    );
    markXmlProtectedEntries(
        section,
        lua_protected,
        path_protected,
        xml_protected,
        refs,
        entries,
    );
    markImportProtectedEntries(
        section,
        import_addresses,
        debug_ranges,
        lua_protected,
        path_protected,
        xml_protected,
        refs,
        entries,
    );
    try markLuaFieldLookups(
        allocator,
        executable,
        section,
        is_elf,
        imports,
        refs,
        entries,
        pe_cache,
    );
    markTableEntries(section, is_elf, refs, entries);
    markAmbiguousExternalRefs(
        data,
        section,
        lua_protected,
        path_protected,
        xml_protected,
        import_addresses,
        refs,
        entries,
    );
    if (timings) |profile| profile.protection = started.durationTo(timestamp(timings));
    if (!needs_resize) {
        if (!is_elf) {
            try collectPeImmediateEdits(
                allocator,
                executable,
                context.dictionary,
                lua_protected,
                path_protected,
                xml_protected,
                immediate_edits,
            );
        }
        try populateAnalysisOnlyData(
            allocator,
            executable,
            section,
            is_elf,
            refs,
            imports,
            &keep_refs,
            analysis_data,
        );
        return 0;
    }

    started = timestamp(timings);
    if (is_elf or (relocation_plan != null and section.size != 0)) try branches.adopt(allocator, &direct_branches);
    if (timings) |profile| profile.branches = started.durationTo(timestamp(timings));

    if (relocation_plan) |plan| {
        started = timestamp(timings);
        if (is_elf) try checked_append.plan(
            allocator,
            branches,
            executable,
            section,
            dictionary,
            plan,
        );
        if (timings) |profile| profile.checked_append = started.durationTo(timestamp(timings));
    }

    var index: trace_intersections.Index = .{};
    var keep_index = false;
    defer if (!keep_index) index.deinit(allocator);
    started = timestamp(timings);
    try collectPaddingTraces(
        allocator,
        executable,
        section,
        is_elf,
        refs,
        &index,
        if (analysis_data) |out| &out.immediate_matches else null,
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

    if (relocation_plan) |plan| {
        plan.branches = branches.branches orelse &.{};
        plan.elf_relocation_imports = .{
            .strlen = imports.strlen,
            .allocate = imports.allocate,
            .delete_sized = imports.delete_sized,
            .memcpy = imports.memcpy,
            .memmove = imports.memmove,
            .ostream_insert = imports.ostream_insert,
            .counted_ostream_insert = imports.counted_ostream_insert,
            .errorlog_string = imports.errorlog_string,
            .throw_length_error = imports.throw_length_error,
        };
    }

    const analysis: LiteralAnalysis = .{
        .refs = refs,
        .index = &index,
        .shared = &shared,
        .imports = imports,
        .is_elf = is_elf,
        .lua_protected = lua_protected,
        .path_protected = path_protected,
        .xml_protected = xml_protected,
        .pe_cache = pe_cache,
        .elf_cache = elf_cache,
    };
    var iterator = entries.iterator();
    while (iterator.next()) |item| {
        try planLiteralEdit(
            allocator,
            context,
            item.value_ptr,
            item.key_ptr.len,
            &analysis,
            relocation_plan,
            short_edits,
        );
    }

    const extra_relocations = if (relocation_plan) |plan|
        try planFormatSpecificRelocations(
            allocator,
            context,
            is_elf,
            refs,
            &index,
            &shared,
            imports,
            entries,
            &analysis,
            plan,
            elf_cfg_cache,
            lua_protected,
            path_protected,
            xml_protected,
            import_addresses,
        )
    else
        0;

    if (!is_elf) {
        try collectPeImmediateEdits(
            allocator,
            executable,
            context.dictionary,
            lua_protected,
            path_protected,
            xml_protected,
            immediate_edits,
        );
    }

    if (analysis_data) |out| {
        out.refs = refs;
        out.trace_index = index;
        out.imports = imports;
        keep_refs = true;
        keep_index = true;
    }
    return extra_relocations;
}

/// Discovers equal-length 2-byte PE immediate edits.
fn collectPeImmediateEdits(
    allocator: std.mem.Allocator,
    executable: []const u8,
    dictionary: *const Dictionary,
    lua_protected: *const lua_protection.Protected,
    path_protected: *const path_protection.Protected,
    xml_protected: *const xml_protection.Protected,
    immediate_edits: *std.ArrayList(pe_immediate.Edit),
) !void {
    const imm_edits = try pe_immediate.findEqualLengthEdits(
        allocator,
        executable,
        dictionary,
        lua_protected,
        path_protected,
        xml_protected,
    );
    defer allocator.free(imm_edits);
    try immediate_edits.appendSlice(allocator, imm_edits);
}

const LiteralAnalysis = struct {
    refs: []const padding_patch.Reference,
    index: *const trace_intersections.Index,
    shared: *const std.AutoHashMap(u64, void),
    imports: CStringImports,
    is_elf: bool,
    lua_protected: *const lua_protection.Protected,
    path_protected: *const path_protection.Protected,
    xml_protected: *const xml_protection.Protected,
    pe_cache: ?*pe.CStringClassificationCache = null,
    elf_cache: ?*elf_relocation.CStringCache = null,
};

/// Plans shortening or relocation for one literal and records the outcome on its entry.
fn planLiteralEdit(
    allocator: std.mem.Allocator,
    context: *const PatchPlanningContext,
    entry: *Entry,
    old_length: usize,
    analysis: *const LiteralAnalysis,
    relocation_plan: ?*relocation.Plan,
    short_edits: *std.ArrayList(ShorteningEdit),
) !void {
    const executable = context.executable;
    const section = context.section;
    const address = section.address + entry.offset;
    const refs = analysis.refs;
    const index = analysis.index;
    if (entry.isProtected()) {
        if ((entry.protected_lua_keyword or entry.protected_path_shared or entry.protected_xml_shared or entry.protected_import_shared) and !entry.ambiguous) {
            if (relocation_plan) |plan| {
                var cursor = std.sort.lowerBound(padding_patch.Reference, refs, address, compareTarget);
                const full = padding_patch.referencesFor(refs, &cursor, address, 1);
                entry.relocated = try plan.recordIndependentCodeReferences(
                    executable,
                    full,
                    index,
                    address,
                    old_length,
                    entry.translation,
                    analysis.lua_protected,
                    analysis.path_protected,
                    analysis.xml_protected,
                );
                if (entry.relocated) {
                    const last = plan.replacements.items[plan.replacements.items.len - 1];
                    if (last.edits.len < full.len) entry.partial_payload_offset = last.payload_offset;
                }
            }
        }
        return;
    }
    if (entry.ambiguous) return;
    if (entry.pointer_table) {
        if (entry.technical_table or entry.translation.len > old_length) {
            if (relocation_plan) |plan| {
                var cursor = std.sort.lowerBound(padding_patch.Reference, refs, address, compareTarget);
                const full = padding_patch.referencesFor(refs, &cursor, address, 1);
                entry.relocated = try plan.recordIndependentCodeReferences(
                    executable,
                    full,
                    index,
                    address,
                    old_length,
                    entry.translation,
                    analysis.lua_protected,
                    analysis.path_protected,
                    analysis.xml_protected,
                );
            }
        }
        return;
    }
    if (entry.protected_interior) {
        if (relocation_plan) |plan| {
            var cursor = std.sort.lowerBound(padding_patch.Reference, refs, address, compareTarget);
            const full = padding_patch.referencesFor(refs, &cursor, address, 1);
            entry.relocated = try plan.recordIndependentCodeReferences(
                executable,
                full,
                index,
                address,
                old_length,
                entry.translation,
                analysis.lua_protected,
                analysis.path_protected,
                analysis.xml_protected,
            );
            if (entry.relocated) {
                const last = plan.replacements.items[plan.replacements.items.len - 1];
                if (last.edits.len < full.len) entry.partial_payload_offset = last.payload_offset;
            }
        }
        return;
    }
    if (entry.translation.len == old_length) return;
    const is_elf = analysis.is_elf;
    const shared_code = analysis.shared.contains(address);
    if (entry.translation.len < old_length) {
        var cursor = std.sort.lowerBound(padding_patch.Reference, refs, address, compareTarget);
        const matching = padding_patch.referencesFor(refs, &cursor, address, old_length + 1);
        const edit_count = short_edits.items.len;
        if (try planShortening(
            allocator,
            executable,
            matching,
            index,
            address,
            old_length,
            @intCast(entry.translation.len),
            analysis.imports,
            context.branches.branches orelse &.{},
            short_edits,
            analysis.pe_cache,
            analysis.elf_cache,
        )) {
            entry.shorten_at_nul = true;
        } else {
            short_edits.shrinkRetainingCapacity(edit_count);
        }
        return;
    }
    if (relocation_plan) |plan| {
        var cursor = std.sort.lowerBound(padding_patch.Reference, refs, address, compareTarget);
        const full = padding_patch.referencesFor(refs, &cursor, address, 1);
        if (full.len != 0 and cursor < refs.len and refs[cursor].target - address <= old_length) {
            // Keep the source bytes for interior consumers and redirect only independent full-string uses.
            entry.relocated = try plan.recordLongIndependentReferences(
                executable,
                full,
                index,
                address,
                old_length,
                entry.translation,
            );
            if (entry.relocated) {
                const last = plan.replacements.items[plan.replacements.items.len - 1];
                if (last.edits.len < full.len) entry.partial_payload_offset = last.payload_offset;
            }
            if (is_elf or entry.relocated) return;
        }
    }
    if (entry.protected_interior or (shared_code and (is_elf or relocation_plan == null))) return;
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
                return;
            }
            entry.padding_operand_shared = true;
        }
    }
    if (relocation_plan) |plan| {
        var cursor = std.sort.lowerBound(padding_patch.Reference, refs, address, compareTarget);
        const matching = padding_patch.referencesFor(refs, &cursor, address, old_length + 1);
        entry.relocated = try plan.record(
            executable,
            matching,
            index,
            address,
            address,
            old_length,
            entry.translation,
        );
        if (!entry.relocated) {
            // Some references are unverified: redirect the verified ones and keep the source bytes for the rest.
            cursor = std.sort.lowerBound(padding_patch.Reference, refs, address, compareTarget);
            const full = padding_patch.referencesFor(refs, &cursor, address, 1);
            entry.relocated = try plan.recordLongIndependentReferences(
                executable,
                full,
                index,
                address,
                old_length,
                entry.translation,
            );
            if (entry.relocated) {
                const last = plan.replacements.items[plan.replacements.items.len - 1];
                if (last.edits.len < full.len) entry.partial_payload_offset = last.payload_offset;
            }
            if (!entry.relocated and !is_elf and plan.coverage != null) {
                const original = executable[section.offset + entry.offset ..][0..old_length];
                for (matching) |ref| {
                    const assessment = try relocation.assessPeTargetCached(
                        &plan.pe_cstring_cache,
                        plan.allocator,
                        executable,
                        ref,
                        index,
                        address,
                        address,
                        old_length,
                        plan.branches,
                    );
                    if (assessment != .supported) {
                        try plan.recordRejection(original, ref.source, "pe_relocation", @tagName(assessment));
                    }
                }
            }
        }
    }
}

/// Redirects verified assignments and independent uses left over after full-literal planning.
fn planElfRemainingLongLiterals(
    context: *const PatchPlanningContext,
    analysis: *const LiteralAnalysis,
    entries: *Entries,
    plan: *relocation.Plan,
) !void {
    const executable = context.executable;
    const section = context.section;
    const refs = analysis.refs;
    const index = analysis.index;
    var iterator = entries.iterator();
    while (iterator.next()) |item| {
        const entry = item.value_ptr;
        const old_length = item.key_ptr.len;
        if (entry.relocated or entry.ambiguous or entry.isProtected() or entry.length_operand != null or (!entry.protected_interior and entry.translation.len <= old_length)) continue;
        const address = section.address + entry.offset;
        var cursor = std.sort.lowerBound(padding_patch.Reference, refs, address, compareTarget);
        const matching = padding_patch.referencesFor(refs, &cursor, address, 1);
        entry.relocated = try plan.recordElfAssignmentsAndReplacements(
            executable,
            matching,
            index,
            address,
            old_length,
            entry.translation,
        );
        if (!entry.relocated and analysis.shared.contains(address)) {
            entry.relocated = try plan.recordLongIndependentReferences(
                executable,
                matching,
                index,
                address,
                old_length,
                entry.translation,
            );
        }
    }
}

/// Relocates longer literals in branches with a verified inherited length.
fn planSwitchArms(
    allocator: std.mem.Allocator,
    context: *const PatchPlanningContext,
    refs: []const padding_patch.Reference,
    index: *const trace_intersections.Index,
    entries: *Entries,
    plan: *relocation.Plan,
) !void {
    const branches = context.branches;
    const executable = context.executable;
    const section = context.section;
    var candidates: std.ArrayList(switch_length.Candidate) = .empty;
    defer candidates.deinit(allocator);
    var iterator = entries.iterator();
    while (iterator.next()) |item| {
        const entry = item.value_ptr;
        const length = item.key_ptr.len;
        const needs_relocation = entry.translation.len > length or (entry.translation.len < length and !entry.shorten_at_nul);
        if (!needs_relocation or entry.ambiguous or entry.isProtected() or entry.pointer_table or entry.protected_interior or entry.relocated or entry.length_operand != null) continue;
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
                try switch_length.recognizeTemporaryLength(executable, ref, length) orelse
                try switch_length.recognizeBeforeLength(executable, ref, length) orelse
                try switch_length.recognizeAfterLength(executable, ref, length) orelse
                try switch_length.recognizeChoiceFallthrough(executable, ref, length);
            if (shared_candidate) |candidate| {
                const start = ref.source - candidate.prefix_size;
                const overwritten_owner = if (candidate.choice_guard) |guard| guard.overwritten_owner else null;
                if (!index.touchesOtherOwnerExcept(start, candidate.shared_arm_size, address, overwritten_owner))
                    try candidates.append(allocator, candidate);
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
    context: *const PatchPlanningContext,
    refs: []const padding_patch.Reference,
    entries: *Entries,
    plan: *relocation.Plan,
) !void {
    const branches = context.branches;
    const executable = context.executable;
    const section = context.section;
    const data = executable[section.offset..][0..section.size];
    var candidates: std.ArrayList(pe_pair.Candidate) = .empty;
    defer candidates.deinit(allocator);
    var iterator = entries.iterator();
    while (iterator.next()) |item| {
        const entry = item.value_ptr;
        const original = item.key_ptr.*;
        if (entry.relocated or entry.ambiguous or entry.isProtected() or entry.pointer_table or entry.length_operand != null or entry.shorten_at_nul) continue;
        const first = uniqueReference(refs, section.address + entry.offset, original.len) orelse continue;
        const choice = pe_pair.alternate(executable, first) orelse continue;
        if (choice.target < section.address or choice.target - section.address >= data.len) continue;
        const offset: usize = @intCast(choice.target - section.address);
        const alternate = std.mem.sliceTo(data[offset..], 0);
        if (alternate.len != original.len) continue;
        const other = entries.get(alternate) orelse continue;
        if (other.offset != offset or other.relocated or other.ambiguous or other.isProtected() or other.pointer_table or other.length_operand != null or other.shorten_at_nul) continue;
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
    context: *const PatchPlanningContext,
    refs: []const padding_patch.Reference,
    entries: *Entries,
    plan: *relocation.Plan,
) !void {
    const branches = context.branches;
    const executable = context.executable;
    const section = context.section;
    const data = executable[section.offset..][0..section.size];
    var candidates: std.ArrayList(pe_cmov.Candidate) = .empty;
    defer candidates.deinit(allocator);
    var iterator = entries.iterator();
    while (iterator.next()) |item| {
        const entry = item.value_ptr;
        const original = item.key_ptr.*;
        if (entry.relocated or entry.ambiguous or entry.isProtected() or entry.pointer_table or entry.length_operand != null or entry.shorten_at_nul) continue;
        const first = uniqueReference(refs, section.address + entry.offset, original.len) orelse continue;
        const candidate = (try pe_cmov.recognize(executable, first, original.len)) orelse continue;
        if (candidate.alternate_target < section.address or candidate.alternate_target - section.address >= data.len) continue;
        const offset: usize = @intCast(candidate.alternate_target - section.address);
        const alternate = std.mem.sliceTo(data[offset..], 0);
        if (alternate.len != candidate.alternate_length) continue;
        const other = entries.get(alternate) orelse continue;
        if (other.offset != offset or other.relocated or other.ambiguous or other.isProtected() or other.pointer_table or other.length_operand != null or other.shorten_at_nul) continue;
        const second = uniqueReference(refs, candidate.alternate_target, alternate.len) orelse continue;
        if (second.source != candidate.alternate_source or second.source == first.source or second.target == first.target) continue;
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

/// Returns a complete literal at the requested address in the string section.
pub fn literalAt(data: []const u8, section_address: u64, address: u64) ?[]const u8 {
    if (address < section_address or address - section_address >= data.len) return null;
    const start: usize = @intCast(address - section_address);
    const end = std.mem.indexOfScalarPos(u8, data, start, 0) orelse return null;
    return data[start..end];
}

/// Finds SETcc alternatives whose original lengths match both literals.
pub fn findPeSetccPairs(
    allocator: std.mem.Allocator,
    executable: []const u8,
    section: executable_layout.Section,
    refs: []const padding_patch.Reference,
) ![]pe_cmov.Candidate {
    const data = executable[section.offset..][0..section.size];
    const section_address = section.address;
    var candidates: std.ArrayList(pe_cmov.Candidate) = .empty;
    errdefer candidates.deinit(allocator);
    for (refs) |ref| {
        if (ref.kind != .rip_relative or ref.instruction_length != 7) continue;
        const candidate = (try pe_cmov.recognizeSetcc(executable, ref)) orelse continue;
        const original = literalAt(data, section_address, ref.target) orelse continue;
        if (original.len != candidate.alternate_length + 1) continue;
        const other = literalAt(data, section_address, candidate.alternate_target) orelse continue;
        if (other.len != candidate.alternate_length or candidate.alternate_target == ref.target) continue;
        try candidates.append(allocator, candidate);
    }
    return candidates.toOwnedSlice(allocator);
}

/// Plans both SETcc alternatives locally, preserving other users of the same literals.
fn planPeSetccPairs(
    allocator: std.mem.Allocator,
    context: *const PatchPlanningContext,
    refs: []const padding_patch.Reference,
    plan: *relocation.Plan,
    lua_protected: *const lua_protection.Protected,
    path_protected: *const path_protection.Protected,
    xml_protected: *const xml_protection.Protected,
    import_addresses: []const u64,
) !usize {
    const section = context.section;
    const data = context.executable[section.offset..][0..section.size];
    const candidates = try findPeSetccPairs(allocator, context.executable, section, refs);
    defer allocator.free(candidates);
    try context.branches.markInlineBranchEntries(allocator, context.executable, pe_cmov.Candidate, candidates);
    var count: usize = 0;
    for (candidates) |candidate| {
        if (lua_protected.isLuaCode(candidate.first.source) or path_protected.isPathCode(candidate.first.source) or xml_protected.isXmlCode(candidate.first.source)) continue;
        const first = literalAt(data, section.address, candidate.first.target).?;
        const second = literalAt(data, section.address, candidate.alternate_target).?;
        const first_protected = lua_protected.hasProtectedAddressInSpan(candidate.first.target, first.len) or path_protected.hasProtectedAddressInSpan(candidate.first.target, first.len) or pe.hasImportAddressInSpan(import_addresses, candidate.first.target, first.len) or path_protection.isExplicitPath(first) or xml_protection.isExplicitXml(first);
        const second_protected = lua_protected.hasProtectedAddressInSpan(candidate.alternate_target, second.len) or path_protected.hasProtectedAddressInSpan(candidate.alternate_target, second.len) or pe.hasImportAddressInSpan(import_addresses, candidate.alternate_target, second.len) or path_protection.isExplicitPath(second) or xml_protection.isExplicitXml(second);
        const first_translation = if (first_protected)
            null
        else
            try context.dictionary.get(.{ .original_string = first });
        const second_translation = if (second_protected)
            null
        else
            try context.dictionary.get(.{ .original_string = second });
        if (first_translation == null and second_translation == null) continue;
        if (!try plan.recordPeCmovPair(candidate, first_translation orelse first, second_translation orelse second))
            continue;
        if (first_translation != null) {
            try plan.recordKey(first);
            count += 1;
        }
        if (second_translation != null) {
            try plan.recordKey(second);
            count += 1;
        }
    }
    return count;
}

/// Returns the only reference when it addresses the complete literal.
fn uniqueReference(refs: []const padding_patch.Reference, address: u64, length: usize) ?padding_patch.Reference {
    var cursor = std.sort.lowerBound(padding_patch.Reference, refs, address, compareTarget);
    const matching = padding_patch.referencesFor(refs, &cursor, address, length + 1);
    return if (matching.len == 1 and matching[0].target == address) matching[0] else null;
}

/// Returns unreachable mirrors to in-place translation without moving other staged payloads or stubs.
fn discardUnreachableMirrors(context: *const PatchPlanningContext, entries: *Entries, plan: *relocation.Plan) void {
    const layout = plan.elf_payload orelse return;
    const payload = layout.with_code orelse return;
    const payload_end = std.math.add(u64, payload, plan.payload.items.len) catch null;
    const code = if (payload_end) |end| elf_translation_section.codeAddress(end) catch null else null;
    const data = context.executable[context.section.offset..][0..context.section.size];
    var retained: usize = 0;
    for (plan.mutation_copies.items) |copy| {
        const candidate = copy.candidate;
        const reachable = if (code) |code_address| blk: {
            const stub = std.math.add(u64, code_address, copy.stub_offset) catch break :blk false;
            const target = std.math.add(u64, payload, copy.payload_offset) catch break :blk false;
            break :blk mutation_copy.canWriteMirror(candidate, stub, target);
        } else false;
        if (candidate.mirror == null or reachable) {
            plan.mutation_copies.items[retained] = copy;
            retained += 1;
            continue;
        }
        const offset: usize = @intCast(candidate.ref.target - context.section.address);
        const original = std.mem.sliceTo(data[offset..], 0);
        entries.getPtr(original).?.relocated = false;
        plan.stub_count -= 1;
    }
    plan.mutation_copies.shrinkRetainingCapacity(retained);
}

/// Plans verified appends where both the inline copy and _M_mutate use the same literal.
fn planBranchMutations(
    allocator: std.mem.Allocator,
    context: *const PatchPlanningContext,
    refs: []const padding_patch.Reference,
    index: *const trace_intersections.Index,
    entries: *Entries,
    plan: *relocation.Plan,
    elf_cfg_cache: *elf_function_cfg.CfgCache,
) !void {
    const branches = context.branches;
    const executable = context.executable;
    const section = context.section;
    const dictionary = context.dictionary;
    var candidates: std.ArrayList(mutation_copy.Candidate) = .empty;
    defer candidates.deinit(allocator);
    var mutate_cache: mutation_copy.MutatePrologueCache = .{ .external_cfg = elf_cfg_cache };
    defer mutate_cache.deinit(allocator);
    var iterator = entries.iterator();
    while (iterator.next()) |item| {
        const entry = item.value_ptr;
        const original = item.key_ptr.*;
        if (entry.relocated or entry.ambiguous or entry.isProtected() or entry.technical_table or entry.length_operand != null) continue;
        const mirror = entry.translation.len <= original.len;
        if (mirror and (entry.decision(original.len) != .in_place or entry.translation.len == 0 or std.mem.indexOfScalar(u8, entry.translation, 0) != null)) continue;
        const address = section.address + entry.offset;
        var cursor = std.sort.lowerBound(padding_patch.Reference, refs, address, compareTarget);
        const matching = padding_patch.referencesFor(refs, &cursor, address, original.len + 1);
        if (mirror and matching.len != 1) continue;
        for (matching) |ref| {
            if (ref.target != address) continue;
            var rejection_reason: ?mutation_copy.RejectionReason = null;
            const candidate = if (mirror)
                try mutation_copy.findStackMirror(
                    allocator,
                    executable,
                    section,
                    ref,
                    original,
                    dictionary,
                    index,
                    branches.branches orelse &.{},
                )
            else
                try mutation_copy.findDiagnosedCached(
                    &mutate_cache,
                    allocator,
                    executable,
                    section,
                    ref,
                    original,
                    entry.translation,
                    dictionary,
                    index,
                    matching.len == 1,
                    branches.branches orelse &.{},
                    if (plan.coverage != null) &rejection_reason else null,
                );
            if (candidate) |matched| {
                try candidates.append(allocator, matched);
            } else if (rejection_reason) |reason| {
                try plan.recordRejection(original, ref.source, "elf_branch_mutation", @tagName(reason));
            }
        }
    }
    if (candidates.items.len == 0) return;
    try branches.markInlineBranchEntries(allocator, executable, mutation_copy.Candidate, candidates.items);
    for (candidates.items) |candidate| {
        const offset: usize = @intCast(candidate.ref.target - section.address);
        const original = std.mem.sliceTo(executable[section.offset + offset ..][0 .. section.size - offset], 0);
        if (candidate.blocked) {
            try plan.recordRejection(original, candidate.ref.source, "elf_branch_mutation", "blocked_by_branch");
            continue;
        }
        const entry = entries.getPtr(original) orelse continue;
        try plan.recordMutationCopy(candidate, entry.translation);
        entry.relocated = true;
    }
}

/// Marks dictionary literals that belong to protected Lua tables or code.
fn markLuaProtectedEntries(
    section: executable_layout.Section,
    lua_protected: *const lua_protection.Protected,
    path_protected: *const path_protection.Protected,
    xml_protected: *const xml_protection.Protected,
    refs: []const padding_patch.Reference,
    entries: *Entries,
) void {
    var iterator = entries.iterator();
    while (iterator.next()) |item| {
        const entry = item.value_ptr;
        const address = section.address + entry.offset;
        if (lua_protected.hasProtectedAddressInSpan(address, item.key_ptr.len)) {
            entry.protected_lua = true;
            entry.protected_lua_keyword = path_protected.hasIndependentCodeReference(refs, address, lua_protected, xml_protected);
        }
    }
}

/// Marks dictionary literals that are explicit paths or assembled path segments.
fn markPathProtectedEntries(
    section: executable_layout.Section,
    lua_protected: *const lua_protection.Protected,
    path_protected: *const path_protection.Protected,
    xml_protected: *const xml_protection.Protected,
    refs: []const padding_patch.Reference,
    entries: *Entries,
) void {
    var iterator = entries.iterator();
    while (iterator.next()) |item| {
        const entry = item.value_ptr;
        const address = section.address + entry.offset;
        if (path_protected.hasProtectedAddressInSpan(address, item.key_ptr.len) or path_protection.isExplicitPath(item.key_ptr.*)) {
            entry.protected_path = true;
            entry.protected_path_shared = path_protected.hasIndependentCodeReference(refs, address, lua_protected, xml_protected);
        }
    }
}

/// Marks dictionary literals that are XML tags or referenced by XML-export code.
fn markXmlProtectedEntries(
    section: executable_layout.Section,
    lua_protected: *const lua_protection.Protected,
    path_protected: *const path_protection.Protected,
    xml_protected: *const xml_protection.Protected,
    refs: []const padding_patch.Reference,
    entries: *Entries,
) void {
    var iterator = entries.iterator();
    while (iterator.next()) |item| {
        const entry = item.value_ptr;
        const address = section.address + entry.offset;
        if (xml_protected.hasProtectedAddressInSpan(address, item.key_ptr.len) or xml_protection.isExplicitXml(item.key_ptr.*)) {
            entry.protected_xml = true;
            entry.protected_xml_shared = path_protected.hasIndependentCodeReference(refs, address, lua_protected, xml_protected);
        }
    }
}

/// Marks dictionary literals that are PE Import Directory DLL or symbol names.
fn markImportProtectedEntries(
    section: executable_layout.Section,
    import_addresses: []const u64,
    debug_ranges: []const pe.DebugRange,
    lua_protected: *const lua_protection.Protected,
    path_protected: *const path_protection.Protected,
    xml_protected: *const xml_protection.Protected,
    refs: []const padding_patch.Reference,
    entries: *Entries,
) void {
    if (import_addresses.len == 0 and debug_ranges.len == 0) return;
    var iterator = entries.iterator();
    while (iterator.next()) |item| {
        const entry = item.value_ptr;
        const address = section.address + entry.offset;
        if (pe.hasImportAddressInSpan(import_addresses, address, item.key_ptr.len) or pe.hasDebugRangeOverlap(debug_ranges, address, item.key_ptr.len)) {
            entry.protected_import = true;
            entry.protected_import_shared = path_protected.hasIndependentCodeReference(refs, address, lua_protected, xml_protected);
        }
    }
}

/// Marks pointer-table entries and protects ELF or table-backed interior bytes.
fn markTableEntries(
    section: executable_layout.Section,
    is_elf: bool,
    refs: []const padding_patch.Reference,
    entries: *Entries,
) void {
    var iterator = entries.iterator();
    while (iterator.next()) |item| {
        const entry = item.value_ptr;
        const address = section.address + entry.offset;
        var cursor = std.sort.lowerBound(padding_patch.Reference, refs, address, compareTarget);
        const matching = padding_patch.referencesFor(refs, &cursor, address, item.key_ptr.len);
        entry.pointer_table = padding_patch.hasPointerTableReference(matching);
        entry.technical_table = padding_patch.hasTechnicalTableReference(matching);
        entry.technical_table_external_ref = entry.technical_table and padding_patch.hasNonTechnicalReference(matching);
        entry.protected_interior = (is_elf or entry.pointer_table) and item.key_ptr.len >= 2 and padding_patch.hasInteriorReference(matching, address, item.key_ptr.len);
    }
}

/// Checks duplicate occurrences of ambiguous protected entries for external references.
fn markAmbiguousExternalRefs(
    data: []const u8,
    section: executable_layout.Section,
    lua_protected: *const lua_protection.Protected,
    path_protected: *const path_protection.Protected,
    xml_protected: *const xml_protection.Protected,
    import_addresses: []const u64,
    refs: []const padding_patch.Reference,
    entries: *Entries,
) void {
    _ = import_addresses;
    var has_candidate = false;
    var check_iter = entries.valueIterator();
    while (check_iter.next()) |entry| {
        if (!entry.ambiguous) continue;
        if ((entry.technical_table and !entry.technical_table_external_ref) or (entry.isProtected() and !entry.protected_lua_keyword and !entry.protected_path_shared and !entry.protected_xml_shared and !entry.protected_import_shared)) {
            has_candidate = true;
            break;
        }
    }
    if (!has_candidate) return;
    var literals: LiteralIterator = .{ .data = data, .alignment = section.literal_alignment };
    while (literals.next()) |literal| {
        const entry = entries.getPtr(literal.text) orelse continue;
        if (!entry.ambiguous) continue;
        const address = section.address + literal.offset;
        if (entry.technical_table and !entry.technical_table_external_ref) {
            var cursor = std.sort.lowerBound(padding_patch.Reference, refs, address, compareTarget);
            const matching = padding_patch.referencesFor(refs, &cursor, address, literal.text.len);
            if (padding_patch.hasNonTechnicalReference(matching)) {
                entry.technical_table_external_ref = true;
            }
        }
        if (entry.isProtected() and !entry.protected_lua_keyword and !entry.protected_path_shared and !entry.protected_xml_shared and !entry.protected_import_shared) {
            const has_independent = path_protected.hasIndependentCodeReference(refs, address, lua_protected, xml_protected);
            if (entry.protected_lua and has_independent) {
                entry.protected_lua_keyword = true;
            }
            if (entry.protected_path and has_independent) {
                entry.protected_path_shared = true;
            }
            if (entry.protected_xml and has_independent) {
                entry.protected_xml_shared = true;
            }
            if (entry.protected_import and has_independent) {
                entry.protected_import_shared = true;
            }
        }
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
    branches: []const branch_index.DirectBranch,
    edits: *std.ArrayList(ShorteningEdit),
    pe_cache: ?*pe.CStringClassificationCache,
    elf_cache: ?*elf_relocation.CStringCache,
) !bool {
    const is_elf = std.mem.startsWith(u8, executable, std.elf.MAGIC);
    if (refs.len == 0) return false;
    for (refs) |ref| {
        if (!isFullLiteralReference(ref, address)) return false;
        if (is_elf) {
            if (try elf_relocation.usesWideCStringAssign(executable, ref, imports, branches)) continue;
            if (try elf_relocation.mutationLengths(
                executable,
                ref,
                index,
                address,
                old_length,
                new_length,
                branches,
            )) |fields| {
                try edits.append(allocator, .{ .fields = fields, .length = new_length });
                continue;
            }
        }
        const operand = if (is_elf)
            try padding_patch.elfReplaceLengthOperand(executable, ref, old_length, branches)
        else
            try padding_patch.peLengthOperand(executable, ref, old_length);
        if (operand) |edit| {
            const load_start = ref.source -| pe.R8D_LOAD_SIZE;
            const exclusive_adjacent_r8d = !is_elf and ref.preceding_r8d_distance == pe.R8D_LOAD_SIZE and edit.address == load_start + pe.R8D_LOAD_PREFIX.len and !index.touchesDifferentInstruction(ref.source, x86_constants.RIP_LEA_SIZE) and !branch_index.hasInteriorEntry(branches, ref.source, ref.source + x86_constants.RIP_LEA_SIZE) and !index.touchesDifferentInstruction(load_start, pe.R8D_LOAD_SIZE) and !branch_index.hasInteriorEntry(branches, load_start, ref.source);
            if (!exclusive_adjacent_r8d and index.touchesOtherOwner(edit.address, 4, address)) return false;
            try edits.append(allocator, .{ .fields = .{ .argument = edit.file_offset }, .length = new_length });
        } else if (!try usesNullTerminatorCached(
            pe_cache,
            elf_cache,
            allocator,
            executable,
            is_elf,
            ref,
            imports,
        )) return false;
    }
    return true;
}

/// Result of classifying C-string lookup references to a literal.
pub const LookupProtection = struct {
    lua_field: bool = false,
    comparison: bool = false,
    protected_consumer: bool = false,
    other_ref: bool = false,

    /// Returns whether references only protect the target for Lua field, comparison, or protected consumer uses.
    pub fn isProtectedOnly(self: LookupProtection) bool {
        return (self.lua_field or self.comparison or self.protected_consumer) and !self.other_ref;
    }
};

/// Classifies references into `[address, address + length)` as Lua field, comparison, or other uses,
/// using `pe_cache` when provided.
fn classifyLookupReferencesCached(
    pe_cache: ?*pe.CStringClassificationCache,
    allocator: ?std.mem.Allocator,
    executable: []const u8,
    is_elf: bool,
    imports: CStringImports,
    matching: []const padding_patch.Reference,
    address: u64,
) !LookupProtection {
    var result: LookupProtection = .{};
    for (matching) |ref| {
        if (ref.kind == .rip_relative) {
            if (is_elf) {
                if (try elf_relocation.isLuaFieldLookup(executable, ref, imports)) {
                    result.lua_field = true;
                    continue;
                }
                if (try elf_relocation.isComparisonLookup(executable, ref, imports)) {
                    result.comparison = true;
                    continue;
                }
                if (try elf_relocation.isProtectedConsumer(executable, ref, imports)) {
                    result.protected_consumer = true;
                    continue;
                }
            } else {
                const code = executable[ref.file_offset..][0..ref.code_remaining];
                switch (try pe.classifyCStringPathCached(
                    pe_cache,
                    allocator,
                    executable,
                    ref.source,
                    code,
                )) {
                    .lua_field_lookup => {
                        result.lua_field = true;
                        continue;
                    },
                    .comparison_lookup => {
                        result.comparison = true;
                        continue;
                    },
                    .protected_consumer => {
                        result.protected_consumer = true;
                        continue;
                    },
                    .mixed_lua_field_lookup => {
                        result.lua_field = true;
                        result.other_ref = true;
                        continue;
                    },
                    .mixed_comparison_lookup => {
                        result.comparison = true;
                        result.other_ref = true;
                        continue;
                    },
                    .mixed_protected_consumer => {
                        result.protected_consumer = true;
                        result.other_ref = true;
                        continue;
                    },
                    else => {},
                }
            }
        }
        if (ref.target == address) result.other_ref = true;
    }
    return result;
}

/// Classifies references into `[address, address + length)` as Lua field, comparison, or other uses.
pub fn classifyLookupReferences(
    executable: []const u8,
    is_elf: bool,
    imports: CStringImports,
    matching: []const padding_patch.Reference,
    address: u64,
) !LookupProtection {
    return classifyLookupReferencesCached(
        null,
        null,
        executable,
        is_elf,
        imports,
        matching,
        address,
    );
}

/// Marks literals used as Lua table field or global keys so original bytes stay intact and only UI uses relocate.
fn markLuaFieldLookups(
    allocator: std.mem.Allocator,
    executable: []const u8,
    section: executable_layout.Section,
    is_elf: bool,
    imports: CStringImports,
    refs: []const padding_patch.Reference,
    entries: *Entries,
    pe_cache: ?*pe.CStringClassificationCache,
) !void {
    var iterator = entries.iterator();
    while (iterator.next()) |item| {
        const entry = item.value_ptr;
        if (entry.isProtected() or entry.ambiguous) continue;
        const address = section.address + entry.offset;
        var cursor = std.sort.lowerBound(padding_patch.Reference, refs, address, compareTarget);
        const full = padding_patch.referencesFor(refs, &cursor, address, item.key_ptr.len);
        const lookup = try classifyLookupReferencesCached(
            pe_cache,
            allocator,
            executable,
            is_elf,
            imports,
            full,
            address,
        );
        if (!lookup.lua_field and !lookup.comparison and !lookup.protected_consumer) continue;
        if (lookup.lua_field)
            entry.protected_lua = true
        else if (lookup.comparison)
            entry.protected_comparison = true
        else
            entry.protected_consumer = true;
        if (lookup.other_ref) entry.protected_lua_keyword = true;
    }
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

/// Checks the platform's calling convention and known null-terminated consumers, using `pe_cache` when provided.
fn usesNullTerminatorCached(
    pe_cache: ?*pe.CStringClassificationCache,
    elf_cache: ?*elf_relocation.CStringCache,
    allocator: ?std.mem.Allocator,
    executable: []const u8,
    is_elf: bool,
    ref: padding_patch.Reference,
    imports: elf_relocation.CStringImports,
) !bool {
    return if (is_elf)
        elf_relocation.usesNullTerminatorWithImportsCached(
            elf_cache,
            allocator,
            executable,
            ref,
            imports,
        )
    else
        pe.usesNullTerminatorCached(
            pe_cache,
            allocator,
            executable,
            ref.source,
            executable[ref.file_offset..][0..ref.code_remaining],
        );
}

/// Checks the platform's calling convention and known null-terminated consumers.
fn usesNullTerminator(
    executable: []const u8,
    is_elf: bool,
    ref: padding_patch.Reference,
    imports: elf_relocation.CStringImports,
) !bool {
    return usesNullTerminatorCached(
        null,
        null,
        null,
        executable,
        is_elf,
        ref,
        imports,
    );
}

/// Compares a literal address with the target of an ordered reference.
fn compareTarget(address: u64, ref: padding_patch.Reference) std.math.Order {
    return std.math.order(address, ref.target);
}

const NonXmlReferences = struct {
    items: []const padding_patch.Reference,
    owned: ?[]padding_patch.Reference = null,
};

/// Returns a slice of `refs` excluding references from XML-export code, or `refs` itself when none are XML.
fn filterNonXmlReferences(
    allocator: std.mem.Allocator,
    refs: []const padding_patch.Reference,
    xml_protected: *const xml_protection.Protected,
) !NonXmlReferences {
    var has_xml = false;
    for (refs) |ref| {
        if (xml_protected.isXmlCode(ref.source)) {
            has_xml = true;
            break;
        }
    }
    if (!has_xml) return .{ .items = refs, .owned = null };
    var filtered: std.ArrayList(padding_patch.Reference) = .empty;
    errdefer filtered.deinit(allocator);
    for (refs) |ref| {
        if (!xml_protected.isXmlCode(ref.source)) try filtered.append(allocator, ref);
    }
    const owned = try filtered.toOwnedSlice(allocator);
    return .{ .items = owned, .owned = owned };
}

/// Plans verified references to shared literals and their suffixes.
fn planSuffixes(
    allocator: std.mem.Allocator,
    context: *const PatchPlanningContext,
    refs: []const padding_patch.Reference,
    index: *const trace_intersections.Index,
    shared: *const std.AutoHashMap(u64, void),
    plan: *relocation.Plan,
    imports: CStringImports,
    entries: *Entries,
    lua_protected: *const lua_protection.Protected,
    path_protected: *const path_protection.Protected,
    xml_protected: *const xml_protection.Protected,
    import_addresses: []const u64,
) !usize {
    const executable = context.executable;
    const section = context.section;
    const dictionary = context.dictionary;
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
        const owner_protected = lua_protected.hasProtectedAddressInSpan(owner, text.len) or path_protected.hasProtectedAddressInSpan(owner, text.len) or xml_protected.hasProtectedAddressInSpan(owner, text.len) or path_protection.isExplicitPath(text) or xml_protection.isExplicitXml(text);
        if (plan.pe_layout == null and references.len != 0 and references[references.len - 1].target != owner) {
            const entry = entries.getPtr(text);
            const translate_parent = if (entry) |parent|
                !owner_protected and !parent.ambiguous and !parent.isProtected() and !parent.relocated and !parent.shorten_at_nul and parent.offset == offset
            else
                false;
            const parent_written = if (entry) |parent|
                !owner_protected and !parent.ambiguous and !parent.isProtected() and !parent.protected_interior and !parent.relocated and (parent.translation.len <= text.len or parent.length_operand != null)
            else
                false;
            count += try planSharedElfReferences(
                allocator,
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
                entry,
                lua_protected,
                path_protected,
                xml_protected,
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
        if (lua_protected.hasProtectedAddressInSpan(address, suffix.len) or path_protected.hasProtectedAddressInSpan(address, suffix.len) or pe.hasImportAddressInSpan(import_addresses, address, suffix.len) or path_protection.isExplicitPath(suffix) or xml_protection.isExplicitXml(suffix)) continue;
        const non_xml: NonXmlReferences = if (xml_protected.hasProtectedAddressInSpan(address, suffix.len))
            try filterNonXmlReferences(allocator, references[first..], xml_protected)
        else
            .{ .items = references[first..], .owned = null };
        defer if (non_xml.owned) |owned| allocator.free(owned);
        if (non_xml.items.len == 0) continue;
        const translation = (try dictionary.get(.{ .original_string = suffix })) orelse continue;
        if (translation.len <= suffix.len) continue;
        if (try plan.record(
            executable,
            non_xml.items,
            index,
            owner,
            address,
            suffix.len,
            translation,
        )) {
            try plan.recordKey(suffix);
            count += 1;
        }
    }
    return count;
}

/// Redirects confirmed uses of the parent and independently consumed ELF suffixes.
fn planSharedElfReferences(
    allocator: std.mem.Allocator,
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
    parent: ?*Entry,
    lua_protected: *const lua_protection.Protected,
    path_protected: *const path_protection.Protected,
    xml_protected: *const xml_protection.Protected,
) !usize {
    var count: usize = 0;
    var cursor: usize = 0;
    while (cursor < refs.len) {
        const address = refs[cursor].target;
        const matching = padding_patch.referencesFor(refs, &cursor, address, 1);
        if (address == owner and !translate_parent) continue;
        const suffix = text[@intCast(address - owner)..];
        if (lua_protected.hasProtectedAddressInSpan(address, suffix.len) or path_protected.hasProtectedAddressInSpan(address, suffix.len) or path_protection.isExplicitPath(suffix) or xml_protection.isExplicitXml(suffix)) continue;
        const non_xml: NonXmlReferences = if (xml_protected.hasProtectedAddressInSpan(address, suffix.len))
            try filterNonXmlReferences(allocator, matching, xml_protected)
        else
            .{ .items = matching, .owned = null };
        defer if (non_xml.owned) |owned| allocator.free(owned);
        if (non_xml.items.len == 0) continue;
        const has_xml_refs = non_xml.items.len < matching.len;
        const translation = (try dictionary.get(.{ .original_string = suffix })) orelse continue;
        if (translation.len <= suffix.len) {
            if (try plan.recordNonGrowingElfReferences(
                executable,
                non_xml.items,
                index,
                owner,
                suffix.len,
                translation,
                imports,
            )) {
                try plan.recordKey(suffix);
                if (address == owner) {
                    parent.?.relocated = true;
                } else {
                    count += 1;
                }
            }
        } else if (address != owner) {
            const longer = translation.len > suffix.len;
            const relocated = !has_xml_refs and longer and !shared_code and cursor == refs.len and try plan.record(
                executable,
                non_xml.items,
                index,
                owner,
                address,
                suffix.len,
                translation,
            );
            if (relocated or (!has_xml_refs and try plan.recordElfReplaceSuffix(
                executable,
                non_xml.items,
                index,
                owner,
                suffix.len,
                translation,
            )) or (longer and !parent_written and try plan.recordLongIndependentReferences(
                executable,
                non_xml.items,
                index,
                owner,
                suffix.len,
                translation,
            ))) {
                try plan.recordKey(suffix);
                count += 1;
            }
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
        if (!entry.ambiguous and (entry.translation.len < old_length or padding_patch.fits(data, entry.offset, old_length, entry.translation.len))) return true;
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
    immediate_matches_out: ?*[]const elf.ImmediateString,
) !void {
    const code_section: trace_intersections.CodeSectionLookup = if (is_elf) &elf.codeSectionAt else &pe.codeSectionAt;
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
                try index.collectMapped(
                    allocator,
                    executable,
                    ref.source,
                    code_section,
                    .{ .address = address, .text = text },
                );
        }
    }
    if (is_elf) {
        const matches = try elf.findImmediateStrings(allocator, executable);
        errdefer allocator.free(matches);
        for (matches) |*match| {
            try index.collectMapped(
                allocator,
                executable,
                match.code_address,
                code_section,
                .{
                    .address = match.code_address,
                    .text = if (immediate_matches_out != null) match.textSlice() else &.{},
                },
            );
        }
        if (immediate_matches_out) |out| {
            out.* = matches;
        } else {
            allocator.free(matches);
        }
    }
}

/// Returns the string addresses whose traces share instruction bytes.
fn collectSharedAddresses(allocator: std.mem.Allocator, index: *trace_intersections.Index) !std.AutoHashMap(u64, void) {
    var shared = std.AutoHashMap(u64, void).init(allocator);
    errdefer shared.deinit();
    try index.collectSharedOwners(&shared);
    return shared;
}

test "patch_planning: splits a checked append from other references to a short suffix" {
    const load_csv_dictionary = @import("../dictionary/load_csv_dictionary.zig");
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
    const empty_lua: lua_protection.Protected = .{};
    const empty_path: path_protection.Protected = .{};
    const empty_xml: xml_protection.Protected = .{};

    try plan.checked_appends.put(allocator, refs[0].source, 2);
    try std.testing.expectEqual(
        @as(usize, 0),
        try planSharedElfReferences(
            allocator,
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
            null,
            &empty_lua,
            &empty_path,
            &empty_xml,
        ),
    );
    try plan.checked_appends.put(allocator, refs[0].source, 3);
    try std.testing.expectEqual(
        @as(usize, 1),
        try planSharedElfReferences(
            allocator,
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
            null,
            &empty_lua,
            &empty_path,
            &empty_xml,
        ),
    );
    try std.testing.expectEqualSlices(u8, " X \x00", plan.payload.items);
    try std.testing.expectEqual(refs[0].source, plan.replacements.items[0].edits[0].reference.source);
}

test "patch_planning: an unreachable ELF stack mirror keeps its in-place translation" {
    const load_csv_dictionary = @import("../dictionary/load_csv_dictionary.zig");
    const allocator = std.testing.allocator;
    var dictionary = try load_csv_dictionary.loadFromBytes(allocator, "Hello,World", .context_free);
    defer dictionary.deinit();
    var entries = Entries.init(allocator);
    defer entries.deinit();
    try entries.put("Hello", .{ .translation = "World", .offset = 0, .relocated = true });
    var branches: BranchIndex = .{ .collect = elf.collectBranches };
    const context: PatchPlanningContext = .{
        .branches = &branches,
        .executable = "Hello\x00",
        .section = .{ .offset = 0, .size = 6, .address = 0x2000 },
        .dictionary = &dictionary,
    };
    var plan: relocation.Plan = .{ .allocator = allocator };
    defer plan.deinit();
    const candidate: mutation_copy.Candidate = .{
        .ref = .{
            .kind = .rip_relative,
            .source = 0x1100,
            .file_offset = 0,
            .target = 0x2000,
            .instruction_length = 7,
            .code_remaining = 7,
        },
        .slow = 0x10f0,
        .slow_end = 0x1110,
        .guard = 0x1000,
        .guard_file_offset = 0,
        .branch = 0x100a,
        .sso_exit = 0,
        .slow_exit = 0x110a,
        .fast_copy = 0x1010,
        .rejoin = 0x1020,
        .mirror = .{ .width = 5, .span = 5, .load_target = null },
    };
    try plan.recordMutationCopy(candidate, "World");
    plan.elf_payload = .{ .with_code = 0x3000 };
    discardUnreachableMirrors(&context, &entries, &plan);
    try std.testing.expectEqual(@as(usize, 1), plan.mutation_copies.items.len);
    try std.testing.expectEqual(LiteralDecision.relocated, entries.get("Hello").?.decision(5));

    plan.elf_payload = .{ .with_code = 0x80002000 };
    discardUnreachableMirrors(&context, &entries, &plan);
    try std.testing.expectEqual(@as(usize, 0), plan.mutation_copies.items.len);
    try std.testing.expectEqual(@as(usize, 0), plan.stub_count);
    try std.testing.expectEqual(LiteralDecision.in_place, entries.get("Hello").?.decision(5));
}

test "patch_planning: shouldReportUntranslated excludes protected Lua and technical tables" {
    const protected_lua: Entry = .{ .translation = "x", .offset = 0, .protected_lua = true };
    try std.testing.expectEqual(false, protected_lua.shouldReportUntranslated(5));

    const ambiguous_lua: Entry = .{ .translation = "x", .offset = 0, .ambiguous = true, .protected_lua = true };
    try std.testing.expectEqual(false, ambiguous_lua.shouldReportUntranslated(5));

    const technical_table: Entry = .{ .translation = "x", .offset = 0, .pointer_table = true, .technical_table = true };
    try std.testing.expectEqual(false, technical_table.shouldReportUntranslated(5));

    const ambiguous_technical: Entry = .{
        .translation = "x",
        .offset = 0,
        .ambiguous = true,
        .pointer_table = true,
        .technical_table = true,
    };
    try std.testing.expectEqual(false, ambiguous_technical.shouldReportUntranslated(5));

    const lua_with_game_ref: Entry = .{
        .translation = "x",
        .offset = 0,
        .protected_lua = true,
        .protected_lua_keyword = true,
    };
    try std.testing.expectEqual(true, lua_with_game_ref.shouldReportUntranslated(5));

    const relocated_lua_with_game_ref: Entry = .{
        .translation = "x",
        .offset = 0,
        .protected_lua = true,
        .protected_lua_keyword = true,
        .relocated = true,
    };
    try std.testing.expectEqual(false, relocated_lua_with_game_ref.shouldReportUntranslated(5));

    const technical_with_external_ref: Entry = .{
        .translation = "x",
        .offset = 0,
        .pointer_table = true,
        .technical_table = true,
        .technical_table_external_ref = true,
    };
    try std.testing.expectEqual(true, technical_with_external_ref.shouldReportUntranslated(5));

    const long_pointer_table: Entry = .{ .translation = "longer", .offset = 0, .pointer_table = true };
    try std.testing.expectEqual(true, long_pointer_table.shouldReportUntranslated(3));

    const fit_pointer_table: Entry = .{ .translation = "ok", .offset = 0, .pointer_table = true };
    try std.testing.expectEqual(false, fit_pointer_table.shouldReportUntranslated(3));

    const too_long: Entry = .{ .translation = "longer", .offset = 0 };
    try std.testing.expectEqual(true, too_long.shouldReportUntranslated(3));

    const copied_too_long: Entry = .{ .translation = "longer", .offset = 0, .copied_in_text = true };
    try std.testing.expectEqual(LiteralDecision.relocated, copied_too_long.decision(3));
    try std.testing.expectEqual(false, copied_too_long.shouldReportUntranslated(3));

    const copied_fitting: Entry = .{ .translation = "ok", .offset = 0, .copied_in_text = true };
    try std.testing.expectEqual(LiteralDecision.in_place, copied_fitting.decision(3));
    try std.testing.expectEqual(false, copied_fitting.shouldReportUntranslated(3));

    const copied_resized: Entry = .{ .translation = "ok", .offset = 0, .shorten_at_nul = true, .copied_in_text = true };
    try std.testing.expectEqual(LiteralDecision.resized, copied_resized.decision(3));
    try std.testing.expectEqual(false, copied_resized.shouldReportUntranslated(3));

    const copied_pointer_table: Entry = .{ .translation = "longer", .offset = 0, .pointer_table = true, .copied_in_text = true };
    try std.testing.expectEqual(LiteralDecision.relocated, copied_pointer_table.decision(3));
    try std.testing.expectEqual(false, copied_pointer_table.shouldReportUntranslated(3));

    const copied_protected: Entry = .{
        .translation = "longer",
        .offset = 0,
        .protected_lua = true,
        .protected_lua_keyword = true,
        .copied_in_text = true,
    };
    try std.testing.expectEqual(LiteralDecision.relocated, copied_protected.decision(3));
    try std.testing.expectEqual(false, copied_protected.shouldReportUntranslated(3));

    const ambiguous: Entry = .{ .translation = "ok", .offset = 0, .ambiguous = true };
    try std.testing.expectEqual(true, ambiguous.shouldReportUntranslated(3));
}

test "patch_planning: markAmbiguousExternalRefs checks duplicate occurrences" {
    const data = "a_b\x00a_b\x00only_tech\x00only_tech\x00";
    const section: executable_layout.Section = .{ .offset = 0, .size = data.len, .address = 0x2000 };
    var entries = Entries.init(std.testing.allocator);
    defer entries.deinit();
    try entries.put("a_b", .{
        .translation = "A_B",
        .offset = 0,
        .ambiguous = true,
        .pointer_table = true,
        .technical_table = true,
    });
    try entries.put("only_tech", .{
        .translation = "TECH",
        .offset = 8,
        .ambiguous = true,
        .pointer_table = true,
        .technical_table = true,
    });
    const refs = [_]padding_patch.Reference{
        .{
            .kind = .dir64,
            .source = 0x3000,
            .file_offset = 0,
            .target = 0x2000,
            .instruction_length = null,
            .code_remaining = 0,
            .pointer_table = true,
            .technical_table = true,
        },
        .{
            .kind = .rip_relative,
            .source = 0x1000,
            .file_offset = 0,
            .target = 0x2004,
            .instruction_length = 7,
            .code_remaining = 7,
        },
        .{
            .kind = .dir64,
            .source = 0x3008,
            .file_offset = 8,
            .target = 0x2008,
            .instruction_length = null,
            .code_remaining = 0,
            .pointer_table = true,
            .technical_table = true,
        },
        .{
            .kind = .dir64,
            .source = 0x3010,
            .file_offset = 16,
            .target = 0x2012,
            .instruction_length = null,
            .code_remaining = 0,
            .pointer_table = true,
            .technical_table = true,
        },
    };
    const lua_protected: lua_protection.Protected = .{};
    const path_protected: path_protection.Protected = .{};
    const xml_protected: xml_protection.Protected = .{};
    markAmbiguousExternalRefs(
        data,
        section,
        &lua_protected,
        &path_protected,
        &xml_protected,
        &.{},
        &refs,
        &entries,
    );
    try std.testing.expectEqual(true, entries.get("a_b").?.shouldReportUntranslated(3));
    try std.testing.expectEqual(false, entries.get("only_tech").?.shouldReportUntranslated(9));
}

test "patch_planning: relocates a shortened switch arm without space padding" {
    const pe_fixture = @import("pe/pe_fixture.zig");
    const patch_executable = @import("patch_executable.zig");
    const allocator = std.testing.allocator;
    for ([_][]const u8{ "Hi", "H" }) |translation| {
        var bytes: [1024]u8 = undefined;
        try pe_fixture.buildSharedImmediateLengthArms(&bytes, pe.STRING_APPEND_PREFIX, false);
        const csv = if (translation.len == 1) "Hello,H" else "Hello,Hi";
        const result = try patch_executable.patchWithRelocation(allocator, &bytes, csv);
        const output = result.expanded_image.?;
        defer allocator.free(output);
        try std.testing.expectEqual(@as(usize, 1), result.stats.relocated);
        try std.testing.expectEqual(@as(usize, 0), result.stats.shortened_with_spaces);
        try std.testing.expectEqualSlices(u8, "Hello\x00", output[512..518]);
        const stub = output[1024 + 512 ..];
        try std.testing.expectEqual(
            @as(u32, @intCast(translation.len)),
            std.mem.readInt(u32, stub[7 + pe.R8D_LOAD_PREFIX.len ..][0..4], .little),
        );
        try std.testing.expect(std.mem.indexOf(u8, output[1024..1536], translation) != null);
    }
}

test "patch_planning: marks ELF pointer tables and technical runs" {
    const elf_fixture = @import("elf/elf_fixture.zig");
    const allocator = std.testing.allocator;
    var bytes: [1024]u8 = undefined;
    elf_fixture.build(&bytes, 512, "a_b\x00c_d\x00e_f\x00");

    // Add a .data section header right after .rodata (index 3) with 3 contiguous 64-bit pointers.
    const Header = std.elf.Elf64.Ehdr;
    const SectionHeader = std.elf.Elf64.Shdr;
    var header = try executable_layout.read(Header, &bytes, 0);
    header.shnum += 1;
    executable_layout.writeFixture(Header, &bytes, 0, header);

    const names_offset = @sizeOf(Header) + @sizeOf(SectionHeader);
    var names = try executable_layout.read(SectionHeader, &bytes, names_offset);
    const data_name = ".data\x00";
    const name_offset = names.size;
    names.size += data_name.len;
    names.offset = 400;
    executable_layout.writeFixture(SectionHeader, &bytes, names_offset, names);
    @memcpy(bytes[400..][0..names.size], "\x00.shstrtab\x00.rodata\x00" ++ data_name);

    const strings_offset = @sizeOf(Header) + 2 * @sizeOf(SectionHeader);
    var rodata_sec = try executable_layout.read(SectionHeader, &bytes, strings_offset);
    rodata_sec.addr = 0x2000;
    executable_layout.writeFixture(SectionHeader, &bytes, strings_offset, rodata_sec);
    const rodata = try elf.stringSection(&bytes);
    var data_sec = std.mem.zeroes(SectionHeader);
    data_sec.name = @intCast(name_offset);
    data_sec.type = .PROGBITS;
    data_sec.flags.shf = .{ .ALLOC = true, .WRITE = true };
    data_sec.addr = 0x3000;
    data_sec.offset = 640;
    data_sec.size = 24;
    executable_layout.writeFixture(SectionHeader, &bytes, @sizeOf(Header) + 3 * @sizeOf(SectionHeader), data_sec);
    std.mem.writeInt(u64, bytes[640..][0..8], rodata.address, .little);
    std.mem.writeInt(u64, bytes[648..][0..8], rodata.address + 4, .little);
    std.mem.writeInt(u64, bytes[656..][0..8], rodata.address + 8, .little);

    const refs = try padding_patch.collectReferencesBranchesAndStarts(
        allocator,
        &bytes,
        rodata,
        true,
        null,
        null,
    );
    defer allocator.free(refs);
    var entries: Entries = .init(allocator);
    defer entries.deinit();
    try entries.put("a_b", .{ .translation = "x_y", .offset = 0 });
    markTableEntries(rodata, true, refs, &entries);
    const entry = entries.get("a_b").?;
    try std.testing.expect(entry.pointer_table);
    try std.testing.expect(entry.technical_table);
    try std.testing.expect(!entry.technical_table_external_ref);
}

test "patch_planning: pooled path segment preserves path reference and relocates only UI reference" {
    const pe_fixture = @import("pe/pe_fixture.zig");
    const allocator = std.testing.allocator;
    var bytes: [1024]u8 = undefined;
    try pe_fixture.buildDirectStringCall(&bytes, pe.STRING_APPEND_PREFIX, true, false);
    try pe_fixture.setImageAlignments(&bytes);
    const section = try pe.stringSection(&bytes);
    const refs = try padding_patch.collectReferences(allocator, &bytes, section, false);
    defer allocator.free(refs);
    try std.testing.expectEqual(@as(usize, 1), refs.len);

    const owner = refs[0].target;
    var index: trace_intersections.Index = .{};
    defer index.deinit(allocator);
    try collectPaddingTraces(
        allocator,
        &bytes,
        section,
        false,
        refs,
        &index,
        null,
    );
    const empty_lua: lua_protection.Protected = .{};
    var path_protected: path_protection.Protected = .{};
    defer path_protected.deinit(allocator);
    try path_protected.addresses.put(allocator, owner, {});
    try path_protected.path_sources.put(allocator, refs[0].source, {});

    var plan: relocation.Plan = .{
        .allocator = allocator,
        .pe_layout = try pe.translationLayout(&bytes),
    };
    defer plan.deinit();

    // Path reference must be preserved (skipped).
    try std.testing.expectEqual(false, try plan.recordIndependentCodeReferences(
        &bytes,
        refs,
        &index,
        owner,
        5,
        "Objects Translated",
        &empty_lua,
        &path_protected,
        null,
    ));

    // Non-path UI reference to the same literal relocates cleanly.
    _ = path_protected.path_sources.remove(refs[0].source);
    try std.testing.expectEqual(true, try plan.recordIndependentCodeReferences(
        &bytes,
        refs,
        &index,
        owner,
        5,
        "Objects Translated",
        &empty_lua,
        &path_protected,
        null,
    ));
    try std.testing.expectEqual(@as(usize, 1), plan.replacements.items.len);
}
