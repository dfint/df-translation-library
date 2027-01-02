//! Plans and applies relocations for both executable formats.

const std = @import("std");
const Dictionary = @import("../../dictionary/Dictionary.zig");
const elf = @import("../elf/elf.zig");
const allocated_copy = @import("../elf/elf_allocated_copy.zig");
const mutation_copy = @import("../elf/elf_branch_mutation.zig");
const inline_copy = @import("../elf/elf_inline_copy.zig");
const elf_consumer = @import("../elf/elf_relocation_patch.zig");
const elf_translation_section = @import("../elf/elf_translation_section.zig");
const pe = @import("../pe/pe.zig");
const pe_append = @import("../pe/pe_append_copy.zig");
const pe_branch_mutation = @import("../pe/pe_branch_mutation.zig");
const pe_cmov = @import("../pe/pe_cmov_length.zig");
const pe_heap = @import("../pe/pe_heap_copy.zig");
const pe_inline = @import("../pe/pe_inline_copy.zig");
const pe_menu = @import("../pe/pe_menu_copy.zig");
const pe_pair = @import("../pe/pe_paired_length.zig");
const switch_length = @import("../pe/pe_switch_length.zig");
const x86_constants = @import("../x86/x86_constants.zig");
const decoder = @import("../x86/x86_decoder.zig");
const encoder = @import("../x86/x86_encoder.zig");
const registers = @import("../x86/x86_registers.zig");
const branch_index = @import("branch_index.zig");
const executable_layout = @import("executable_layout.zig");
const lua_protection = @import("lua_protection.zig");
const padding = @import("padding_patch.zig");
const path_protection = @import("path_protection.zig");
const intersections = @import("trace_intersections.zig");
const xml_protection = @import("xml_protection.zig");

const ReferenceSelection = union(enum) {
    all,
    independent: struct {
        imports: elf_consumer.CStringImports,
        lua_protected: ?*const lua_protection.Protected = null,
        path_protected: ?*const path_protection.Protected = null,
        xml_protected: ?*const xml_protection.Protected = null,
    },
    elf_replace_suffix,
    elf_assign,
};

const ReferenceEdit = struct {
    reference: padding.Reference,
    lengths: padding.RelocationLengths,
};

const Replacement = struct {
    payload_offset: usize,
    length: u32,
    edits: []const ReferenceEdit,
};

const InlineCopy = struct {
    candidate: inline_copy.Candidate,
    payload_offset: usize,
    width: usize,
    stub_offset: ?usize,
};

const PeHeapCopy = struct {
    candidate: pe_heap.Candidate,
    payload_offset: usize,
    length: u32,
    stub_offset: ?usize,
};

const PeInlineCopy = struct {
    candidate: pe_inline.Candidate,
    payload_offset: usize,
    length: u32,
    stub_offset: ?usize = null,
};

const PeMenuCopy = struct {
    candidate: pe_menu.Candidate,
    payload_offset: usize,
    width: usize,
};

const PeAppendStub = struct { edit: pe_append.Edit, offset: usize };

const AllocatedCopy = struct {
    candidate: allocated_copy.Candidate,
    payload_offset: usize,
    length: u32,
    stub_offset: ?usize,
};

const MutationCopy = struct {
    candidate: mutation_copy.Candidate,
    payload_offset: usize,
    length: u32,
    stub_offset: usize,
};

const PePairSelection = union(enum) {
    branch: pe_pair.Candidate,
    cmov: pe_cmov.Candidate,

    /// Returns the reserved executable size for the chosen pair.
    fn stubSize(self: PePairSelection) usize {
        return switch (self) {
            .branch => pe_pair.STUB_SIZE,
            .cmov => |candidate| candidate.stubSize(),
        };
    }
};

const PePairStub = struct {
    selection: PePairSelection,
    offsets: [2]usize,
    lengths: [2]u32,
    stub_offset: usize,
};

const PeBranchMutation = struct {
    candidate: pe_branch_mutation.Candidate,
    payload_offset: usize,
    length: u32,
    stub_offset: usize,
};

const PeRipCopyRedirect = struct {
    source: u64,
    file_offset: usize,
    length: u8,
    disp_offset: u8,
    payload_offset: usize,
    target_delta: u8,
};

/// Recorded rejection reason for an uncovered dictionary entry.
pub const Rejection = struct {
    original: []const u8,
    source: u64,
    stage: []const u8,
    reason: []const u8,
};

/// Tracks covered dictionary keys and rejection reasons when coverage reporting is enabled.
pub const Coverage = struct {
    dictionary: *const Dictionary,
    keys: std.StringHashMapUnmanaged(void) = .empty,
    rejections: std.ArrayList(Rejection) = .empty,

    /// Releases the tracked coverage keys and rejection list.
    pub fn deinit(self: *Coverage, allocator: std.mem.Allocator) void {
        self.keys.deinit(allocator);
        self.rejections.deinit(allocator);
    }
};

/// Removes leading and trailing spaces from legacy centered labels.
fn trimLegacyCenterPadding(translation: []const u8) []const u8 {
    return std.mem.trim(u8, translation, " ");
}

/// Mutable relocation plan accumulating payload bytes, stubs, and code/data edits.
pub const Plan = struct {
    coverage: ?*Coverage = null,
    allocator: std.mem.Allocator,
    payload: std.ArrayList(u8) = .empty,
    branches: []const branch_index.DirectBranch = &.{},
    elf_payload: ?elf_translation_section.PayloadAddresses = null,
    elf_relocation_imports: elf_consumer.CStringImports = .{},
    pe_layout: ?pe.TranslationLayout = null,
    pe_source: ?[]const u8 = null,
    replacements: std.ArrayList(Replacement) = .empty,
    inline_copies: std.ArrayList(InlineCopy) = .empty,
    allocated_copies: std.ArrayList(AllocatedCopy) = .empty,
    mutation_copies: std.ArrayList(MutationCopy) = .empty,
    pe_heap_copies: std.ArrayList(PeHeapCopy) = .empty,
    pe_inline_copies: std.ArrayList(PeInlineCopy) = .empty,
    pe_menu_copies: std.ArrayList(PeMenuCopy) = .empty,
    pe_append_stubs: std.ArrayList(PeAppendStub) = .empty,
    switch_arms: std.ArrayList(struct {
        candidate: switch_length.Candidate,
        offset: usize,
        length: u32,
        stub_offset: ?usize,
    }) = .empty,
    pe_pair_stubs: std.ArrayList(PePairStub) = .empty,
    pe_branch_mutations: std.ArrayList(PeBranchMutation) = .empty,
    pe_rip_copy_redirects: std.ArrayList(PeRipCopyRedirect) = .empty,
    inline_code_size: usize = 0,
    stub_count: usize = 0,
    checked_appends: std.AutoHashMapUnmanaged(u64, usize) = .empty,
    pe_cstring_cache: pe.CStringClassificationCache = .{},
    elf_cstring_cache: elf_consumer.CStringCache = .{},

    /// Records an accepted dictionary original using the dictionary's stable storage.
    pub fn recordKey(self: *Plan, original: []const u8) !void {
        const coverage = self.coverage orelse return;
        const entry = coverage.dictionary.entries.getEntry(.{ .original_string = original }).?;
        try coverage.keys.put(self.allocator, entry.key_ptr.original_string, {});
    }

    /// Records a rejection reason for an uncovered dictionary original when coverage is enabled.
    pub fn recordRejection(
        self: *Plan,
        original: []const u8,
        source: u64,
        stage: []const u8,
        reason: []const u8,
    ) !void {
        const coverage = self.coverage orelse return;
        const entry = coverage.dictionary.entries.getEntry(.{ .original_string = original }) orelse return;
        try coverage.rejections.append(self.allocator, .{
            .original = entry.key_ptr.original_string,
            .source = source,
            .stage = stage,
            .reason = reason,
        });
    }

    /// Releases the planned translations and their code edits.
    pub fn deinit(self: *Plan) void {
        for (self.replacements.items) |replacement| self.allocator.free(replacement.edits);
        self.replacements.deinit(self.allocator);
        self.pe_branch_mutations.deinit(self.allocator);
        self.pe_rip_copy_redirects.deinit(self.allocator);
        self.payload.deinit(self.allocator);
        self.inline_copies.deinit(self.allocator);
        self.allocated_copies.deinit(self.allocator);
        self.mutation_copies.deinit(self.allocator);
        self.pe_heap_copies.deinit(self.allocator);
        self.pe_inline_copies.deinit(self.allocator);
        self.pe_menu_copies.deinit(self.allocator);
        self.pe_append_stubs.deinit(self.allocator);
        self.switch_arms.deinit(self.allocator);
        self.pe_pair_stubs.deinit(self.allocator);
        self.checked_appends.deinit(self.allocator);
        self.pe_cstring_cache.deinit(self.allocator);
        self.elf_cstring_cache.deinit(self.allocator);
    }

    /// Records a move only when every reference uses a recognized consumer.
    pub fn record(
        self: *Plan,
        executable: []const u8,
        refs: []const padding.Reference,
        index: *const intersections.Index,
        owner: u64,
        address: u64,
        old_length: usize,
        translation: []const u8,
    ) !bool {
        return self.recordReferences(
            executable,
            refs,
            index,
            owner,
            address,
            old_length,
            translation,
            .all,
            null,
        );
    }

    /// Redirects confirmed references to one shared ELF literal or suffix without increasing its length.
    pub fn recordNonGrowingElfReferences(
        self: *Plan,
        executable: []const u8,
        refs: []const padding.Reference,
        index: *const intersections.Index,
        owner: u64,
        old_length: usize,
        translation: []const u8,
        imports: elf_consumer.CStringImports,
    ) !bool {
        if (refs.len == 0 or translation.len > old_length or std.mem.indexOfScalar(u8, translation, 0) != null) return false;
        return self.recordReferences(
            executable,
            refs,
            index,
            owner,
            refs[0].target,
            old_length,
            translation,
            .{
                .independent = .{ .imports = imports },
            },
            null,
        );
    }

    /// Moves verified uses of one target while leaving the source literal in place.
    pub fn recordLongIndependentReferences(
        self: *Plan,
        executable: []const u8,
        refs: []const padding.Reference,
        index: *const intersections.Index,
        owner: u64,
        old_length: usize,
        translation: []const u8,
    ) !bool {
        if (translation.len <= old_length) return false;
        return self.recordIndependentCodeReferences(
            executable,
            refs,
            index,
            owner,
            old_length,
            translation,
            null,
            null,
            null,
        );
    }

    /// Moves verified independent code references while keeping the source literal intact.
    pub fn recordIndependentCodeReferences(
        self: *Plan,
        executable: []const u8,
        refs: []const padding.Reference,
        index: *const intersections.Index,
        owner: u64,
        old_length: usize,
        translation: []const u8,
        lua_protected: ?*const lua_protection.Protected,
        path_protected: ?*const path_protection.Protected,
        xml_protected: ?*const xml_protection.Protected,
    ) !bool {
        if (refs.len == 0 or refs[0].target < owner or std.mem.indexOfScalar(u8, translation, 0) != null) return false;
        return self.recordReferences(
            executable,
            refs,
            index,
            owner,
            refs[0].target,
            old_length,
            translation,
            .{
                .independent = .{
                    .imports = self.elf_relocation_imports,
                    .lua_protected = lua_protected,
                    .path_protected = path_protected,
                    .xml_protected = xml_protected,
                },
            },
            null,
        );
    }

    /// Moves only suffix references that consume exactly the suffix via ELF _M_replace.
    pub fn recordElfReplaceSuffix(
        self: *Plan,
        executable: []const u8,
        refs: []const padding.Reference,
        index: *const intersections.Index,
        owner: u64,
        old_length: usize,
        translation: []const u8,
    ) !bool {
        if (refs.len == 0 or refs[0].target <= owner or self.pe_layout != null or std.mem.indexOfScalar(u8, translation, 0) != null) return false;
        return self.recordReferences(
            executable,
            refs,
            index,
            owner,
            refs[0].target,
            old_length,
            translation,
            .elf_replace_suffix,
            null,
        );
    }

    /// Redirects verified ELF assignments and counted replacements without moving the source literal.
    pub fn recordElfAssignmentsAndReplacements(
        self: *Plan,
        executable: []const u8,
        refs: []const padding.Reference,
        index: *const intersections.Index,
        owner: u64,
        old_length: usize,
        translation: []const u8,
    ) !bool {
        if (self.pe_layout != null or std.mem.indexOfScalar(u8, translation, 0) != null) return false;
        return self.recordReferences(
            executable,
            refs,
            index,
            owner,
            owner,
            old_length,
            translation,
            .elf_assign,
            null,
        );
    }

    /// Returns whether the ELF writer can add a separate executable segment.
    pub fn allowsElfCode(self: Plan) bool {
        return if (self.elf_payload) |payload| payload.with_code != null else true;
    }

    /// Captures both ELF payload addresses before planning any references.
    pub fn setElfPayload(self: *Plan, bytes: []const u8) void {
        self.elf_payload = elf_translation_section.payloadAddresses(bytes) catch .{};
    }

    /// Validates pointer and length edits before staging a replacement.
    fn recordReferences(
        self: *Plan,
        executable: []const u8,
        refs: []const padding.Reference,
        index: *const intersections.Index,
        owner: u64,
        address: u64,
        old_length: usize,
        translation: []const u8,
        selection: ReferenceSelection,
        switch_source: ?u64,
    ) !bool {
        if (refs.len == 0 or translation.len > std.math.maxInt(u32)) return false;
        const offset = self.payload.items.len;
        var edits = try self.allocator.alloc(ReferenceEdit, refs.len);
        var keep = false;
        defer if (!keep) self.allocator.free(edits);

        var count: usize = 0;
        for (refs) |ref| {
            if (switch_source == ref.source) continue;
            if (selection == .independent) {
                if (selection.independent.lua_protected) |lp| {
                    if (lp.isLuaCode(ref.source)) continue;
                }
                if (selection.independent.path_protected) |pp| {
                    if (pp.isPathCode(ref.source)) continue;
                }
                if (selection.independent.xml_protected) |xp| {
                    if (xp.isXmlCode(ref.source)) continue;
                }
            }
            const lengths = try self.referenceLengths(
                executable,
                ref,
                index,
                owner,
                address,
                old_length,
                translation.len,
                offset,
                refs.len == 1,
                selection,
            );
            if (lengths) |fields| {
                edits[count] = .{ .reference = ref, .lengths = fields };
                count += 1;
            } else if (selection == .all) return false;
        }
        if (count == 0 and switch_source == null) return false;
        if (count < edits.len) edits = try self.allocator.realloc(edits, count);

        try self.payload.ensureUnusedCapacity(self.allocator, translation.len + 1);
        try self.replacements.ensureUnusedCapacity(self.allocator, 1);
        self.payload.appendSliceAssumeCapacity(translation);
        self.payload.appendAssumeCapacity(0);
        self.replacements.appendAssumeCapacity(.{
            .payload_offset = offset,
            .length = @intCast(translation.len),
            .edits = edits,
        });
        keep = true;
        return true;
    }

    /// Verifies that all traces and direct edges agree on the boundaries of a shared ELF LEA.
    pub fn sharedElfPointerBoundary(
        self: *const Plan,
        ref: padding.Reference,
        index: *const intersections.Index,
    ) enum { valid, overlapping_instruction, alternate_entry } {
        const width = x86_constants.RIP_LEA_SIZE;
        if (index.touchesDifferentInstruction(ref.source, width)) return .overlapping_instruction;
        if (branch_index.hasInteriorEntry(self.branches, ref.source, ref.source + width)) return .alternate_entry;
        return .valid;
    }

    /// Classification of an ELF string reference that could not be relocated.
    pub const ElfReferenceAssessment = enum {
        pointer_table,
        unsupported_reference,
        overlapping_pointer_instruction,
        alternate_pointer_entry,
        relocation_layout_unavailable,
        alternate_length_entry,
        shared_length_operand,
        shared_pointer_instruction,
        no_verified_relocation,
    };

    /// Classifies an unredirected ELF reference using the same structural checks as relocation planning.
    pub fn assessElfReference(
        self: *const Plan,
        executable: []const u8,
        ref: padding.Reference,
        index: *const intersections.Index,
        owner: u64,
        old_length: usize,
        new_length: usize,
    ) !ElfReferenceAssessment {
        if (ref.pointer_table) return .pointer_table;
        const width = x86_constants.RIP_LEA_SIZE;
        if (ref.kind != .rip_relative or ref.instruction_length != width or ref.code_remaining < width or !decoder.isRipLea(executable[ref.file_offset..][0..width])) {
            return .unsupported_reference;
        }
        const shared_pointer = index.touchesOtherOwner(ref.source, width, owner);
        if (shared_pointer) {
            switch (self.sharedElfPointerBoundary(ref, index)) {
                .valid => {},
                .overlapping_instruction => return .overlapping_pointer_instruction,
                .alternate_entry => return .alternate_pointer_entry,
            }
        }
        if (self.elf_payload) |payload| {
            const offset = self.payload.items.len;
            const base = payload.data_only orelse return .relocation_layout_unavailable;
            const data_only = std.math.add(u64, base, offset) catch return .relocation_layout_unavailable;
            if (encoder.ripLeaDisplacement(ref.source, data_only) == null) return .relocation_layout_unavailable;
            if (payload.with_code) |with_code| {
                const target = std.math.add(u64, with_code, offset) catch return .relocation_layout_unavailable;
                if (encoder.ripLeaDisplacement(ref.source, target) == null) return .relocation_layout_unavailable;
            }
        }
        if (try padding.elfReplaceLengthOperand(executable, ref, old_length, &.{})) |operand| {
            if (try padding.elfReplaceLengthOperand(executable, ref, old_length, self.branches) == null)
                return .alternate_length_entry;
            if (new_length != old_length and index.touchesOtherOwner(operand.address, @sizeOf(u32), owner))
                return .shared_length_operand;
        }
        if (shared_pointer and try self.sharedElfPointerLengths(
            executable,
            ref,
            index,
            owner,
            old_length,
            new_length,
            true,
        ) == null) return .shared_pointer_instruction;
        return .no_verified_relocation;
    }

    /// Resolves a local count or a NUL-terminated consumer for a shared ELF LEA.
    pub fn sharedElfPointerLengths(
        self: *const Plan,
        executable: []const u8,
        ref: padding.Reference,
        index: *const intersections.Index,
        owner: u64,
        old_length: usize,
        new_length: usize,
        allow_c_string: bool,
    ) !?padding.RelocationLengths {
        if (self.sharedElfPointerBoundary(ref, index) != .valid) return null;
        if (try padding.elfReplaceLengthOperand(executable, ref, old_length, self.branches)) |operand| {
            if (old_length == new_length) return .{};
            if (index.touchesOtherOwner(operand.address, @sizeOf(u32), owner)) return null;
            return .{ .argument = operand.file_offset };
        }
        if (self.elf_relocation_imports.counted_ostream_insert) |slot| {
            if (try elf_consumer.ostreamLengthOperand(
                executable,
                ref,
                old_length,
                slot,
                self.branches,
            )) |operand| {
                if (index.touchesOtherOwner(operand.address, @sizeOf(u32), owner)) return null;
                return .{ .argument = operand.file_offset };
            }
        }
        if (self.elf_relocation_imports.memcpy) |slot| {
            if (try elf_consumer.countedAppendLengthOperand(
                executable,
                ref,
                old_length,
                slot,
                self.elf_relocation_imports.allocate,
                self.branches,
            )) |operand| {
                if (index.touchesOtherOwner(operand.address, @sizeOf(u32), owner)) return null;
                return .{ .argument = operand.file_offset };
            }
        }
        if (!allow_c_string) return null;
        // Checked appends require the separate capacity validation before redirection.
        var imports = self.elf_relocation_imports;
        imports.checked_append = null;
        return if (try elf_consumer.usesNullTerminatorWithImports(executable, ref, imports)) .{} else null;
    }

    /// Stages a translation whose PE references include merged branches split via `.dfcp` stubs.
    pub fn recordPeBranchMutations(
        self: *Plan,
        executable: []const u8,
        refs: []const padding.Reference,
        index: *const intersections.Index,
        owner: u64,
        old_length: usize,
        translation: []const u8,
    ) !bool {
        if (refs.len == 0 or translation.len > std.math.maxInt(u32) or std.mem.indexOfScalar(u8, translation, 0) != null) return false;
        const offset = self.payload.items.len;
        var edits = try self.allocator.alloc(ReferenceEdit, refs.len);
        var keep = false;
        defer if (!keep) self.allocator.free(edits);

        var count: usize = 0;
        var branch_mutated = false;
        const mut_start = self.pe_branch_mutations.items.len;
        const mut_code_start = self.inline_code_size;
        errdefer {
            self.pe_branch_mutations.shrinkRetainingCapacity(mut_start);
            self.inline_code_size = mut_code_start;
        }
        for (refs) |ref| {
            const lengths = try self.referenceLengths(
                executable,
                ref,
                index,
                owner,
                owner,
                old_length,
                translation.len,
                offset,
                refs.len == 1,
                .all,
            );
            if (lengths) |fields| {
                edits[count] = .{ .reference = ref, .lengths = fields };
                count += 1;
            } else if (try self.tryRecordPeBranchMutation(
                executable,
                ref,
                index,
                owner,
                old_length,
                translation.len,
                offset,
            )) {
                branch_mutated = true;
            } else {
                self.pe_branch_mutations.shrinkRetainingCapacity(mut_start);
                self.inline_code_size = mut_code_start;
                return false;
            }
        }
        if (!branch_mutated) return false;
        if (count < edits.len) edits = try self.allocator.realloc(edits, count);
        try self.payload.ensureUnusedCapacity(self.allocator, translation.len + 1);
        try self.replacements.ensureUnusedCapacity(self.allocator, 1);
        self.payload.appendSliceAssumeCapacity(translation);
        self.payload.appendAssumeCapacity(0);
        self.replacements.appendAssumeCapacity(.{
            .payload_offset = offset,
            .length = @intCast(translation.len),
            .edits = edits,
        });
        keep = true;
        return true;
    }

    /// Stages `.dfcp` branch-mutation stubs for remaining unpatched PE references using an existing payload offset.
    pub fn recordRemainingPeBranchMutations(
        self: *Plan,
        executable: []const u8,
        refs: []const padding.Reference,
        index: *const intersections.Index,
        owner: u64,
        old_length: usize,
        payload_offset: usize,
        new_length: usize,
    ) !bool {
        if (refs.len == 0 or new_length > std.math.maxInt(u32)) return false;
        var mutated = false;
        for (refs) |ref| {
            if (try self.referenceLengths(
                executable,
                ref,
                index,
                owner,
                owner,
                old_length,
                new_length,
                payload_offset,
                refs.len == 1,
                .all,
            ) != null) continue;
            if (try self.tryRecordPeBranchMutation(
                executable,
                ref,
                index,
                owner,
                old_length,
                new_length,
                payload_offset,
            )) {
                mutated = true;
            }
        }
        return mutated;
    }

    /// Relocates PE 3-byte scalar RIP-relative `mov` + `movzx` copies when `translation.len == old_length`.
    pub fn recordPeEqualLengthScalarCopies(
        self: *Plan,
        executable: []const u8,
        refs: []const padding.Reference,
        index: *const intersections.Index,
        owner: u64,
        old_length: usize,
        translation: []const u8,
        existing_payload_offset: ?usize,
        lua_protected: ?*const lua_protection.Protected,
        path_protected: ?*const path_protection.Protected,
        xml_protected: ?*const xml_protection.Protected,
    ) !bool {
        const layout = self.pe_layout orelse return false;
        if (old_length != 3 or translation.len != 3 or std.mem.indexOfScalar(u8, translation, 0) != null) return false;

        var payload_offset = existing_payload_offset;
        var added = false;
        for (refs) |ref| {
            if (ref.target != owner or ref.kind != .rip_relative or ref.instruction_length != 6 or ref.code_remaining < 6) continue;
            if (lua_protected) |lp| if (lp.isLuaCode(ref.source)) continue;
            if (path_protected) |pp| if (pp.isPathCode(ref.source)) continue;
            if (xml_protected) |xp| if (xp.isXmlCode(ref.source)) continue;

            const code = executable[ref.file_offset..][0..ref.code_remaining];
            const step0 = decoder.decode(code, ref.source) catch continue;
            if (step0.flow != .next or step0.length != 6 or step0.rip_relative_address != owner) continue;
            if (code[0] != 0x8b or (code[1] & 0xc7) != 0x05) continue;
            const reg0 = step0.effects.destination_register;
            if (reg0 == 0) continue;

            var off: usize = step0.length;
            if (off >= code.len) continue;
            const step1 = decoder.decode(code[off..], ref.source + off) catch continue;
            if (step1.flow != .next or !step1.effects.writes_memory or step1.effects.indexed_write != null or step1.effects.reads_memory or step1.effects.memory_width != 2 or step1.effects.source_register != reg0) continue;
            off += step1.length;
            if (off >= code.len) continue;

            const step2_addr = ref.source + off;
            const step2_file_off = ref.file_offset + off;
            const step2 = decoder.decode(code[off..], step2_addr) catch continue;
            if (step2.flow != .next or step2.length < 6 or step2.rip_relative_address != owner + 2) continue;
            const op_idx: usize = if ((code[off] & 0xf0) == 0x40) 1 else 0;
            if (off + op_idx + 2 >= code.len) continue;
            if (code[off + op_idx] != 0x0f or code[off + op_idx + 1] != 0xb6 or (code[off + op_idx + 2] & 0xc7) != 0x05) continue;
            const reg2 = step2.effects.destination_register;
            if (reg2 == 0) continue;
            off += step2.length;
            if (off >= code.len) continue;

            var step3_code = code[off..];
            var step3_addr = ref.source + off;
            var step3_found = false;
            var followed_jump = false;
            var step3_steps: usize = 0;
            const reg0_mask = registers.registerBit(reg0);
            const reg2_mask = registers.registerBit(reg2);
            const base1_mask = registers.registerBit(step1.effects.memory_base);
            var reg0_live = reg0 != reg2;
            while (step3_steps <= 4) {
                if (step3_code.len == 0) break;
                const step3 = decoder.decode(step3_code, step3_addr) catch break;
                if (step3.flow == .jump) {
                    if (followed_jump) break;
                    const jmp_target = step3.branch_target orelse break;
                    step3_code = (try pe.codeAt(executable, jmp_target)) orelse break;
                    step3_addr = jmp_target;
                    followed_jump = true;
                    continue;
                }
                if (step3.flow != .next) break;
                if (step3.effects.writes_memory and step3.effects.indexed_write == null and !step3.effects.reads_memory and step3.effects.memory_width == 1 and step3.effects.source_register == reg2) {
                    if (step3.effects.memory_base == step1.effects.memory_base and step3.effects.displacement == step1.effects.displacement + 2) {
                        const needs_liveness = followed_jump or step3_steps > 0 or index.touchesOtherOwner(ref.source, step0.length, owner) or index.touchesOtherOwner(step2_addr, step2.length, owner);
                        if (!needs_liveness or try isScalarRegsDeadAfter(
                            executable,
                            step3_code[step3.length..],
                            step3_addr + step3.length,
                            reg2_mask | (if (reg0_live) reg0_mask else 0),
                            24,
                            4,
                        )) {
                            step3_found = true;
                        }
                    }
                    break;
                }
                if (step3.effects.writes_memory) break;
                if (step3.effects.reads_memory and step3.rip_relative_address == null) break;
                if ((step3.effects.registers_written & (reg2_mask | base1_mask)) != 0) break;
                if ((step3.effects.registers_read & reg2_mask) != 0) break;
                if (reg0_live) {
                    if ((step3.effects.registers_read & reg0_mask) != 0) break;
                    if ((step3.effects.registers_fully_written & reg0_mask) != 0) reg0_live = false;
                }
                step3_code = step3_code[step3.length..];
                step3_addr += step3.length;
                step3_steps += 1;
            }
            if (!step3_found) continue;

            if (index.touchesDifferentInstruction(ref.source, step0.length)) continue;
            if (index.touchesDifferentInstruction(step2_addr, step2.length)) continue;
            if (branch_index.hasInteriorEntry(self.branches, ref.source, step2_addr + step2.length)) continue;

            const target_off = payload_offset orelse self.payload.items.len;
            const base_target = try std.math.add(u64, layout.address, target_off);
            if (encoder.rel32(ref.source, base_target, step0.length) == null) continue;
            if (encoder.rel32(step2_addr, base_target + 2, step2.length) == null) continue;
            if (payload_offset == null) {
                try self.payload.ensureUnusedCapacity(self.allocator, translation.len + 1);
                self.payload.appendSliceAssumeCapacity(translation);
                self.payload.appendAssumeCapacity(0);
                payload_offset = target_off;
            }

            try self.pe_rip_copy_redirects.append(self.allocator, .{
                .source = ref.source,
                .file_offset = ref.file_offset,
                .length = @intCast(step0.length),
                .disp_offset = @intCast(step0.length - 4),
                .payload_offset = target_off,
                .target_delta = 0,
            });
            try self.pe_rip_copy_redirects.append(self.allocator, .{
                .source = step2_addr,
                .file_offset = step2_file_off,
                .length = @intCast(step2.length),
                .disp_offset = @intCast(step2.length - 4),
                .payload_offset = target_off,
                .target_delta = 2,
            });
            added = true;
        }
        return added;
    }

    /// Attempts to stage a `.dfcp` branch-mutation stub for a merged PE `lea` reference.
    fn tryRecordPeBranchMutation(
        self: *Plan,
        executable: []const u8,
        ref: padding.Reference,
        index: *const intersections.Index,
        address: u64,
        old_length: usize,
        new_length: usize,
        offset: usize,
    ) !bool {
        const layout = self.pe_layout orelse return false;
        if (!layout.has_code_header or ref.target != address) return false;
        const candidate = (try pe_branch_mutation.recognize(
            executable,
            ref,
            old_length,
            self.branches,
            index,
        )) orelse return false;
        const approx_stub = try std.math.add(u64, layout.address, offset);
        if (encoder.nearJumpDisplacement(candidate.source, approx_stub) == null or encoder.nearJumpDisplacement(approx_stub, candidate.tail_address) == null)
            return false;
        if (!try self.canRecordPeStub(candidate.source, null, !candidate.may_fault)) return false;
        const code_size = try std.math.add(usize, self.inline_code_size, candidate.stubSize());
        try self.pe_branch_mutations.append(self.allocator, .{
            .candidate = candidate,
            .payload_offset = offset,
            .length = @intCast(new_length),
            .stub_offset = self.inline_code_size,
        });
        self.inline_code_size = code_size;
        return true;
    }

    /// Validates an individual LEA and resolves its consumer's length requirements.
    fn referenceLengths(
        self: *Plan,
        executable: []const u8,
        ref: padding.Reference,
        index: *const intersections.Index,
        owner: u64,
        address: u64,
        old_length: usize,
        new_length: usize,
        offset: usize,
        unique: bool,
        selection: ReferenceSelection,
    ) !?padding.RelocationLengths {
        if (ref.target != address or ref.kind != .rip_relative or ref.instruction_length != x86_constants.RIP_LEA_SIZE or ref.code_remaining < x86_constants.RIP_LEA_SIZE)
            return null;
        const shared_pointer = index.touchesOtherOwner(ref.source, x86_constants.RIP_LEA_SIZE, owner);
        if (shared_pointer and self.pe_layout == null and selection == .elf_assign) return null;
        const code = executable[ref.file_offset..][0..ref.code_remaining];
        if (!decoder.isRipLea(code)) return null;

        if (self.pe_layout) |layout| {
            const target = try std.math.add(u64, layout.address, offset);
            if (encoder.ripLeaDisplacement(ref.source, target) == null) return null;
            const assessment = try assessPeTargetCachedWithLengthPolicy(
                &self.pe_cstring_cache,
                self.allocator,
                executable,
                ref,
                index,
                owner,
                address,
                old_length,
                self.branches,
                new_length == old_length,
            );
            if (assessment != .supported) return null;
            return assessment.supported;
        }
        if (self.elf_payload) |payload| {
            const base = payload.data_only orelse return null;
            const data_only = std.math.add(u64, base, offset) catch return null;
            if (encoder.ripLeaDisplacement(ref.source, data_only) == null) return null;
            if (payload.with_code) |with_code| {
                const target = std.math.add(u64, with_code, offset) catch return null;
                if (encoder.ripLeaDisplacement(ref.source, target) == null) return null;
            }
        }
        if (shared_pointer) return self.sharedElfPointerLengths(
            executable,
            ref,
            index,
            owner,
            old_length,
            new_length,
            selection != .elf_replace_suffix,
        );
        const counted_suffix = address > owner and (selection == .elf_replace_suffix or selection == .all);
        const counted_independent = selection == .elf_assign or (selection == .independent and (address == owner or new_length <= old_length));
        if (counted_suffix or counted_independent) {
            if (try padding.elfReplaceLengthOperand(executable, ref, old_length, self.branches)) |operand| {
                if (index.touchesOtherOwner(operand.address, @sizeOf(u32), owner)) return null;
                return if (new_length == old_length) .{} else .{ .argument = operand.file_offset };
            }
            if (selection == .elf_replace_suffix) return null;
        }
        if (selection == .elf_assign)
            return if (try elf_consumer.usesWideCStringAssign(
                executable,
                ref,
                self.elf_relocation_imports,
                self.branches,
            )) .{} else null;
        if (self.checked_appends.get(ref.source)) |limit|
            return if (new_length <= limit and std.mem.startsWith(
                u8,
                code,
                encoder.leaRipPrefix(.rsi),
            )) .{} else null;
        if (self.elf_relocation_imports.counted_ostream_insert) |slot| {
            if (try elf_consumer.ostreamLengthOperand(
                executable,
                ref,
                old_length,
                slot,
                self.branches,
            )) |operand| {
                if (index.touchesOtherOwner(operand.address, 4, owner)) return null;
                return .{ .argument = operand.file_offset };
            }
        }
        if (selection == .all and unique and owner == address) {
            if (try elf_consumer.heapMutationLengths(
                executable,
                ref,
                index,
                old_length,
                new_length,
                self.branches,
            )) |fields| return fields;
        }
        if (selection == .independent) {
            if (try elf_consumer.usesNullTerminatorWithImportsCached(
                &self.elf_cstring_cache,
                self.allocator,
                executable,
                ref,
                selection.independent.imports,
            )) return .{};
        } else if (try elf_consumer.relocationLengthsCached(
            &self.elf_cstring_cache,
            self.allocator,
            executable,
            ref,
            index,
            owner,
            old_length,
            new_length,
            self.branches,
            unique and owner == address,
            self.elf_relocation_imports,
        )) |lengths| {
            return lengths;
        }
        if (self.elf_relocation_imports.memcpy) |slot| {
            if (try elf_consumer.countedAppendLengthOperand(
                executable,
                ref,
                old_length,
                slot,
                self.elf_relocation_imports.allocate,
                self.branches,
            )) |operand| {
                if (index.touchesOtherOwner(operand.address, @sizeOf(u32), owner)) return null;
                return .{ .argument = operand.file_offset };
            }
        }
        return if (try elf_consumer.usesSettingsAssignment(
            executable,
            ref,
            self.elf_relocation_imports,
            self.branches,
        )) .{} else null;
    }

    /// Reserves a NUL-terminated translation for a verified switch arm.
    pub fn recordSwitchArm(
        self: *Plan,
        candidate: switch_length.Candidate,
        executable: []const u8,
        refs: []const padding.Reference,
        index: *const intersections.Index,
        old_length: usize,
        translation: []const u8,
    ) !bool {
        const layout = self.pe_layout orelse return false;
        const needs_stub = candidate.continuation != null;
        if (candidate.blocked or translation.len > std.math.maxInt(u32) or std.mem.indexOfScalar(u8, translation, 0) != null or (needs_stub and (!layout.has_code_header or !try self.canRecordPeStub(candidate.ref.source - candidate.prefix_size, null, true))) or (!needs_stub and encoder.ripLeaDisplacement(candidate.ref.source +
            3, layout.address + self.payload.items.len) == null)) return false;
        const code_size = if (needs_stub)
            try std.math.add(usize, self.inline_code_size, candidate.sharedStubSize())
        else
            self.inline_code_size;
        const offset = self.payload.items.len;
        try self.switch_arms.ensureUnusedCapacity(self.allocator, 1);
        const address = candidate.ref.target;
        const recorded = try self.recordReferences(
            executable,
            refs,
            index,
            address,
            address,
            old_length,
            translation,
            .all,
            candidate.ref.source,
        );
        if (!recorded) {
            if (candidate.continuation == null or candidate.preserved_length != null) return false;
            // The verified arm gets its own arguments. Other users retain the source bytes.
            if (!try self.recordReferences(
                executable,
                (&candidate.ref)[0..1],
                index,
                address,
                address,
                old_length,
                translation,
                .all,
                candidate.ref.source,
            )) return false;
        }

        self.switch_arms.appendAssumeCapacity(.{
            .candidate = candidate,
            .offset = offset,
            .length = @intCast(translation.len),
            .stub_offset = if (needs_stub) self.inline_code_size else null,
        });
        self.inline_code_size = code_size;
        return true;
    }

    /// Stages the two selected literals and their common length as one operation.
    pub fn recordPePair(self: *Plan, candidate: pe_pair.Candidate, first: []const u8, second: []const u8) !bool {
        const layout = self.pe_layout orelse return false;
        if (candidate.blocked or @max(first.len, second.len) > std.math.maxInt(u32) or std.mem.indexOfScalar(u8, first, 0) != null or std.mem.indexOfScalar(u8, second, 0) != null) return false;
        const first_offset = self.payload.items.len;
        const second_offset = first_offset + first.len + 1;
        if (first.len != second.len) return self.recordPePairStub(.{ .branch = candidate }, first, second);
        if (encoder.ripLeaDisplacement(candidate.first.source, @as(u64, layout.address) + first_offset) == null or encoder.ripLeaDisplacement(candidate.second.source, @as(u64, layout.address) +
            second_offset) == null) return false;
        const first_edits = try self.allocator.dupe(ReferenceEdit, &.{.{
            .reference = candidate.first,
            .lengths = .{ .argument = candidate.operand.file_offset },
        }});
        errdefer self.allocator.free(first_edits);
        const second_edits = try self.allocator.dupe(
            ReferenceEdit,
            &.{.{ .reference = candidate.second, .lengths = .{} }},
        );
        errdefer self.allocator.free(second_edits);
        try self.payload.ensureUnusedCapacity(self.allocator, first.len + second.len + 2);
        try self.replacements.ensureUnusedCapacity(self.allocator, 2);
        self.appendPePairPayload(first, second);
        self.replacements.appendAssumeCapacity(.{
            .payload_offset = first_offset,
            .length = @intCast(first.len),
            .edits = first_edits,
        });
        self.replacements.appendAssumeCapacity(.{
            .payload_offset = second_offset,
            .length = @intCast(second.len),
            .edits = second_edits,
        });
        return true;
    }

    /// Stages both translated values for a verified conditional move.
    pub fn recordPeCmovPair(self: *Plan, candidate: pe_cmov.Candidate, first: []const u8, second: []const u8) !bool {
        if (candidate.blocked or @max(first.len, second.len) > std.math.maxInt(u32) or std.mem.indexOfScalar(u8, first, 0) != null or std.mem.indexOfScalar(u8, second, 0) != null) return false;
        return self.recordPePairStub(.{ .cmov = candidate }, first, second);
    }

    /// Reserves both translations and the executable block together.
    fn recordPePairStub(self: *Plan, selection: PePairSelection, first: []const u8, second: []const u8) !bool {
        const layout = self.pe_layout orelse return false;
        if (!layout.has_code_header) return false;
        if (!switch (selection) {
            .branch => |candidate| try self.canRecordPeStub(candidate.first.source, candidate.second.source, true),
            .cmov => |candidate| try self.canRecordPeStub(
                candidate.first.source,
                null,
                candidate.kind != .setcc,
            ),
        }) return false;
        const first_offset = self.payload.items.len;
        const second_offset = first_offset + first.len + 1;
        const code_size = try std.math.add(usize, self.inline_code_size, selection.stubSize());
        try self.payload.ensureUnusedCapacity(self.allocator, first.len + second.len + 2);
        try self.pe_pair_stubs.append(self.allocator, .{
            .selection = selection,
            .offsets = .{ first_offset, second_offset },
            .lengths = .{ @intCast(first.len), @intCast(second.len) },
            .stub_offset = self.inline_code_size,
        });
        self.appendPePairPayload(first, second);
        self.inline_code_size = code_size;
        return true;
    }

    /// Appends the reserved space for two independent NUL-terminated translations.
    fn appendPePairPayload(self: *Plan, first: []const u8, second: []const u8) void {
        self.payload.appendSliceAssumeCapacity(first);
        self.payload.appendAssumeCapacity(0);
        self.payload.appendSliceAssumeCapacity(second);
        self.payload.appendAssumeCapacity(0);
    }

    /// Stages the padded payload and the code patch for a verified inline copy.
    pub fn recordInlineCopy(self: *Plan, candidate: inline_copy.Candidate, raw_translation: []const u8) !bool {
        const translation = if (candidate.center_operand != null)
            trimLegacyCenterPadding(raw_translation)
        else
            raw_translation;
        if (std.mem.indexOfScalar(u8, translation, 0) != null) return false;
        const width = inline_copy.payloadWidth(candidate, translation.len) orelse return false;
        const out_of_line = inline_copy.copyWidth(candidate, translation.len) == null;
        if (out_of_line and !self.allowsElfCode()) return false;
        const code_size = if (out_of_line)
            try std.math.add(usize, self.inline_code_size, inline_copy.stubSize(candidate, width))
        else
            self.inline_code_size;
        const offset = self.payload.items.len;
        try self.payload.ensureUnusedCapacity(self.allocator, width);
        try self.inline_copies.ensureUnusedCapacity(self.allocator, 1);
        self.payload.appendSliceAssumeCapacity(translation);
        self.payload.appendNTimesAssumeCapacity(0, width - translation.len);
        var centered_candidate = candidate;
        centered_candidate.centerOnTranslation(translation.len);
        self.inline_copies.appendAssumeCapacity(.{
            .candidate = centered_candidate,
            .payload_offset = offset,
            .width = width,
            .stub_offset = if (out_of_line) self.inline_code_size else null,
        });
        self.inline_code_size = code_size;
        self.stub_count += @intFromBool(out_of_line);
        try self.recordKey(candidate.original[0..candidate.original_len]);
        return true;
    }

    /// Records an ELF translation with a bounded copy or a verified allocation resize.
    pub fn recordAllocatedCopy(self: *Plan, candidate: allocated_copy.Candidate, raw_translation: []const u8) !bool {
        const translation = if (candidate.menu != null) trimLegacyCenterPadding(raw_translation) else raw_translation;
        if (candidate.blocked or translation.len == 0 or (if (candidate.inline_object != null and !candidate.growable)
            translation.len >= allocated_copy.PAYLOAD_SIZE
        else if (candidate.rep_copy or candidate.sso_allocator != null or candidate.growable) translation.len >= std.math.maxInt(
            i32,
        ) else translation.len > candidate.original.len) or std.mem.indexOfScalar(u8, translation, 0) != null) return false;
        const out_of_line = candidate.inline_object != null or candidate.inline_paragraph != null or candidate.late_length_store != null or candidate.general_heap != null or (!candidate.rep_copy and candidate.menu == null and translation.len >= allocated_copy.PAYLOAD_SIZE);
        const minimum_width: usize = if (candidate.rep_copy) 0 else allocated_copy.PAYLOAD_SIZE;
        const width = @max(translation.len + 1, minimum_width);
        if (out_of_line and !self.allowsElfCode()) return false;
        const code_size = if (out_of_line)
            try std.math.add(usize, self.inline_code_size, if (candidate.sso_allocator != null)
                allocated_copy.paragraphStubSize(candidate, translation.len)
            else
                allocated_copy.stubSize(candidate, translation.len))
        else
            self.inline_code_size;
        const offset = self.payload.items.len;
        try self.payload.ensureUnusedCapacity(self.allocator, width);
        try self.allocated_copies.ensureUnusedCapacity(self.allocator, 1);
        self.payload.appendSliceAssumeCapacity(translation);
        self.payload.appendNTimesAssumeCapacity(0, width - translation.len);
        self.allocated_copies.appendAssumeCapacity(.{
            .candidate = candidate,
            .payload_offset = offset,
            .length = @intCast(translation.len),
            .stub_offset = if (out_of_line) self.inline_code_size else null,
        });
        self.inline_code_size = code_size;
        self.stub_count += @intFromBool(out_of_line);
        try self.recordKey(candidate.original);
        return true;
    }

    /// Stages a translation used by both paths of a verified append.
    pub fn recordMutationCopy(self: *Plan, candidate: mutation_copy.Candidate, translation: []const u8) !void {
        const width = candidate.payloadWidth(translation.len);
        const offset = self.payload.items.len;
        const code_size = try std.math.add(usize, self.inline_code_size, candidate.stubSize(translation.len));
        try self.payload.ensureUnusedCapacity(self.allocator, width + 1);
        try self.mutation_copies.ensureUnusedCapacity(self.allocator, 1);
        self.payload.appendSliceAssumeCapacity(translation);
        self.payload.appendNTimesAssumeCapacity(' ', width - translation.len);
        self.payload.appendAssumeCapacity(0);
        self.mutation_copies.appendAssumeCapacity(.{
            .candidate = candidate,
            .payload_offset = offset,
            .length = @intCast(width),
            .stub_offset = self.inline_code_size,
        });
        self.inline_code_size = code_size;
        self.stub_count += 1;
    }

    /// Stages a complete heap-text copy and its code block.
    pub fn recordPeHeapCopy(self: *Plan, candidate: pe_heap.Candidate, translation: []const u8) !bool {
        const layout = self.pe_layout orelse return false;
        if (candidate.blocked or translation.len == 0 or translation.len > 4079 or std.mem.indexOfScalar(u8, translation, 0) != null) return false;
        const in_place = pe_heap.canWriteInline(candidate, translation.len);
        if (!in_place and (!layout.has_code_header or !try self.canRecordPeStub(candidate.address, null, true) or ((!candidate.can_grow or (candidate.render_slot != null and !candidate.packed_fields)) and translation.len > candidate.original_capacity))) return false;

        const offset = self.payload.items.len;
        const code_size = if (in_place)
            self.inline_code_size
        else
            try std.math.add(usize, self.inline_code_size, pe_heap.stubSize(candidate));
        try self.payload.ensureUnusedCapacity(self.allocator, translation.len + 1);
        try self.pe_heap_copies.append(self.allocator, .{
            .candidate = candidate,
            .payload_offset = offset,
            .length = @intCast(translation.len),
            .stub_offset = if (in_place) null else self.inline_code_size,
        });
        self.payload.appendSliceAssumeCapacity(translation);
        self.payload.appendAssumeCapacity(0);
        self.inline_code_size = code_size;
        self.stub_count += @intFromBool(!in_place);
        try self.recordKey(candidate.original);
        return true;
    }

    /// Records a PE copy whose translation fits in the original inline object.
    pub fn recordPeInlineCopy(self: *Plan, candidate: pe_inline.Candidate, translation: []const u8) !bool {
        const layout = self.pe_layout orelse return false;
        if (candidate.blocked or translation.len == 0 or translation.len >= 4096 or (translation.len >= pe_inline.PAYLOAD_SIZE and candidate.heap_constructor == null) or std.mem.indexOfScalar(u8, translation, 0) != null) return false;
        const offset = self.payload.items.len;
        const needs_stub = translation.len >= pe_inline.PAYLOAD_SIZE and candidate.span < pe_inline.heapSetupSize(candidate);
        if (needs_stub) {
            if (!layout.has_code_header or candidate.span < pe_inline.JMP_REL32_SIZE) return false;
            if (!try self.canRecordPeStub(candidate.address, null, true)) return false;
            const payload_addr = @as(u64, layout.address) + offset;
            const approx_stub = payload_addr + self.inline_code_size;
            if (!pe_inline.canWriteStub(candidate, payload_addr, approx_stub)) return false;
        } else if (encoder.ripLeaDisplacement(candidate.address, @as(u64, layout.address) + offset) == null) {
            return false;
        }
        const stub_offset: ?usize = if (needs_stub) self.inline_code_size else null;
        const next_code_size = if (needs_stub)
            try std.math.add(usize, self.inline_code_size, pe_inline.stubSize(candidate))
        else
            self.inline_code_size;
        const width = @max(pe_inline.PAYLOAD_SIZE, translation.len + 1);
        try self.payload.ensureUnusedCapacity(self.allocator, width);
        try self.pe_inline_copies.ensureUnusedCapacity(self.allocator, 1);
        self.payload.appendSliceAssumeCapacity(translation);
        self.payload.appendNTimesAssumeCapacity(0, width - translation.len);
        self.pe_inline_copies.appendAssumeCapacity(.{
            .candidate = candidate,
            .payload_offset = offset,
            .length = @intCast(translation.len),
            .stub_offset = stub_offset,
        });
        if (needs_stub) {
            self.inline_code_size = next_code_size;
            self.stub_count += 1;
        }
        try self.recordKey(candidate.original[0..candidate.original_len]);
        return true;
    }

    /// Records a menu translation that fits the original scratch buffer and code span.
    pub fn recordPeMenuCopy(self: *Plan, candidate: pe_menu.Candidate, raw_translation: []const u8) !bool {
        const translation = trimLegacyCenterPadding(raw_translation);
        if (candidate.blocked or std.mem.indexOfScalar(u8, translation, 0) != null) return false;
        const width = pe_menu.payloadWidth(candidate, translation.len) orelse return false;
        const offset = self.payload.items.len;
        try self.payload.ensureUnusedCapacity(self.allocator, width);
        try self.pe_menu_copies.append(
            self.allocator,
            .{ .candidate = candidate, .payload_offset = offset, .width = width },
        );
        self.payload.appendSliceAssumeCapacity(translation);
        self.payload.appendNTimesAssumeCapacity(0, width - translation.len);
        try self.recordKey(candidate.original[0..candidate.original_len]);
        return true;
    }

    /// Verifies the frame inherited by a proposed PE out-of-line block.
    pub fn canRecordPeStub(self: Plan, origin: u64, second_entry: ?u64, allow_handlers: bool) !bool {
        const bytes = self.pe_source orelse return true;
        return pe.supportsStubFrameWithOptions(bytes, origin, second_entry, allow_handlers);
    }

    /// Records the read-only bytes for an inline subtitle copy.
    pub fn recordPeAppendPayload(self: *Plan, edit: *pe_append.Edit) !bool {
        const payload = edit.payload orelse return true;
        const layout = self.pe_layout orelse return false;
        if (!edit.bindPayload(@as(u64, layout.address) + self.payload.items.len)) return false;
        try self.payload.appendSlice(self.allocator, &payload);
        return true;
    }

    /// Reserves executable space for an append fragment that outgrows its instructions.
    pub fn recordPeAppendStub(self: *Plan, edit: pe_append.Edit) !void {
        const code_size = try std.math.add(usize, self.inline_code_size, pe_append.stubSize(edit));
        try self.pe_append_stubs.ensureUnusedCapacity(self.allocator, 1);
        // The PE section writer requires a nonempty read-only payload even for code-only edits.
        if (self.payload.items.len == 0) try self.payload.append(self.allocator, 0);
        self.pe_append_stubs.appendAssumeCapacity(.{ .edit = edit, .offset = self.inline_code_size });
        self.inline_code_size = code_size;
    }

    /// Collects out-of-line PE ranges and the instruction sites whose frames they inherit.
    fn peStubRanges(self: Plan) ![]pe.StubRange {
        var stubs: std.ArrayList(pe.StubRange) = .empty;
        defer stubs.deinit(self.allocator);
        for (self.pe_heap_copies.items) |copy| if (copy.stub_offset) |offset| try stubs.append(self.allocator, .{
            .origin = copy.candidate.address,
            .offset = offset,
            .size = pe_heap.stubSize(copy.candidate),
            .allow_handlers = true,
        });
        for (self.pe_inline_copies.items) |copy| if (copy.stub_offset) |offset| try stubs.append(self.allocator, .{
            .origin = copy.candidate.address,
            .offset = offset,
            .size = pe_inline.stubSize(copy.candidate),
        });
        for (self.pe_append_stubs.items) |stub| try stubs.append(self.allocator, .{
            .origin = stub.edit.address,
            .offset = stub.offset,
            .size = pe_append.stubSize(stub.edit),
        });
        for (self.pe_pair_stubs.items) |stub| try stubs.append(self.allocator, .{
            .origin = switch (stub.selection) {
                .branch => |candidate| candidate.first.source,
                .cmov => |candidate| candidate.first.source,
            },
            .second_entry = switch (stub.selection) {
                .branch => |candidate| candidate.second.source,
                .cmov => null,
            },
            .offset = stub.stub_offset,
            .size = stub.selection.stubSize(),
            .allow_handlers = switch (stub.selection) {
                .branch => true,
                .cmov => |candidate| candidate.kind != .setcc,
            },
        });
        for (self.switch_arms.items) |arm| {
            if (arm.stub_offset) |offset| try stubs.append(self.allocator, .{
                .origin = arm.candidate.ref.source - arm.candidate.prefix_size,
                .offset = offset,
                .size = arm.candidate.sharedStubSize(),
                .allow_handlers = true,
            });
        }
        for (self.pe_branch_mutations.items) |entry| {
            try stubs.append(self.allocator, .{
                .origin = entry.candidate.source,
                .offset = entry.stub_offset,
                .size = entry.candidate.stubSize(),
                .allow_handlers = !entry.candidate.may_fault,
            });
        }
        std.mem.sort(pe.StubRange, stubs.items, {}, pe.StubRange.lessThan);
        return stubs.toOwnedSlice(self.allocator);
    }

    /// Returns the virtual and file bounds for an emitted stub at `offset` within `code`.
    fn stubSection(code: executable_layout.Section, offset: usize, size: usize) executable_layout.Section {
        return .{
            .address = code.address + offset,
            .offset = code.offset + offset,
            .size = size,
        };
    }

    /// Applies direct reference replacements and inline/PE-copy edits to `out_bytes`.
    fn applyInlineAndPeEdits(
        self: Plan,
        out_bytes: []u8,
        base_address: u64,
        code_section: ?executable_layout.Section,
    ) !void {
        const codeAt = if (self.pe_layout != null) &pe.codeAt else &elf.codeAt;
        for (self.replacements.items) |replacement| {
            const address = try std.math.add(u64, base_address, replacement.payload_offset);
            for (replacement.edits) |edit| {
                const ref = edit.reference;
                const mapped = (try codeAt(out_bytes, ref.source)) orelse return error.InvalidStringReference;
                try encoder.redirectRipLea(
                    out_bytes,
                    mapped,
                    ref.source,
                    ref.file_offset,
                    ref.target,
                    address,
                );
                edit.lengths.apply(out_bytes, replacement.length);
            }
        }
        for (self.pe_rip_copy_redirects.items) |redirect| {
            const target = try std.math.add(u64, base_address, redirect.payload_offset + redirect.target_delta);
            const disp = encoder.rel32(redirect.source, target, redirect.length) orelse
                return error.StringReferenceOutOfRange;
            std.mem.writeInt(i32, out_bytes[redirect.file_offset + redirect.disp_offset ..][0..4], disp, .little);
        }
        for (self.inline_copies.items) |copy| {
            const address = try std.math.add(u64, base_address, copy.payload_offset);
            if (copy.stub_offset) |offset| {
                try inline_copy.writeStub(
                    out_bytes,
                    copy.candidate,
                    address,
                    copy.width,
                    stubSection(code_section.?, offset, inline_copy.stubSize(copy.candidate, copy.width)),
                );
            } else {
                try inline_copy.write(out_bytes, copy.candidate, address, copy.width);
            }
        }
        for (self.pe_heap_copies.items) |copy| {
            const address = base_address + copy.payload_offset;
            if (copy.stub_offset) |offset| {
                try pe_heap.write(
                    out_bytes,
                    copy.candidate,
                    address,
                    copy.length,
                    stubSection(code_section.?, offset, pe_heap.stubSize(copy.candidate)),
                );
            } else try pe_heap.writeInline(out_bytes, copy.candidate, address, copy.length);
        }
        for (self.pe_inline_copies.items) |copy| {
            const address = try std.math.add(u64, base_address, copy.payload_offset);
            if (copy.stub_offset) |offset| {
                const code = code_section.?;
                try pe_inline.writeStub(
                    out_bytes,
                    copy.candidate,
                    address,
                    copy.length,
                    .{
                        .address = code.address + offset,
                        .offset = code.offset + offset,
                        .size = pe_inline.stubSize(copy.candidate),
                    },
                );
            } else try pe_inline.write(out_bytes, copy.candidate, address, copy.length);
        }
        for (self.pe_menu_copies.items) |copy| {
            const address = try std.math.add(u64, base_address, copy.payload_offset);
            try pe_menu.write(out_bytes, copy.candidate, address, copy.width);
        }
        for (self.pe_append_stubs.items) |stub| {
            try pe_append.writeStub(
                out_bytes,
                stub.edit,
                stubSection(code_section.?, stub.offset, pe_append.stubSize(stub.edit)),
            );
        }
    }

    /// Applies allocated-copy, branch-mutation, pair-stub, and switch-arm edits to `out_bytes`.
    fn applyStubAndAllocatedEdits(
        self: Plan,
        out_bytes: []u8,
        base_address: u64,
        code_section: ?executable_layout.Section,
    ) !void {
        for (self.allocated_copies.items) |copy| {
            const address = try std.math.add(u64, base_address, copy.payload_offset);
            if (copy.stub_offset) |offset| {
                const code = code_section.?;
                if (copy.candidate.sso_allocator != null) {
                    try allocated_copy.writeParagraphStub(
                        out_bytes,
                        copy.candidate,
                        address,
                        copy.length,
                        stubSection(code, offset, allocated_copy.paragraphStubSize(copy.candidate, copy.length)),
                    );
                } else {
                    try allocated_copy.writeStub(
                        out_bytes,
                        copy.candidate,
                        address,
                        copy.length,
                        stubSection(code, offset, allocated_copy.stubSize(copy.candidate, copy.length)),
                    );
                }
            } else if (copy.candidate.sso_immediate) {
                try allocated_copy.writeImmediateSso(
                    out_bytes,
                    copy.candidate,
                    self.payload.items[copy.payload_offset..][0..copy.length],
                );
            } else {
                try allocated_copy.write(out_bytes, copy.candidate, address, copy.length);
                allocated_copy.writeMenuOperands(
                    out_bytes,
                    copy.candidate,
                    self.payload.items[copy.payload_offset..][0..copy.length],
                );
            }
        }
        for (self.mutation_copies.items) |copy| {
            const address = try std.math.add(u64, base_address, copy.payload_offset);
            try mutation_copy.write(
                out_bytes,
                copy.candidate,
                address,
                self.payload.items[copy.payload_offset..][0..copy.length],
                stubSection(code_section.?, copy.stub_offset, copy.candidate.stubSize(copy.length)),
            );
        }
        for (self.pe_pair_stubs.items) |copy| {
            const targets = [2]u64{
                try std.math.add(u64, base_address, copy.offsets[0]),
                try std.math.add(u64, base_address, copy.offsets[1]),
            };
            const stub = stubSection(code_section.?, copy.stub_offset, copy.selection.stubSize());
            switch (copy.selection) {
                .branch => |candidate| try pe_pair.writeStub(
                    out_bytes,
                    candidate,
                    targets,
                    copy.lengths,
                    stub,
                ),
                .cmov => |candidate| try pe_cmov.writeStub(
                    out_bytes,
                    candidate,
                    targets,
                    copy.lengths,
                    stub,
                ),
            }
        }
        for (self.switch_arms.items) |arm| {
            const target = base_address + arm.offset;
            if (arm.stub_offset) |offset| {
                try arm.candidate.writeSharedLengthStub(
                    out_bytes,
                    target,
                    arm.length,
                    stubSection(code_section.?, offset, arm.candidate.sharedStubSize()),
                );
            } else {
                try arm.candidate.write(out_bytes, target, arm.length);
            }
        }
        for (self.pe_branch_mutations.items) |entry| {
            const target = try std.math.add(u64, base_address, entry.payload_offset);
            try pe_branch_mutation.writeStub(
                out_bytes,
                entry.candidate,
                target,
                entry.length,
                stubSection(code_section.?, entry.stub_offset, entry.candidate.stubSize()),
            );
        }
    }

    /// Creates the format-specific section and applies the confirmed edits.
    pub fn apply(self: Plan, bytes: []const u8) !?[]u8 {
        if (self.payload.items.len == 0) return null;
        const image: struct {
            bytes: []u8,
            address: u64,
            code: ?executable_layout.Section = null,
        } = if (self.pe_layout) |layout| image: {
            const stubs = try self.peStubRanges();
            defer self.allocator.free(stubs);
            const result = try pe.addTranslationSectionsWithUnwind(
                self.allocator,
                bytes,
                layout,
                self.payload.items,
                self.inline_code_size,
                stubs,
            );
            break :image .{ .bytes = result.bytes, .address = layout.address, .code = result.code };
        } else image: {
            const result = try elf.addTranslationSections(
                self.allocator,
                bytes,
                self.payload.items,
                self.inline_code_size,
            );
            break :image .{ .bytes = result.bytes, .address = result.section.address, .code = result.code };
        };
        errdefer self.allocator.free(image.bytes);
        try self.applyInlineAndPeEdits(image.bytes, image.address, image.code);
        try self.applyStubAndAllocatedEdits(image.bytes, image.address, image.code);
        return image.bytes;
    }

    /// Collects redirected instruction source addresses and allocated-copy originals for analysis reporting.
    pub fn collectAnalysisRedirects(
        self: *const Plan,
        executable: []const u8,
        redirects: *std.AutoHashMap(u64, void),
        allocated_originals: *std.AutoHashMap(u64, []const u8),
    ) !void {
        for (self.replacements.items) |replacement| {
            for (replacement.edits) |edit| try redirects.put(edit.reference.source, {});
        }
        for (self.mutation_copies.items) |copy| {
            try redirects.put(copy.candidate.ref.source, {});
        }
        for (self.allocated_copies.items) |copy| {
            if (copy.candidate.load_file_offset == 0) continue;
            const code_sec = (try elf.codeSectionAt(executable, copy.candidate.address)) orelse continue;
            if (copy.candidate.load_file_offset < code_sec.offset or copy.candidate.load_file_offset - code_sec.offset >= code_sec.size) continue;
            const source_addr = code_sec.address + (copy.candidate.load_file_offset - code_sec.offset);
            try redirects.put(source_addr, {});
            if (copy.candidate.rep_copy or (copy.candidate.inline_paragraph == null and copy.candidate.inline_object == null)) {
                if (decoder.decode(executable[copy.candidate.load_file_offset..], source_addr) catch null) |step| {
                    if (step.rip_relative_address) |target| {
                        try allocated_originals.put(target, copy.candidate.original);
                    }
                }
            }
        }
        for (self.pe_heap_copies.items) |copy| {
            try recordRedirectedSpan(
                executable,
                copy.candidate.file_offset,
                copy.candidate.address,
                copy.candidate.span,
                redirects,
            );
        }
        for (self.pe_inline_copies.items) |copy| {
            try recordRedirectedSpan(
                executable,
                copy.candidate.file_offset,
                copy.candidate.address,
                copy.candidate.span,
                redirects,
            );
        }
        for (self.pe_menu_copies.items) |copy| {
            try recordRedirectedSpan(
                executable,
                copy.candidate.file_offset,
                copy.candidate.address,
                copy.candidate.span,
                redirects,
            );
        }
        for (self.switch_arms.items) |arm| try redirects.put(arm.candidate.ref.source, {});
        for (self.pe_branch_mutations.items) |entry| try redirects.put(entry.candidate.source, {});
        for (self.pe_rip_copy_redirects.items) |redirect| try redirects.put(redirect.source, {});
        for (self.pe_pair_stubs.items) |pair| {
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
    }

    /// Returns true if `file_offset` (2-byte immediate) overlaps any planned PE in-place code rewrite span.
    pub fn overlapsPeCopySpan(self: *const Plan, file_offset: usize) bool {
        const end = file_offset + 2;
        for (self.pe_heap_copies.items) |copy| {
            if (end > copy.candidate.file_offset and file_offset < copy.candidate.file_offset + copy.candidate.span) return true;
        }
        for (self.pe_inline_copies.items) |copy| {
            if (end > copy.candidate.file_offset and file_offset < copy.candidate.file_offset + copy.candidate.span) return true;
        }
        for (self.pe_menu_copies.items) |copy| {
            if (end > copy.candidate.file_offset and file_offset < copy.candidate.file_offset + copy.candidate.span) return true;
        }
        return false;
    }
};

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

/// Classification of a PE string reference for relocation eligibility or rejection.
pub const PeReferenceAssessment = union(enum) {
    supported: padding.RelocationLengths,
    pointer_table,
    absolute_pointer,
    interior_reference,
    unsupported_pointer,
    shared_pointer_instruction,
    shared_length_operand,
    unsupported_consumer,
    rdx_access,
    r8_access,
    control_flow,
};

/// Describes whether this PE reference has a usable relocation, or why it was rejected.
pub fn assessPeReference(
    executable: []const u8,
    ref: padding.Reference,
    index: *const intersections.Index,
    owner: u64,
    old_length: usize,
    branches: []const branch_index.DirectBranch,
) !PeReferenceAssessment {
    return assessPeTarget(
        executable,
        ref,
        index,
        owner,
        owner,
        old_length,
        branches,
    );
}

/// Checks an exact PE target while retaining the enclosing literal as trace owner.
/// Assesses whether a PE reference to `target` can be relocated, using `cache` when provided.
pub fn assessPeTargetCached(
    cache: ?*pe.CStringClassificationCache,
    allocator: ?std.mem.Allocator,
    executable: []const u8,
    ref: padding.Reference,
    index: *const intersections.Index,
    owner: u64,
    target: u64,
    old_length: usize,
    branches: []const branch_index.DirectBranch,
) !PeReferenceAssessment {
    return assessPeTargetCachedWithLengthPolicy(
        cache,
        allocator,
        executable,
        ref,
        index,
        owner,
        target,
        old_length,
        branches,
        false,
    );
}

fn assessPeTargetCachedWithLengthPolicy(
    cache: ?*pe.CStringClassificationCache,
    allocator: ?std.mem.Allocator,
    executable: []const u8,
    ref: padding.Reference,
    index: *const intersections.Index,
    owner: u64,
    target: u64,
    old_length: usize,
    branches: []const branch_index.DirectBranch,
    allow_equal_length_consumer: bool,
) !PeReferenceAssessment {
    if (ref.pointer_table) return .pointer_table;
    if (ref.kind != .rip_relative) return .absolute_pointer;
    if (ref.target != target) return .interior_reference;
    if (ref.instruction_length != x86_constants.RIP_LEA_SIZE or ref.code_remaining < x86_constants.RIP_LEA_SIZE) return .unsupported_pointer;
    const code = executable[ref.file_offset..][0..ref.code_remaining];
    if (!decoder.isRipLea(code)) return .unsupported_pointer;
    if (index.touchesOtherOwner(ref.source, x86_constants.RIP_LEA_SIZE, owner)) {
        if (index.touchesDifferentInstruction(ref.source, x86_constants.RIP_LEA_SIZE) or branch_index.hasInteriorEntry(branches, ref.source, ref.source + x86_constants.RIP_LEA_SIZE))
            return .shared_pointer_instruction;
        if (ref.preceding_r8d_distance == pe.R8D_LOAD_SIZE) {
            if (try padding.peLengthOperand(executable, ref, old_length)) |operand| {
                const load_start = ref.source - pe.R8D_LOAD_SIZE;
                if (operand.address == load_start + pe.R8D_LOAD_PREFIX.len and !index.touchesDifferentInstruction(load_start, pe.R8D_LOAD_SIZE) and !branch_index.hasInteriorEntry(branches, load_start, ref.source))
                    return .{ .supported = .{ .argument = operand.file_offset } };
            }
        } else if (try padding.peLengthOperand(executable, ref, old_length)) |operand| {
            if (operand.address >= ref.source + x86_constants.RIP_LEA_SIZE and !index.touchesDifferentInstruction(ref.source, x86_constants.RIP_LEA_SIZE) and !branch_index.hasInteriorEntry(branches, ref.source, ref.source + x86_constants.RIP_LEA_SIZE) and !branch_index.hasInteriorEntry(branches, ref.source, operand.address + 4)) {
                if (!index.touchesOtherOwner(operand.address, 4, owner))
                    return .{ .supported = .{ .argument = operand.file_offset } };
                if (allow_equal_length_consumer)
                    return .{ .supported = .{} };
            }
        }
        return switch (try pe.classifyCStringPathCached(
            cache,
            allocator,
            executable,
            ref.source,
            code,
        )) {
            .recognized => .{ .supported = .{} },
            else => .shared_pointer_instruction,
        };
    }
    if (try padding.peLengthOperand(executable, ref, old_length)) |operand| {
        if (index.touchesOtherOwner(operand.address, 4, owner)) {
            return if (allow_equal_length_consumer) .{ .supported = .{} } else .shared_length_operand;
        }
        return .{ .supported = .{ .argument = operand.file_offset } };
    }
    if (allow_equal_length_consumer) {
        if (try padding.peLengthOperandWithMemcpy(executable, ref, old_length, true)) |_| {
            return .{ .supported = .{} };
        }
    }
    return switch (try pe.classifyCStringPathCached(
        cache,
        allocator,
        executable,
        ref.source,
        code,
    )) {
        .recognized => .{ .supported = .{} },
        .unsupported_pointer => .unsupported_pointer,
        .lua_field_lookup,
        .comparison_lookup,
        .protected_consumer,
        .mixed_lua_field_lookup,
        .mixed_comparison_lookup,
        .mixed_protected_consumer,
        .length_consumer,
        .unsupported_consumer,
        => .unsupported_consumer,
        .rdx_access => .rdx_access,
        .r8_access => .r8_access,
        .control_flow => .control_flow,
    };
}

/// Verifies that `reg_mask` is overwritten without being read (and without non-RIP memory reads) after `step3`.
fn isScalarRegsDeadAfter(
    executable: []const u8,
    start_code: []const u8,
    start_address: u64,
    reg_mask: u16,
    steps_left: u8,
    choices_left: u8,
) !bool {
    var code = start_code;
    var pc = start_address;
    var remaining = steps_left;
    while (remaining > 0) : (remaining -= 1) {
        if (code.len == 0) return false;
        const step = decoder.decode(code, pc) catch return false;
        if (step.effects.reads_memory and step.rip_relative_address == null) return false;
        if (!step.effects.zero_source and (step.effects.registers_read & reg_mask) != 0) return false;
        if ((step.effects.registers_fully_written & reg_mask) != 0) {
            const next_mask = reg_mask & ~step.effects.registers_fully_written;
            if (next_mask == 0) return true;
            return isScalarRegsDeadAfter(
                executable,
                code[step.length..],
                pc + step.length,
                next_mask,
                remaining - 1,
                choices_left,
            );
        }
        if (step.flow == .jump) {
            const target = step.branch_target orelse return false;
            code = (try pe.codeAt(executable, target)) orelse return false;
            pc = target;
            continue;
        }
        if (step.flow == .conditional) {
            if (choices_left == 0) return false;
            const target = step.branch_target orelse return false;
            if (!try isScalarRegsDeadAfter(
                executable,
                code[step.length..],
                pc + step.length,
                reg_mask,
                remaining - 1,
                choices_left - 1,
            )) {
                return false;
            }
            const taken_code = (try pe.codeAt(executable, target)) orelse return false;
            return isScalarRegsDeadAfter(
                executable,
                taken_code,
                target,
                reg_mask,
                remaining - 1,
                choices_left - 1,
            );
        }
        if (step.flow != .next) return false;
        code = code[step.length..];
        pc += step.length;
    }
    return false;
}

/// Evaluates whether a PE reference to `target` can be relocated without shared-code conflicts.
pub fn assessPeTarget(
    executable: []const u8,
    ref: padding.Reference,
    index: *const intersections.Index,
    owner: u64,
    target: u64,
    old_length: usize,
    branches: []const branch_index.DirectBranch,
) !PeReferenceAssessment {
    return assessPeTargetCached(
        null,
        null,
        executable,
        ref,
        index,
        owner,
        target,
        old_length,
        branches,
    );
}

test "relocation_patch: trims legacy padding on both sides before sizing centered menu copies" {
    var plan: Plan = .{ .allocator = std.testing.allocator };
    defer plan.deinit();

    var elf_label: inline_copy.Candidate = .{
        .block = 0,
        .address = 0,
        .file_offset = 0,
        .span = 24,
        .constructor = 0,
        .original = @splat(0),
        .original_len = 0,
        .kept = @splat(0),
        .kept_len = 1,
        .center_operand = 0,
    };
    try std.testing.expect(try plan.recordInlineCopy(elf_label, "   New  "));
    try std.testing.expectEqualSlices(u8, "New\x00\x00\x00\x00\x00", plan.payload.items);
    try std.testing.expectEqual(@as(u8, 1), plan.inline_copies.items[0].candidate.kept[0]);

    elf_label.center_operand = null;
    try std.testing.expect(try plan.recordInlineCopy(elf_label, "   New"));
    try std.testing.expectEqualSlices(u8, "   New\x00\x00", plan.payload.items[8..16]);

    const pe_label: pe_menu.Candidate = .{
        .address = 0,
        .file_offset = 0,
        .span = 10,
        .original = @splat(0),
        .original_len = 0,
        .capacity = 16,
    };
    try std.testing.expect(try plan.recordPeMenuCopy(pe_label, "   New world map    "));
    try std.testing.expectEqualSlices(u8, "New world map\x00\x00\x00", plan.payload.items[16..]);
}

test "relocation_patch: maps a translation and rewrites a validated reference" {
    const elf_fixture = @import("../elf/elf_fixture.zig");
    const allocator = std.testing.allocator;
    const Header = std.elf.Elf64.Ehdr;
    const Program = std.elf.Elf64.Phdr;
    var original: [768]u8 = undefined;
    try elf_fixture.buildWithReferences(&original);
    var header = try executable_layout.read(Header, &original, 0);
    header.ehsize = @sizeOf(Header);
    header.phoff = 320;
    header.phentsize = @sizeOf(Program);
    header.phnum = 1;
    executable_layout.writeFixture(Header, &original, 0, header);
    executable_layout.writeFixture(Program, &original, header.phoff, .{
        .type = .LOAD,
        .flags = .{ .R = true, .X = true },
        .offset = 0,
        .vaddr = 0,
        .paddr = 0,
        .filesz = original.len,
        .memsz = 0x4000,
        .@"align" = 4096,
    });

    var plan: Plan = .{ .allocator = allocator };
    defer plan.deinit();
    try plan.payload.appendSlice(allocator, "New text\x00");
    const edits = try allocator.dupe(ReferenceEdit, &.{
        .{
            .reference = .{
                .source = 0x1000,
                .file_offset = 544,
                .target = 0x2000,
                .instruction_length = 7,
                .kind = .rip_relative,
                .code_remaining = 7,
            },
            .lengths = .{},
        },
    });
    plan.replacements.append(allocator, .{ .payload_offset = 0, .length = 8, .edits = edits }) catch |err| {
        allocator.free(edits);
        return err;
    };
    const result = (try plan.apply(&original)).?;
    defer allocator.free(result);
    const instruction = try decoder.decode(result[544..], 0x1000);
    try std.testing.expectEqual(@as(?u64, 0x4070), instruction.rip_relative_address);
    try std.testing.expectEqualSlices(u8, "New text\x00", result[0x1070..][0..9]);
    try std.testing.expectEqualSlices(u8, original[512..518], result[512..518]);
}

test "relocation_patch: relocates equal-length PE length-consumer reference without modifying length operand" {
    const pe_fixture = @import("../pe/pe_fixture.zig");
    const allocator = std.testing.allocator;
    var bytes: [768]u8 = undefined;
    try pe_fixture.buildPairedLengthCall(&bytes, pe.STRING_APPEND_PREFIX);
    const append_offset = std.mem.indexOf(u8, bytes[640..], pe.STRING_APPEND_PREFIX).? + 640;
    const append_addr: u64 = 0x1000 + (append_offset - 640);

    // Replace caller with: mov r8, r15 (3); lea rdx, [rip -> 0x2000] (7); mov rcx, rbx (3); call append (5)
    @memset(bytes[640..append_offset], x86_constants.NOP_OPCODE);
    var disp: [4]u8 = undefined;
    std.mem.writeInt(i32, &disp, @intCast(@as(i64, 0x2000) - @as(i64, 0x100a)), .little);
    var call_disp: [4]u8 = undefined;
    std.mem.writeInt(i32, &call_disp, @intCast(@as(i64, @intCast(append_addr)) - @as(i64, 0x1012)), .little);
    const caller =
        "\x4d\x8b\xc7" ++ // mov r8, r15
        encoder.leaRipPrefix(.rdx) ++ disp ++
        "\x48\x8b\xcb" ++ // mov rcx, rbx
        "\xe8" ++ call_disp;
    @memcpy(bytes[640..][0..caller.len], caller);

    const section = try pe.stringSection(&bytes);
    const refs = try padding.collectReferences(allocator, &bytes, section, false);
    defer allocator.free(refs);
    try std.testing.expectEqual(@as(usize, 1), refs.len);

    var index: intersections.Index = .{};
    defer index.deinit(allocator);
    var plan: Plan = .{
        .allocator = allocator,
        .pe_layout = try pe.translationLayout(&bytes),
    };
    defer plan.deinit();

    // Unbounded register length (`mov r8, r15`) must be rejected even for equal-length translations.
    try std.testing.expect(!try plan.recordIndependentCodeReferences(
        &bytes,
        refs,
        &index,
        0x2000,
        5,
        "Hello!",
        null,
        null,
        null,
    ));
    try std.testing.expect(!try plan.recordIndependentCodeReferences(
        &bytes,
        refs,
        &index,
        0x2000,
        5,
        "World",
        null,
        null,
        null,
    ));

    // Bounded `mov r8d, 5` with shared trace on the length operand is accepted for equal-length translations.
    @memset(bytes[640..append_offset], x86_constants.NOP_OPCODE);
    std.mem.writeInt(i32, &disp, @intCast(@as(i64, 0x2000) - @as(i64, 0x1007)), .little);
    std.mem.writeInt(i32, &call_disp, @intCast(@as(i64, @intCast(append_addr)) - @as(i64, 0x1015)), .little);
    const bounded =
        encoder.leaRipPrefix(.rdx) ++ disp ++
        "\x41\xb8\x05\x00\x00\x00" ++ // mov r8d, 5
        "\x48\x8b\xcb" ++ // mov rcx, rbx
        "\xe8" ++ call_disp;
    @memcpy(bytes[640..][0..bounded.len], bounded);
    const bounded_refs = try padding.collectReferences(allocator, &bytes, section, false);
    defer allocator.free(bounded_refs);
    try index.spans.append(allocator, .{
        .start = 0x1007,
        .end = 0x100d,
        .owner = .{ .address = 0x2008, .text = "Other" },
    });
    index.max_span_length = 6;

    try std.testing.expect(!try plan.recordIndependentCodeReferences(
        &bytes,
        bounded_refs,
        &index,
        0x2000,
        5,
        "Hello!",
        null,
        null,
        null,
    ));
    try std.testing.expect(try plan.recordIndependentCodeReferences(
        &bytes,
        bounded_refs,
        &index,
        0x2000,
        5,
        "World",
        null,
        null,
        null,
    ));
}

test "relocation_patch: relocates 3-byte PE scalar mov and movzx copy for equal-length translation" {
    const pe_fixture = @import("../pe/pe_fixture.zig");
    const allocator = std.testing.allocator;
    var bytes: [768]u8 = undefined;
    _ = try pe_fixture.buildPaddingCandidate(&bytes, pe.STRING_APPEND_PREFIX, false);
    try pe_fixture.setImageAlignments(&bytes);
    @memcpy(bytes[512..516], "she\x00");

    // mov eax, DWORD PTR [rip -> 0x2000] (6); mov WORD PTR [r15], ax (4);
    // movzx eax, BYTE PTR [rip -> 0x2002] (7); mov BYTE PTR [r15+2], al (4)
    var disp0: [4]u8 = undefined;
    std.mem.writeInt(i32, &disp0, @intCast(@as(i64, 0x2000) - @as(i64, 0x1006)), .little);
    var disp2: [4]u8 = undefined;
    std.mem.writeInt(i32, &disp2, @intCast(@as(i64, 0x2002) - @as(i64, 0x1011)), .little);
    const code =
        "\x8b\x05" ++ disp0 ++
        "\x66\x41\x89\x07" ++
        "\x0f\xb6\x05" ++ disp2 ++
        "\x41\x88\x47\x02";
    @memset(bytes[640..768], x86_constants.NOP_OPCODE);
    @memcpy(bytes[640..][0..code.len], code);

    const section = try pe.stringSection(&bytes);
    const refs = try padding.collectReferences(allocator, &bytes, section, false);
    defer allocator.free(refs);
    try std.testing.expectEqual(@as(usize, 2), refs.len);

    var index: intersections.Index = .{};
    defer index.deinit(allocator);
    const pe_layout = try pe.translationLayout(&bytes);
    var plan: Plan = .{
        .allocator = allocator,
        .pe_layout = pe_layout,
    };
    defer plan.deinit();

    // Read-modify-write arithmetic (`add WORD PTR [r15], ax`) must not be recognized as a copy.
    var rmw = bytes;
    rmw[646] = 0x66;
    rmw[647] = 0x41;
    rmw[648] = 0x01;
    rmw[649] = 0x07;
    try std.testing.expect(!try plan.recordPeEqualLengthScalarCopies(
        &rmw,
        refs,
        &index,
        0x2000,
        3,
        "ona",
        null,
        null,
        null,
        null,
    ));
    try std.testing.expectEqual(@as(usize, 0), plan.payload.items.len);

    try std.testing.expect(try plan.recordPeEqualLengthScalarCopies(
        &bytes,
        refs,
        &index,
        0x2000,
        3,
        "ona",
        null,
        null,
        null,
        null,
    ));
    const output = (try plan.apply(&bytes)).?;
    defer allocator.free(output);

    const d0 = std.mem.readInt(i32, output[642..646], .little);
    const d2 = std.mem.readInt(i32, output[653..657], .little);
    const target0: u64 = @intCast(@as(i64, 0x1006) + d0);
    const target2: u64 = @intCast(@as(i64, 0x1011) + d2);
    try std.testing.expectEqual(pe_layout.?.address, target0);
    try std.testing.expectEqual(target0 + 2, target2);
    try std.testing.expect(std.mem.indexOf(u8, output[bytes.len..], "ona\x00") != null);
    try std.testing.expectEqualSlices(u8, "she\x00", output[512..516]);
}
