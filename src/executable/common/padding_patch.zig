//! In-place resizing for recognized x86-64 string consumers.

const std = @import("std");
const x86_constants = @import("../x86/x86_constants.zig");
const decoder = @import("../x86/x86_decoder.zig");
const encoder = @import("../x86/x86_encoder.zig");
const registers = @import("../x86/x86_registers.zig");
const branch_index = @import("branch_index.zig");
const Gpr = registers.Gpr;
const elf = @import("../elf/elf.zig");
const pe = @import("../pe/pe.zig");
const executable_layout = @import("executable_layout.zig");

// lea rcx, [rip + disp32] (operand follows)

/// Discovered reference to a string literal together with nearby register-length hints.
pub const Reference = struct {
    kind: enum { rip_relative, dir64 },
    source: u64,
    file_offset: usize,
    target: u64,
    instruction_length: ?u8,
    code_remaining: usize,
    pointer_table: bool = false,
    technical_table: bool = false,
    preceding_r8d_distance: u8 = 0,
    preceding_edx_distance: u8 = 0,
    previous_instruction_length: u8 = 0,
    next_entry_distance: u8 = std.math.maxInt(u8),

    /// Orders references by target, then by file position for repeatable output.
    fn lessThan(_: void, left: Reference, right: Reference) bool {
        return if (left.target == right.target) left.file_offset < right.file_offset else left.target < right.target;
    }
};

/// Collects and orders references for the entire string section in one scan.
pub fn collectReferences(
    allocator: std.mem.Allocator,
    executable: []const u8,
    section: executable_layout.Section,
    is_elf: bool,
) ![]Reference {
    return collectReferencesAndBranches(
        allocator,
        executable,
        section,
        is_elf,
        null,
    );
}

/// Collects direct branches alongside string references for executable patching.
pub fn collectReferencesAndBranches(
    allocator: std.mem.Allocator,
    executable: []const u8,
    section: executable_layout.Section,
    is_elf: bool,
    branches: ?*std.ArrayList(branch_index.DirectBranch),
) ![]Reference {
    return collectReferencesBranchesAndStarts(
        allocator,
        executable,
        section,
        is_elf,
        branches,
        null,
    );
}

/// Collects string references, direct branches, and optionally ELF `.text` instruction starts.
pub fn collectReferencesBranchesAndStarts(
    allocator: std.mem.Allocator,
    executable: []const u8,
    section: executable_layout.Section,
    is_elf: bool,
    branches: ?*std.ArrayList(branch_index.DirectBranch),
    text_starts: ?*?std.DynamicBitSetUnmanaged,
) ![]Reference {
    var refs: std.ArrayList(Reference) = .empty;
    errdefer refs.deinit(allocator);
    if (is_elf) {
        const found = try elf.findCrossReferencesBranchesAndStarts(
            allocator,
            executable,
            section.address,
            section.size,
            branches,
            text_starts,
        );
        defer allocator.free(found);
        for (found) |ref| try refs.append(allocator, .{
            .kind = .rip_relative,
            .source = ref.source_address,
            .previous_instruction_length = ref.previous_instruction_length,
            .preceding_r8d_distance = ref.preceding_r8d_distance,
            .preceding_edx_distance = ref.preceding_edx_distance,
            .file_offset = ref.source_file_offset,
            .target = ref.target_address,
            .instruction_length = ref.instruction_length,
            .code_remaining = ref.code_bytes_remaining,
        });
        const data_pointers = try elf.collectDataPointers(allocator, executable);
        defer allocator.free(data_pointers);
        for (data_pointers) |ptr| {
            if (ptr.target < section.address or ptr.target - section.address >= section.size) continue;
            const file_offset = (try elf.dataOffsetAt(executable, ptr.slot_address)) orelse continue;
            try refs.append(allocator, .{
                .kind = .dir64,
                .source = ptr.slot_address,
                .file_offset = file_offset,
                .target = ptr.target,
                .instruction_length = null,
                .code_remaining = 0,
            });
        }
    } else {
        const found = try pe.findCrossReferencesAndBranches(
            allocator,
            executable,
            @intCast(
                section.address,
            ),
            @intCast(section.size),
            branches,
        );
        defer allocator.free(found);
        for (found) |ref| try refs.append(allocator, .{
            .kind = if (ref.kind == .dir64) .dir64 else .rip_relative,
            .source = ref.source_rva,
            .file_offset = ref.source_file_offset,
            .target = ref.target_rva,
            .instruction_length = ref.instruction_length,
            .code_remaining = ref.code_bytes_remaining,
            .preceding_r8d_distance = ref.preceding_r8d_distance,
            .next_entry_distance = ref.next_entry_distance,
        });
    }
    markPointerTables(refs.items, executable[section.offset..][0..section.size], section.address);
    std.mem.sort(Reference, refs.items, {}, Reference.lessThan);
    return refs.toOwnedSlice(allocator);
}

const PE_POINTER_SIZE = @sizeOf(u64);
const MIN_POINTER_TABLE_CELLS = 3;

/// Orders PE references by source so adjacent relocation cells can be grouped.
fn sourceOrder(_: void, left: Reference, right: Reference) bool {
    return left.source < right.source;
}

const fmod_biome_anchors = [_][]const u8{
    "Fortress",
    "Mountains",
    "Lake",
    "Ocean",
    "Forest",
};

/// Returns whether `text` is a lowercase ASCII identifier (`[a-z0-9_]+`).
fn isTechnicalIdentifier(text: []const u8) bool {
    if (text.len == 0 or text.len > 64) return false;
    for (text) |byte| {
        const valid = (byte >= 'a' and byte <= 'z') or (byte >= '0' and byte <= '9') or byte == '_';
        if (!valid) return false;
    }
    return true;
}

/// Returns whether `text` is a TitleCase ASCII identifier (`[A-Z][a-z]+`).
fn isTitleIdentifier(text: []const u8) bool {
    if (text.len < 2 or text.len > 64) return false;
    if (text[0] < 'A' or text[0] > 'Z') return false;
    for (text[1..]) |byte| {
        if (byte < 'a' or byte > 'z') return false;
    }
    return true;
}

/// Returns the NUL-terminated string at `address` within `data` (up to 64 bytes), or null.
fn literalInSection(data: []const u8, section_address: u64, address: u64) ?[]const u8 {
    if (address < section_address) return null;
    const offset = address - section_address;
    if (offset >= data.len) return null;
    const tail = data[@intCast(offset)..];
    const window = tail[0..@min(tail.len, 65)];
    const end = std.mem.indexOfScalar(u8, window, 0) orelse return null;
    return window[0..end];
}

/// Marks contiguous sub-runs of >= 3 lowercase identifiers containing at least one `snake_case` entry.
fn markTechnicalRuns(run: []Reference, data: []const u8, section_address: u64) void {
    var sub_start: usize = 0;
    while (sub_start < run.len) {
        var sub_end = sub_start;
        var has_underscore = false;
        while (sub_end < run.len) : (sub_end += 1) {
            const text = literalInSection(data, section_address, run[sub_end].target) orelse break;
            if (!isTechnicalIdentifier(text)) break;
            if (std.mem.indexOfScalar(u8, text, '_') != null) has_underscore = true;
        }
        if (sub_end - sub_start >= MIN_POINTER_TABLE_CELLS and has_underscore) {
            for (run[sub_start..sub_end]) |*ref| ref.technical_table = true;
        }
        sub_start = if (sub_end > sub_start) sub_end else sub_start + 1;
    }
}

/// Marks contiguous TitleCase pointer tables matching FMOD's `/Biome` parameter enum.
fn markFmodBiomeRuns(run: []Reference, data: []const u8, section_address: u64) void {
    var sub_start: usize = 0;
    while (sub_start < run.len) {
        var sub_end = sub_start;
        while (sub_end < run.len) : (sub_end += 1) {
            const text = literalInSection(data, section_address, run[sub_end].target) orelse break;
            if (!isTitleIdentifier(text)) break;
        }
        if (sub_end - sub_start >= fmod_biome_anchors.len) {
            var all_found = true;
            for (fmod_biome_anchors) |anchor| {
                var found = false;
                for (run[sub_start..sub_end]) |ref| {
                    const text = literalInSection(data, section_address, ref.target).?;
                    if (std.mem.eql(u8, text, anchor)) {
                        found = true;
                        break;
                    }
                }
                if (!found) {
                    all_found = false;
                    break;
                }
            }
            if (all_found) {
                for (run[sub_start..sub_end]) |*ref| ref.technical_table = true;
            }
        }
        sub_start = if (sub_end > sub_start) sub_end else sub_start + 1;
    }
}

/// Marks dense arrays of at least three aligned DIR64 cells targeting string data.
fn markPointerTables(refs: []Reference, data: []const u8, section_address: u64) void {
    std.mem.sort(Reference, refs, {}, sourceOrder);
    var start: usize = 0;
    while (start < refs.len) {
        const first = refs[start];
        var end = start + 1;
        if (first.kind == .dir64 and first.source % PE_POINTER_SIZE == 0) {
            while (end < refs.len) : (end += 1) {
                const previous = refs[end - 1];
                const next = refs[end];
                if (next.kind != .dir64 or next.source - previous.source != PE_POINTER_SIZE or
                    next.file_offset != previous.file_offset + PE_POINTER_SIZE) break;
            }
            if (end - start >= MIN_POINTER_TABLE_CELLS) {
                for (refs[start..end]) |*ref| ref.pointer_table = true;
                markTechnicalRuns(refs[start..end], data, section_address);
                markFmodBiomeRuns(refs[start..end], data, section_address);
            }
        }
        start = end;
    }
}

/// Returns whether any reference in a literal's range belongs to a PE pointer table.
pub fn hasPointerTableReference(refs: []const Reference) bool {
    for (refs) |ref| {
        if (ref.pointer_table) return true;
    }
    return false;
}

/// Returns whether any reference in a literal's range belongs to a technical `snake_case` pointer table.
pub fn hasTechnicalTableReference(refs: []const Reference) bool {
    for (refs) |ref| {
        if (ref.technical_table) return true;
    }
    return false;
}

/// Returns whether any reference in a literal's range lies outside a technical pointer table.
pub fn hasNonTechnicalReference(refs: []const Reference) bool {
    for (refs) |ref| {
        if (!ref.technical_table) return true;
    }
    return false;
}

/// Checks sorted references for a target strictly inside the literal, excluding its terminator.
pub fn hasInteriorReference(refs: []const Reference, address: u64, length: usize) bool {
    const index = std.sort.upperBound(Reference, refs, address, targetOrder);
    return index < refs.len and refs[index].target - address < length;
}

/// Advances the cursor over references into a null-delimited literal.
pub fn referencesFor(refs: []const Reference, cursor: *usize, address: u64, length: usize) []const Reference {
    while (cursor.* < refs.len and refs[cursor.*].target < address) : (cursor.* += 1) {}
    const first = cursor.*;
    while (cursor.* < refs.len and refs[cursor.*].target - address < length) : (cursor.* += 1) {}
    return refs[first..cursor.*];
}

/// Verifies that the longer string and its terminator fit in zero-filled bytes.
pub fn fits(bytes: []const u8, start: usize, old_length: usize, new_length: usize) bool {
    return start < bytes.len and old_length < new_length and new_length < bytes.len - start and
        new_length <= std.math.maxInt(u32) and std.mem.indexOfNone(u8, bytes[start +
        old_length ..][0 .. new_length - old_length + 1], &.{0}) == null;
}

/// File offset and virtual address of a single executable patch site.
pub const Edit = struct {
    file_offset: usize,
    address: u64,
};

/// Offsets of stored string length fields updated when relocating a string consumer.
pub const RelocationLengths = struct {
    /// Offsets of the size field and trailing terminator byte for a string-object finalization.
    pub const Finalization = struct { size: usize, terminator: usize };
    argument: ?usize = null,
    finalization: ?Finalization = null,

    /// Updates the verified length and, when present, the string object's finalization.
    pub fn apply(self: RelocationLengths, bytes: []u8, length: u32) void {
        if (self.argument) |offset| std.mem.writeInt(u32, bytes[offset..][0..4], length, .little);
        if (self.finalization) |edit| {
            std.mem.writeInt(u32, bytes[edit.size..][0..4], length, .little);
            bytes[edit.terminator] = @intCast(length);
        }
    }
};

/// Locates the length operand for a unique direct reference to a recognized string consumer.
pub fn lengthOperand(
    bytes: []const u8,
    is_elf: bool,
    section: executable_layout.Section,
    refs: []const Reference,
    start: usize,
    old_length: usize,
    new_length: usize,
) !?Edit {
    const data = bytes[section.offset..][0..section.size];
    if (start >= data.len or old_length >= data.len - start) return null;
    if (new_length >= old_length and !fits(data, start, old_length, new_length)) return null;
    const address = try std.math.add(u64, section.address, start);
    var cursor = std.sort.lowerBound(Reference, refs, address, targetOrder);
    const matching = referencesFor(refs, &cursor, address, @max(old_length, new_length) + 1);
    if (matching.len != 1 or matching[0].kind != .rip_relative or matching[0].target != address) return null;
    const ref = matching[0];
    if (ref.instruction_length != 7) return null;

    return if (is_elf) null else peLengthOperand(bytes, ref, old_length);
}

// The caller initializes both replaced range arguments to zero and passes the new length in R8D.
const replace_arguments =
    x86_constants.XOR_EDX_EDX ++ // xor edx, edx
    x86_constants.XOR_ESI_ESI ++ // xor esi, esi
    encoder.movRegToRm(.rdi, .rbp) ++ // mov rdi, rbp
    encoder.leaRipPrefix(.rcx); // lea rcx, [rip + disp32] (operand follows)
pub const ELF_REPLACE_PREFIX =
    x86_constants.ENDBR64 ++ // endbr64
    "\x48\xb8\xff\xff\xff\xff\xff\xff\xff\x7f" ++ // movabs rax, 0x7fffffffffffffff
    "\x41\x57" ++ // push r15
    "\x41\x56" ++ // push r14
    "\x41\x55" ++ // push r13
    "\x49\x89\xd5" ++ // mov r13, rdx
    "\x41\x54" ++ // push r12
    "\x4c\x01\xe8" ++ // add rax, r13
    "\x55" ++ // push rbp
    "\x53" ++ // push rbx
    "\x48\x83\xec\x18" ++ // sub rsp, 0x18
    "\x48\x8b\x57\x08" ++ // mov rdx, QWORD PTR [rdi+0x8]
    "\x48\x29\xd0" ++ // sub rax, rdx
    "\x49\x39\xc0"; // cmp r8, rax

/// Matches the fixed-length basic_string replacement call with an empty replaced range.
pub fn elfReplaceLengthOperand(
    executable: []const u8,
    ref: Reference,
    old_length: usize,
    branches: []const branch_index.DirectBranch,
) !?Edit {
    if (ref.instruction_length != x86_constants.RIP_LEA_SIZE or ref.code_remaining < x86_constants.RIP_LEA_SIZE)
        return null;
    const lea_code = executable[ref.file_offset..][0..ref.code_remaining];
    if (!std.mem.startsWith(u8, lea_code, encoder.leaRipPrefix(.rcx))) return null;

    var start: u64 = ref.source;
    var length: ?Edit = null;
    if (ref.preceding_r8d_distance >= 6 and ref.preceding_r8d_distance <= ref.file_offset and
        ref.preceding_r8d_distance <= ref.source)
    {
        const back: usize = ref.preceding_r8d_distance;
        const off = ref.file_offset - back;
        const addr = ref.source - back;
        if (try elf.codeAt(executable, addr)) |window| {
            if (window.len >= back and window.ptr == executable[off..].ptr and
                std.mem.startsWith(u8, window, encoder.movImm32Prefix(.r8)))
            {
                if (decoder.decode(window, addr) catch null) |mov| {
                    if (mov.immediates[0]) |immediate| {
                        if (mov.length == 6 and immediate.bit_size == 32 and immediate.value == old_length and
                            reachesLeaWithoutClobber(window[6..back], addr + 6))
                        {
                            start = addr;
                            length = .{
                                .file_offset = off + immediate.byte_offset,
                                .address = addr + immediate.byte_offset,
                            };
                        }
                    }
                }
            }
        }
    }

    var code = (try elf.codeAt(executable, ref.source + x86_constants.RIP_LEA_SIZE)) orelse return null;
    var pc = ref.source + x86_constants.RIP_LEA_SIZE;
    const file_base = ref.file_offset + x86_constants.RIP_LEA_SIZE;
    var cursor: usize = 0;
    var hops: usize = 0;
    var first_block_end: ?u64 = null;
    for (0..20) |_| {
        if (cursor >= code.len) return null;
        const step = decoder.decode(code[cursor..], pc + cursor) catch return null;
        if (step.flow == .call or step.flow == .jump) {
            if (first_block_end == null) first_block_end = pc + cursor + step.length;
            const target = step.branch_target orelse return null;
            const body = (try elf.codeAt(executable, target)) orelse return null;
            if (std.mem.startsWith(u8, body, ELF_REPLACE_PREFIX)) {
                const operand = length orelse return null;
                if (branch_index.hasInteriorEntry(branches, start, first_block_end.?)) return null;
                return operand;
            }
            if (step.flow != .jump or hops >= 2 or target == pc + cursor) return null;
            code = body;
            pc = target;
            cursor = 0;
            hops += 1;
            continue;
        }
        if (step.flow != .next) return null;
        if (length == null and hops == 0 and step.length == 6 and
            std.mem.startsWith(u8, code[cursor..], encoder.movImm32Prefix(.r8)))
        {
            const immediate = step.immediates[0] orelse return null;
            if (immediate.bit_size != 32 or immediate.value != old_length) return null;
            length = .{
                .file_offset = file_base + cursor + immediate.byte_offset,
                .address = pc + cursor + immediate.byte_offset,
            };
        } else if (step.effects.registers_accessed & (registers.Gpr.rcx.mask() | registers.Gpr.r8.mask()) != 0) {
            return null;
        }
        cursor += step.length;
    }
    return null;
}

/// Verifies linear instructions between `mov r8d, imm32` and `lea rcx` without reading or writing `r8`.
fn reachesLeaWithoutClobber(code: []const u8, address: u64) bool {
    var offset: usize = 0;
    while (offset < code.len) {
        const step = decoder.decode(code[offset..], address + offset) catch return false;
        if (step.flow != .next or step.effects.registers_accessed & registers.Gpr.r8.mask() != 0) return false;
        offset += step.length;
    }
    return offset == code.len;
}

/// Recognizes MSVC string assignment and append with an explicit byte count.
pub fn isPeLengthConsumer(body: []const u8) bool {
    return std.mem.startsWith(u8, body, PE_CONSUMER) or std.mem.startsWith(u8, body, PE_APPEND_CONSUMER);
}

/// Returns true if `step` writes to memory that may overlap `[base + disp .. base + disp + 16)`.
fn writesOverlapPair(step: decoder.Instruction, base: u8, disp: i64) bool {
    if (!step.effects.writes_memory) return false;
    if (step.effects.memory_base != base or step.effects.memory_width == 0) return true;
    const w_start = step.effects.displacement;
    const w_end = w_start + @as(i64, step.effects.memory_width);
    return w_start < disp + 16 and w_end > disp;
}

/// Recognizes a stack-allocated `(ptr, len)` string-view pair packed into an XMM register.
fn peStackStringViewOperand(
    bytes: []const u8,
    code: []const u8,
    ref: Reference,
    lea_size: usize,
    ptr_slot: u8,
    old_length: usize,
) ?Edit {
    if (lea_size >= code.len) return null;
    const store_ptr = decoder.decode(code[lea_size..], ref.source + lea_size) catch return null;
    if (lea_size + store_ptr.length > ref.next_entry_distance) return null;
    if (store_ptr.flow != .next or
        !store_ptr.effects.writes_memory or
        store_ptr.effects.memory_width != 8 or
        store_ptr.effects.source_register != ptr_slot) return null;
    const base = store_ptr.effects.memory_base;
    if (base != Gpr.rsp.slot() and base != Gpr.rbp.slot()) return null;
    const disp = store_ptr.effects.displacement;
    const base_reg_mask = registers.registerBit(base);

    var cursor = lea_size + store_ptr.length;
    if (cursor >= code.len) return null;
    const next_step = decoder.decode(code[cursor..], ref.source + cursor) catch return null;
    if (cursor + next_step.length > ref.next_entry_distance) return null;
    if (next_step.flow != .next) return null;
    if (next_step.effects.registers_written & base_reg_mask != 0) return null;

    var edit: ?Edit = null;
    var len_reg_mask: u16 = 0;
    var ptr_reg_mask: u16 = registers.registerBit(ptr_slot);
    if (next_step.effects.writes_memory and
        next_step.effects.memory_width == 8 and
        next_step.effects.memory_base == base and
        next_step.effects.displacement == disp + 8 and
        next_step.effects.immediate_source and
        next_step.immediates[0] != null and
        next_step.immediates[0].?.value == old_length and
        next_step.length >= 4)
    {
        if (next_step.effects.registers_read & ptr_reg_mask != 0) return null;
        if (next_step.effects.registers_fully_written & ptr_reg_mask != 0) ptr_reg_mask = 0;
        const imm_off = cursor + next_step.length - 4;
        edit = .{ .file_offset = ref.file_offset + imm_off, .address = ref.source + imm_off };
        cursor += next_step.length;
    } else if (!next_step.effects.writes_memory and
        next_step.length == 5 and
        code[cursor] >= x86_constants.MOV_EAX_IMM32_OPCODE and
        code[cursor] <= x86_constants.MOV_EDI_IMM32_OPCODE and
        next_step.immediates[0] != null and
        next_step.immediates[0].?.value == old_length)
    {
        const len_reg = next_step.effects.destination_register;
        len_reg_mask = registers.registerBit(len_reg);
        if (next_step.effects.registers_read & ptr_reg_mask != 0) return null;
        if (next_step.effects.registers_fully_written & ptr_reg_mask != 0) ptr_reg_mask = 0;
        const imm_off = cursor + 1;
        cursor += next_step.length;
        if (cursor >= code.len) return null;
        const store_len = decoder.decode(code[cursor..], ref.source + cursor) catch return null;
        if (cursor + store_len.length > ref.next_entry_distance) return null;
        if (store_len.flow != .next or
            !store_len.effects.writes_memory or
            store_len.effects.memory_width != 8 or
            store_len.effects.memory_base != base or
            store_len.effects.displacement != disp + 8 or
            store_len.effects.source_register != len_reg) return null;
        if (store_len.effects.registers_read & ptr_reg_mask != 0) return null;
        if (store_len.effects.registers_written & base_reg_mask != 0) return null;
        edit = .{ .file_offset = ref.file_offset + imm_off, .address = ref.source + imm_off };
        cursor += store_len.length;
    } else {
        return null;
    }

    var found_vector_load = false;
    for (0..4) |_| {
        if (cursor >= code.len) return null;
        const step = decoder.decode(code[cursor..], ref.source + cursor) catch return null;
        if (cursor + step.length > ref.next_entry_distance) return null;
        if (step.effects.registers_written & base_reg_mask != 0) return null;
        if (step.effects.memory_read) |read| {
            if (read.base == base and
                read.displacement == disp and
                read.width == 16 and
                step.vector.written != 0)
            {
                found_vector_load = true;
                cursor += step.length;
                break;
            }
        }
        if (step.flow != .next and step.flow != .call) return null;
        if (len_reg_mask != 0) {
            if (step.flow == .call or step.effects.registers_read & len_reg_mask != 0) return null;
            if (step.effects.registers_fully_written & len_reg_mask != 0) len_reg_mask = 0;
        }
        if (ptr_reg_mask != 0) {
            if (step.effects.registers_read & ptr_reg_mask != 0) return null;
            if (step.flow == .call and ptr_slot == Gpr.rax.slot()) {
                ptr_reg_mask = 0;
            } else if (step.flow == .call) {
                return null;
            } else if (step.effects.registers_fully_written & ptr_reg_mask != 0) {
                ptr_reg_mask = 0;
            }
        }
        if (writesOverlapPair(step, base, disp)) return null;
        cursor += step.length;
    }
    if (!found_vector_load) return null;

    // Verify the packed XMM pair reaches a verified non-comparison consumer without pair/base overwrites,
    // and both RDX (pointer) and R8 (length) are loaded from the pair before the call.
    var verified_consumer = false;
    var rdx_from_pair = false;
    var r8_from_pair = false;
    for (0..8) |_| {
        if (cursor >= code.len) return null;
        const step = decoder.decode(code[cursor..], ref.source + cursor) catch return null;
        if (step.effects.registers_written & base_reg_mask != 0) return null;
        if (ptr_reg_mask != 0) {
            if (step.effects.registers_read & ptr_reg_mask != 0) return null;
            if (step.effects.registers_fully_written & ptr_reg_mask != 0) ptr_reg_mask = 0;
        }
        if (len_reg_mask != 0) {
            if (step.effects.registers_read & len_reg_mask != 0) return null;
            if (step.effects.registers_fully_written & len_reg_mask != 0) len_reg_mask = 0;
        }
        if (step.flow == .call) {
            if (ptr_slot == Gpr.rax.slot()) ptr_reg_mask = 0;
            if (len_reg_mask != 0 or ptr_reg_mask != 0) return null;
            if (!rdx_from_pair or !r8_from_pair) return null;
            const target = step.branch_target orelse return null;
            const body = (pe.codeAt(bytes, target) catch return null) orelse return null;
            if (!isPeLengthConsumer(body)) return null;
            verified_consumer = true;
            break;
        }
        if (step.flow != .next) return null;
        if (writesOverlapPair(step, base, disp)) return null;
        var loaded_rdx = false;
        var loaded_r8 = false;
        if (step.effects.memory_read) |read| {
            if (read.base == base and read.displacement == disp and read.width == 8 and
                step.effects.destination_register == Gpr.rdx.slot())
            {
                loaded_rdx = true;
            } else if (read.base == base and read.displacement == disp + 8 and
                (read.width == 8 or read.width == 4) and
                step.effects.destination_register == Gpr.r8.slot())
            {
                loaded_r8 = true;
            }
        }
        if (loaded_rdx) {
            rdx_from_pair = true;
        } else if (step.effects.registers_written & Gpr.rdx.mask() != 0) {
            rdx_from_pair = false;
        }
        if (loaded_r8) {
            r8_from_pair = true;
        } else if (step.effects.registers_written & Gpr.r8.mask() != 0) {
            r8_from_pair = false;
        }
        cursor += step.length;
    }
    if (!verified_consumer or len_reg_mask != 0 or ptr_reg_mask != 0) return null;
    return edit;
}

/// Finds an R8D immediate load whose value reaches a recognized Win64 consumer.
pub fn peLengthOperand(bytes: []const u8, ref: Reference, old_length: usize) !?Edit {
    const lea_size = x86_constants.RIP_LEA_SIZE;
    if (ref.code_remaining < lea_size) return null;
    var code = bytes[ref.file_offset..][0..ref.code_remaining];
    if (!decoder.isRipLea(code)) return null;
    const lea = decoder.decode(code, ref.source) catch return null;
    var ptr_slot = lea.effects.destination_register;
    if (ptr_slot == 0 or ptr_slot == Gpr.r8.slot()) return null;
    var ptr_mask = registers.registerBit(ptr_slot);

    var pc: u64 = ref.source;
    var operand = beforePeLength(bytes, ref, old_length);
    if (operand == null) {
        if (peStackStringViewOperand(
            bytes,
            code,
            ref,
            lea_size,
            ptr_slot,
            old_length,
        )) |view_edit| {
            return view_edit;
        }
    }
    var cursor: usize = lea_size;
    var follows_jump = false;
    var temporary: u16 = 0;
    var alt_register: u16 = 0;
    var forwarded_rax = false;
    for (0..24) |_| {
        if (cursor >= code.len) return null;
        const step = decoder.decode(code[cursor..], pc + cursor) catch return null;
        if (step.flow == .call or step.flow == .jump) {
            const target = step.branch_target orelse return null;
            const body = (try pe.codeAt(bytes, target)) orelse return null;
            if (ptr_slot == Gpr.rdx.slot() and isPeLengthConsumer(body)) {
                if (forwarded_rax) {
                    // MSVC append overwrites RAX before its first use.
                    if (!std.mem.startsWith(u8, body, PE_APPEND_CONSUMER)) return null;
                } else if (temporary != 0 and !(step.flow == .call and
                    try peTemporaryDies(bytes, pc + cursor + step.length, temporary))) return null;
                if (alt_register & pe.CALLEE_SAVED_MASK != 0) return null;
                return operand;
            }
            // A branch may join a common call site without changing the arguments.
            if (step.flow != .jump or operand == null) return null;
            code = body;
            pc = target;
            cursor = 0;
            follows_jump = true;
            continue;
        }
        if (step.flow != .next) return null;
        if (ptr_slot != Gpr.rdx.slot() and
            !step.effects.writes_memory and
            step.effects.source_register == ptr_slot and
            step.effects.move_width == 8 and
            step.effects.destination_register == Gpr.rdx.slot() and
            step.effects.registers_accessed & temporary == 0)
        {
            alt_register = ptr_mask;
            ptr_slot = Gpr.rdx.slot();
            ptr_mask = Gpr.rdx.mask();
            cursor += step.length;
            continue;
        }
        if (step.effects.registers_accessed & alt_register != 0) {
            if (step.effects.registers_read & alt_register != 0 or
                step.effects.registers_fully_written & alt_register == 0) return null;
            alt_register = 0;
        }
        if (!follows_jump and cursor + step.length <= pe.LENGTH_SETUP_WINDOW and
            cursor + step.length <= ref.next_entry_distance)
        {
            if (operand == null) {
                if (try peRaxLengthTransfer(
                    bytes,
                    ref,
                    code,
                    cursor,
                    step,
                    old_length,
                )) |transfer_end| {
                    if (ptr_slot == RAX_MASK_SLOT) return null;
                    operand = .{ .file_offset = ref.file_offset + cursor + 1, .address = ref.source + cursor + 1 };
                    temporary = RAX_MASK;
                    forwarded_rax = true;
                    follows_jump = true;
                    cursor = transfer_end;
                    continue;
                }
                if (peForwardedLength(code[cursor..], ref.file_offset + cursor, ref.source +
                    cursor, old_length)) |forwarded|
                {
                    if (ptr_slot != RAX_MASK_SLOT and
                        cursor + forwarded.size <= pe.LENGTH_SETUP_WINDOW and
                        cursor + forwarded.size <= ref.next_entry_distance)
                    {
                        operand = forwarded.operand;
                        temporary = forwarded.register;
                        cursor += forwarded.size;
                        continue;
                    }
                }
            }
            if (checkLength(code[cursor..], ref.file_offset + cursor, ref.source + cursor, old_length)) |offset| {
                if (temporary != 0) return null;
                operand = .{ .file_offset = offset, .address = ref.source + (offset - ref.file_offset) };
                cursor += step.length;
                continue;
            }
        }
        if (step.effects.registers_accessed & (Gpr.r8.mask() | ptr_mask | temporary) != 0) return null;
        cursor += step.length;
    }
    return null;
}

const RAX_MASK = Gpr.rax.mask();
const RAX_MASK_SLOT = Gpr.rax.slot();
const MOV_EAX_IMM32_SIZE = 1 + @sizeOf(u32);

/// Follows a verified MOV EAX, imm32 to a local, possibly shared MOV R8, RAX.
fn peRaxLengthTransfer(
    bytes: []const u8,
    ref: Reference,
    code: []const u8,
    cursor: usize,
    load: decoder.Instruction,
    old_length: usize,
) !?usize {
    if (load.length != MOV_EAX_IMM32_SIZE or code[cursor] != x86_constants.MOV_EAX_IMM32_OPCODE or
        std.mem.readInt(u32, code[cursor + 1 ..][0..4], .little) != old_length) return null;
    var transfer = cursor + load.length;
    if (transfer >= code.len) return null;
    const next = decoder.decode(code[transfer..], ref.source + transfer) catch return null;
    if (next.flow == .jump) {
        const target = next.branch_target orelse return null;
        const mapped = (try pe.codeAt(bytes, target)) orelse return null;
        transfer = pe.forwardCodeOffset(
            ref.source,
            code,
            transfer,
            target,
            mapped,
        ) orelse return null;
    }
    if (!std.mem.startsWith(u8, code[transfer..], encoder.movRmToReg(.r8, .rax))) return null;
    return transfer + encoder.movRmToReg(.r8, .rax).len;
}

const ForwardedLength = struct { operand: Edit, register: u16, size: usize };
const WIN64_ARGUMENT_AND_STACK_MASK = Gpr.maskOf(&.{ .rcx, .rdx, .rsp, .r8, .r9 });
const WIN64_NONVOLATILE_MASK = Gpr.maskOf(&.{ .rbx, .rbp, .rsi, .rdi, .r12, .r13, .r14, .r15 });

/// Matches adjacent moves from an immediate through a non-argument register to R8D.
fn peForwardedLength(code: []const u8, offset: usize, address: u64, original: usize) ?ForwardedLength {
    const load = decoder.decode(code, address) catch return null;
    if (!load.effects.immediate_source or load.effects.move_width != 4 or
        load.effects.destination_register == 0) return null;
    const immediate = load.immediates[0] orelse return null;
    if (immediate.bit_size != 32 or immediate.value != original) return null;
    const register = registers.registerBit(load.effects.destination_register);
    if (register & WIN64_ARGUMENT_AND_STACK_MASK != 0) return null;
    const transfer = decoder.decode(code[load.length..], address + load.length) catch return null;
    const effects = transfer.effects;
    if (effects.destination_register != Gpr.r8.slot() or effects.source_register != load.effects.destination_register or
        effects.move_width != 4 or effects.source_size != 4) return null;
    return .{
        .operand = .{ .address = address + immediate.byte_offset, .file_offset = offset + immediate.byte_offset },
        .register = register,
        .size = @as(usize, load.length) + transfer.length,
    };
}

/// Requires a full overwrite before any subsequent read on the local continuation.
fn peTemporaryDies(bytes: []const u8, address: u64, register: u16) !bool {
    const code = (try pe.codeAt(bytes, address)) orelse return false;
    var offset: usize = 0;
    for (0..24) |_| {
        if (offset >= code.len) return false;
        const instruction = decoder.decode(code[offset..], address + offset) catch return false;
        if (instruction.effects.registers_read & register != 0) return false;
        // Direct Win64 calls preserve nonvolatile registers and do not take arguments in them.
        if (instruction.flow != .next and !(instruction.flow == .call and
            instruction.branch_target != null and register & WIN64_NONVOLATILE_MASK != 0)) return false;
        if (instruction.effects.registers_fully_written & register != 0) return true;
        offset += instruction.length;
    }
    return false;
}

/// Checks the preceding instruction boundary recorded by the PE reference scan.
fn beforePeLength(bytes: []const u8, ref: Reference, old_length: usize) ?Edit {
    const distance = ref.preceding_r8d_distance;
    if (distance < pe.R8D_LOAD_SIZE or ref.file_offset < distance or ref.source < distance) return null;
    const start = ref.file_offset - distance;
    const address = ref.source - distance;
    const operand = checkLength(bytes[start..ref.file_offset], start, address, old_length) orelse return null;
    return .{ .file_offset = operand, .address = address + (operand - start) };
}

// SysV basic_string::_M_mutate calculates the new allocation size using r8.
pub const ELF_CONSUMER =
    x86_constants.ENDBR64 ++ // endbr64
    "\x41\x57" ++ // push r15
    "\x41\x56" ++ // push r14
    "\x4d\x89\xc6" ++ // mov r14, r8
    "\x41\x55" ++ // push r13
    "\x41\x54" ++ // push r12
    "\x49\x89\xf4" ++ // mov r12, rsi
    "\x48\x01\xd6" ++ // add rsi, rdx
    "\x55" ++ // push rbp
    "\x4c\x89\xc5" ++ // mov rbp, r8
    "\x53" ++ // push rbx
    "\x48\x89\xfb" ++ // mov rbx, rdi
    "\x48\x29\xd5" ++ // sub rbp, rdx
    "\x4c\x8d\x6b\x10" ++ // lea r13, [rbx+0x10]
    "\x48\x83\xec\x28" ++ // sub rsp, 0x28
    "\x48\x8b\x47\x08" ++ // mov rax, QWORD PTR [rdi+0x8]
    "\x48\x89\x74\x24\x18" ++ // mov QWORD PTR [rsp+0x18], rsi
    encoder.movRegToRm(.rdi, .rax) ++ // mov rdi, rax
    "\x48\x01\xc5"; // add rbp, rax
// Win64 string assignment compares r8 with capacity and stores it as the new size.
const PE_CONSUMER = pe.STRING_ASSIGN_PREFIX;

// Win64 append adds R8 to the current string length and copies from RDX.
const PE_APPEND_CONSUMER = pe.STRING_APPEND_PREFIX;

/// Compares the requested target with a reference for binary search.
fn targetOrder(target: u64, ref: Reference) std.math.Order {
    return std.math.order(target, ref.target);
}

/// Validates the decoded mov r8d, imm32 before returning the operand position.
fn checkLength(code: []const u8, offset: usize, address: u64, old_length: usize) ?usize {
    if (!std.mem.startsWith(u8, code, encoder.movImm32Prefix(.r8))) return null;
    const instruction = decoder.decode(code, address) catch return null;
    const immediate = instruction.immediates[0] orelse return null;
    if (instruction.length != 6 or immediate.bit_size != 32 or immediate.value != old_length) return null;
    return offset + immediate.byte_offset;
}

test "padding_patch: accepts only the verified length operand shape and value" {
    try std.testing.expectEqual(@as(?usize, 102), checkLength("\x41\xb8\x08\x00\x00\x00", 100, 200, 8));
    try std.testing.expectEqual(@as(?usize, null), checkLength("\x41\xb8\x09\x00\x00\x00", 100, 200, 8));
    try std.testing.expectEqual(@as(?usize, null), checkLength("\x41\xb9\x08\x00\x00\x00", 100, 200, 8));
}

test "padding_patch: discovers an operand for an arbitrary PE literal" {
    const pe_fixture = @import("../pe/pe_fixture.zig");
    const allocator = std.testing.allocator;
    var bytes: [768]u8 = undefined;
    const consumer_offset = try pe_fixture.buildPaddingCandidate(&bytes, PE_CONSUMER, false);

    const section = try pe.stringSection(&bytes);
    const refs = try collectReferences(allocator, &bytes, section, false);
    defer allocator.free(refs);
    const edit = (try lengthOperand(
        &bytes,
        false,
        section,
        refs,
        0,
        5,
        7,
    )).?;
    try std.testing.expectEqual(@as(usize, 661), edit.file_offset);
    try std.testing.expectEqual(@as(u64, 0x1015), edit.address);

    bytes[consumer_offset] = x86_constants.NOP_OPCODE;
    try std.testing.expectEqual(@as(?Edit, null), try lengthOperand(
        &bytes,
        false,
        section,
        refs,
        0,
        5,
        7,
    ));
}

test "padding_patch: patch skips growth when another literal shares its length instruction" {
    const pe_fixture = @import("../pe/pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    const allocator = std.testing.allocator;
    var isolated: [768]u8 = undefined;
    var shared: [768]u8 = undefined;
    _ = try pe_fixture.buildPaddingCandidate(&isolated, PE_CONSUMER, false);
    _ = try pe_fixture.buildPaddingCandidate(&shared, PE_CONSUMER, true);
    const before = shared;

    const csv = "Hello,Hello!!";
    const isolated_stats = try patch_executable.patch(allocator, &isolated, csv);
    try std.testing.expectEqual(@as(usize, 1), isolated_stats.patched_with_padding);
    const shared_stats = try patch_executable.patch(allocator, &shared, csv);
    try std.testing.expectEqualDeep(patch_executable.Stats{ .too_long = 1 }, shared_stats);
    try std.testing.expectEqualSlices(u8, &before, &shared);
}

test "padding_patch: shortens a verified PE literal and preserves the fallback for shared code" {
    const pe_fixture = @import("../pe/pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    const allocator = std.testing.allocator;
    for ([_]bool{ false, true }) |shared| {
        var bytes: [768]u8 = undefined;
        _ = try pe_fixture.buildPaddingCandidate(&bytes, PE_CONSUMER, shared);
        const section = try pe.stringSection(&bytes);
        const stats = try patch_executable.patch(allocator, &bytes, "Hello,Hi");
        try std.testing.expectEqualDeep(patch_executable.Stats{
            .patched = 1,
            .shortened_with_spaces = if (shared) 1 else 0,
            .shortened_without_spaces = if (shared) 0 else 1,
        }, stats);
        try std.testing.expectEqualSlices(
            u8,
            if (shared) "Hi   \x00" else "Hi\x00\x00\x00\x00",
            bytes[section.offset..][0..6],
        );
        try std.testing.expectEqual(@as(u32, if (shared) 5 else 2), std.mem.readInt(u32, bytes[661..][0..4], .little));
    }
}

test "padding_patch: recognizes direct PE append before and after the pointer load" {
    const pe_fixture = @import("../pe/pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    const cases = [_]struct { before: bool, bypass: bool }{
        .{ .before = false, .bypass = false },
        .{ .before = true, .bypass = false },
        .{ .before = true, .bypass = true },
    };
    for (cases) |shape| {
        var bytes: [768]u8 = undefined;
        try pe_fixture.buildDirectStringCall(&bytes, PE_APPEND_CONSUMER, shape.before, shape.bypass);
        const stats = try patch_executable.patch(std.testing.allocator, &bytes, "Hello,Hi");
        try std.testing.expectEqual(@as(usize, if (shape.bypass) 0 else 1), stats.shortened_without_spaces);
        const operand: usize = if (shape.before) 648 else 661;
        try std.testing.expectEqual(
            @as(u32, if (shape.bypass) 5 else 2),
            std.mem.readInt(u32, bytes[operand..][0..4], .little),
        );
    }
}

test "padding_patch: relocates independent PE operands before a shared call" {
    const pe_fixture = @import("../pe/pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    const allocator = std.testing.allocator;
    var bytes: [768]u8 = undefined;
    try pe_fixture.buildJoinedStringCalls(&bytes, PE_APPEND_CONSUMER);
    const result = try patch_executable.patchWithRelocation(
        allocator,
        &bytes,
        "Hello,Hello there friend\nOther,Other longer text",
    );
    const output = result.expanded_image.?;
    defer allocator.free(output);
    try std.testing.expectEqual(@as(usize, 2), result.stats.relocated);
    try std.testing.expectEqualSlices(u8, bytes[668..673], output[668..673]);
    try std.testing.expectEqual(@as(u32, 17), std.mem.readInt(u32, output[649..653], .little));
    try std.testing.expectEqual(@as(u32, 18), std.mem.readInt(u32, output[664..668], .little));
}

test "padding_patch: tracks separated PE arguments without permitting entry between them" {
    const pe_fixture = @import("../pe/pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    for ([_]bool{ false, true }) |before| {
        for ([_]bool{ false, true }) |bypass| {
            var bytes: [768]u8 = undefined;
            const operand = try pe_fixture.buildSeparatedLengthCall(&bytes, PE_APPEND_CONSUMER, before, bypass);
            const stats = try patch_executable.patch(std.testing.allocator, &bytes, "Hello,Hi");
            try std.testing.expectEqual(@as(usize, if (bypass) 0 else 1), stats.shortened_without_spaces);
            try std.testing.expectEqual(
                @as(u32, if (bypass) 5 else 2),
                std.mem.readInt(u32, bytes[operand..][0..4], .little),
            );
        }
    }
}

test "padding_patch: follows a Win64 length temporary only when it is restored before use" {
    const pe_fixture = @import("../pe/pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    for ([_]bool{ false, true }) |reads_temporary| {
        var bytes: [768]u8 = undefined;
        const operand = try pe_fixture.buildForwardedLengthCall(&bytes, PE_APPEND_CONSUMER, reads_temporary);
        const stats = try patch_executable.patch(std.testing.allocator, &bytes, "Hello,Hi");
        try std.testing.expectEqual(@as(usize, if (reads_temporary) 0 else 1), stats.shortened_without_spaces);
        try std.testing.expectEqual(
            @as(u32, if (reads_temporary) 5 else 2),
            std.mem.readInt(u32, bytes[operand..][0..4], .little),
        );
    }
}

test "padding_patch: PE pointer choices relocate together with equal or different lengths" {
    const pe_fixture = @import("../pe/pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    const allocator = std.testing.allocator;
    for ([_]bool{ false, true }) |different| {
        var bytes: [768]u8 = undefined;
        try pe_fixture.buildPairedLengthCall(&bytes, PE_APPEND_CONSUMER);
        const csv = if (different)
            "Hello,Hello long\nOther,Other much longer"
        else
            "Hello,Hello long\nOther,Other long";
        const result = try patch_executable.patchWithRelocation(allocator, &bytes, csv);
        const output = result.expanded_image.?;
        defer allocator.free(output);
        try std.testing.expectEqual(@as(usize, 2), result.stats.relocated);
        if (different) {
            const jump = try decoder.decode(output[640..], 0x1000);
            const stub = (try pe.codeAt(output, jump.branch_target.?)).?;
            const conditional = try decoder.decode(stub[2..], jump.branch_target.? + 2);
            const alternate = try decoder.decode(output[651..], 0x100b);
            try std.testing.expectEqual(@as(?u64, jump.branch_target.? + 4), alternate.branch_target);
            try std.testing.expectEqual(@as(u32, 17), std.mem.readInt(u32, stub[13..][0..4], .little));
            const taken = (try pe.codeAt(output, conditional.branch_target.?)).?;
            try std.testing.expectEqual(@as(u32, 10), std.mem.readInt(u32, taken[9..][0..4], .little));
        } else {
            try std.testing.expectEqual(@as(u32, 10), std.mem.readInt(u32, output[660..][0..4], .little));
        }
    }
}

test "padding_patch: PE relocates a verified suffix independently of its parent" {
    const pe_fixture = @import("../pe/pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    const allocator = std.testing.allocator;
    var bytes: [768]u8 = undefined;
    try pe_fixture.buildSuffixLengthCall(&bytes, PE_APPEND_CONSUMER);
    const result = try patch_executable.patchWithRelocation(allocator, &bytes, "Hello,A longer suffix");
    const output = result.expanded_image.?;
    defer allocator.free(output);
    try std.testing.expectEqual(@as(usize, 1), result.stats.relocated);
    try std.testing.expectEqualSlices(u8, "Hi Hello\x00", output[512..521]);
}

test "padding_patch: shortens all PE references or leaves every length unchanged" {
    const pe_fixture = @import("../pe/pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    for ([_]bool{ true, false }) |verified| {
        var bytes: [768]u8 = undefined;
        try pe_fixture.buildJoinedStringCalls(&bytes, PE_APPEND_CONSUMER);

        // Point both independently initialized call paths at Hello. In the fallback
        // case the second path contains a different length that cannot be verified.
        std.mem.writeInt(i32, bytes[643..647], 0xff9, .little);
        if (!verified) bytes[664] = 4;
        const section = try pe.stringSection(&bytes);
        const stats = try patch_executable.patch(std.testing.allocator, &bytes, "Hello,Hi");

        try std.testing.expectEqual(@as(usize, if (verified) 1 else 0), stats.shortened_without_spaces);
        try std.testing.expectEqual(@as(usize, if (verified) 0 else 1), stats.shortened_with_spaces);
        try std.testing.expectEqualSlices(
            u8,
            if (verified) "Hi\x00\x00\x00\x00" else "Hi   \x00",
            bytes[section.offset..][0..6],
        );
        try std.testing.expectEqual(@as(u32, if (verified) 2 else 5), std.mem.readInt(u32, bytes[649..653], .little));
        try std.testing.expectEqual(@as(u32, if (verified) 2 else 4), std.mem.readInt(u32, bytes[664..668], .little));
    }
}

test "padding_patch: PE arms preserve an extra entry to the shared length" {
    const pe_fixture = @import("../pe/pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    for ([_]bool{ false, true }) |bypass| {
        var bytes: [768]u8 = undefined;
        try pe_fixture.buildPairedLengthCall(&bytes, PE_APPEND_CONSUMER);
        @memcpy(bytes[640..651], "\x90\x90\x48\x8d\x15\xf7\x0f\x00\x00\xeb\x07");
        if (bypass) @memcpy(bytes[640..642], "\xeb\x10");
        const allocator = std.testing.allocator;
        const result = try patch_executable.patchWithRelocation(
            allocator,
            &bytes,
            "Hello,Hello long\nOther,Other much longer",
        );
        try std.testing.expectEqual(@as(usize, 2), result.stats.relocated);
        const output = result.expanded_image.?;
        defer allocator.free(output);
        if (bypass) {
            try std.testing.expectEqualSlices(u8, bytes[640..642], output[640..642]);
            try std.testing.expectEqualSlices(u8, bytes[658..664], output[658..664]);
        }
        for ([_]usize{ 642, 651 }, [_]u32{ 10, 17 }) |offset, length| {
            const jump = try decoder.decode(output[offset..], 0x1000 + offset - 640);
            const address = jump.branch_target.?;
            const arm = (try pe.codeAt(output, address)).?;
            try std.testing.expectEqual(length, std.mem.readInt(u32, arm[9..13], .little));
            const continuation = try decoder.decode(arm[13..], address + 13);
            try std.testing.expectEqual(@as(?u64, 0x1018), continuation.branch_target);
        }
    }
}

test "padding_patch: PE append keeps independent EAX lengths at a shared R8 transfer" {
    const pe_fixture = @import("../pe/pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    const translation = "A much longer greeting";
    const second = "A different longer string";
    const allocator = std.testing.allocator;
    var bytes: [768]u8 = undefined;
    try pe_fixture.buildJoinedRaxLengthCall(&bytes, PE_APPEND_CONSUMER);
    const result = try patch_executable.patchWithRelocation(allocator, &bytes, "Hello," ++
        translation ++ "\nOther," ++ second);
    const output = result.expanded_image.?;
    defer allocator.free(output);
    try std.testing.expectEqual(@as(usize, 2), result.stats.relocated);
    try std.testing.expectEqual(@as(u32, translation.len), std.mem.readInt(u32, output[652..656], .little));
    try std.testing.expectEqual(@as(u32, second.len), std.mem.readInt(u32, output[666..670], .little));
    try std.testing.expectEqualSlices(u8, bytes[670..678], output[670..678]);

    // Enter the second length load directly; the fallthrough arm gets a stub and keeps the shared EAX load.
    bytes[643] = 0x15;
    const shared = try patch_executable.patchWithRelocation(allocator, &bytes, "Other," ++ second);
    const shared_output = shared.expanded_image.?;
    defer allocator.free(shared_output);
    try std.testing.expectEqual(@as(usize, 1), shared.stats.relocated);
    try std.testing.expectEqual(@as(u32, 5), std.mem.readInt(u32, shared_output[666..670], .little));
}

test "padding_patch: ELF replace can redirect a non-growing suffix without redirecting other uses" {
    const elf_fixture = @import("../elf/elf_fixture.zig");
    const relocation_patch = @import("relocation_patch.zig");
    const intersections = @import("trace_intersections.zig");
    const allocator = std.testing.allocator;
    var bytes: [768]u8 = undefined;
    try elf_fixture.buildCStringCandidate(&bytes, "", false, false);
    const setup = encoder.movImm32Prefix(.r8) ++ "\x03\x00\x00\x00" ++ replace_arguments ++
        "\xee\x0f\x00\x00\xe8\x00\x00\x00\x00";
    @memcpy(bytes[544..][0..setup.len], setup);
    @memcpy(bytes[544 + setup.len ..][0..ELF_REPLACE_PREFIX.len], ELF_REPLACE_PREFIX);
    const pointer_offset = 557;
    const pointer: u64 = 0x100d;
    const owner: u64 = 0x2000;
    const refs = [_]Reference{
        .{ .kind = .rip_relative, .source = pointer, .preceding_r8d_distance = 13, .file_offset = pointer_offset, .target = owner +
            2, .instruction_length = 7, .code_remaining = 12 },
        .{ .kind = .rip_relative, .source = 0x1050, .file_offset = 624, .target = owner +
            2, .instruction_length = 7, .code_remaining = 7 },
    };
    @memcpy(bytes[624..631], "\x48\x8d\x35\xab\x0f\x00\x00");

    const index: intersections.Index = .{};
    var plan: relocation_patch.Plan = .{
        .allocator = allocator,
        .branches = &.{.{ .source = 0x1090, .target = pointer }},
    };
    defer plan.deinit();
    try std.testing.expect(!try plan.recordNonGrowingElfReferences(
        &bytes,
        &refs,
        &index,
        owner,
        3,
        "ABC",
        .{},
    ));
    plan.branches = &.{};
    try std.testing.expect(try plan.recordNonGrowingElfReferences(
        &bytes,
        &refs,
        &index,
        owner,
        3,
        "ABC",
        .{},
    ));
    try std.testing.expectEqual(@as(usize, 1), plan.replacements.items[0].edits.len);
    try std.testing.expectEqual(pointer, plan.replacements.items[0].edits[0].reference.source);
    try std.testing.expectEqual(@as(?usize, null), plan.replacements.items[0].edits[0].lengths.argument);
    try std.testing.expect(try plan.recordElfReplaceSuffix(
        &bytes,
        &refs,
        &index,
        owner,
        3,
        "ABCD",
    ));
    try std.testing.expectEqual(@as(?usize, 546), plan.replacements.items[1].edits[0].lengths.argument);

    try std.testing.expect(try plan.recordNonGrowingElfReferences(
        &bytes,
        &refs,
        &index,
        owner,
        3,
        "AB",
        .{},
    ));
    const shorter = plan.replacements.items[2];
    try std.testing.expectEqual(@as(usize, 1), shorter.edits.len);
    try std.testing.expectEqual(pointer, shorter.edits[0].reference.source);
    try std.testing.expectEqual(@as(?usize, 546), shorter.edits[0].lengths.argument);

    try std.testing.expect(try plan.recordLongIndependentReferences(
        &bytes,
        &refs,
        &index,
        owner + 2,
        3,
        "ABCDE",
    ));
    const complete = plan.replacements.items[3];
    try std.testing.expectEqual(@as(usize, 1), complete.edits.len);
    try std.testing.expectEqual(pointer, complete.edits[0].reference.source);
    try std.testing.expectEqual(@as(?usize, 546), complete.edits[0].lengths.argument);

    try std.testing.expect(try plan.recordElfAssignmentsAndReplacements(
        &bytes,
        &refs,
        &index,
        owner + 2,
        3,
        "ABCDEF",
    ));
    const assignment = plan.replacements.items[4];
    try std.testing.expectEqual(@as(usize, 1), assignment.edits.len);
    try std.testing.expectEqual(@as(?usize, 546), assignment.edits[0].lengths.argument);

    var shared_index: intersections.Index = .{};
    defer shared_index.deinit(allocator);
    const other: intersections.Owner = .{ .address = owner + 100, .text = "another literal" };
    try shared_index.collect(
        allocator,
        bytes[544..569],
        0x1000,
        pointer,
        other,
    );
    {
        var overlaps = try shared_index.intersections(allocator);
        defer overlaps.deinit();
        try std.testing.expect(shared_index.touchesOtherOwner(pointer, 7, owner));
        const lengths = (try plan.sharedElfPointerLengths(
            &bytes,
            refs[0],
            &shared_index,
            owner,
            3,
            4,
            false,
        )) orelse return error.TestUnexpectedResult;
        try std.testing.expectEqual(@as(?usize, 546), lengths.argument);
    }
    try shared_index.collect(
        allocator,
        bytes[544..569],
        0x1000,
        0x1000,
        other,
    );
    var overlaps = try shared_index.intersections(allocator);
    defer overlaps.deinit();
    try std.testing.expect(try plan.sharedElfPointerLengths(
        &bytes,
        refs[0],
        &shared_index,
        owner,
        3,
        4,
        false,
    ) == null);
}

test "padding_patch: PE append separates jumping and fallthrough arms from a common length" {
    const pe_fixture = @import("../pe/pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    var bytes: [768]u8 = undefined;
    try pe_fixture.buildSharedImmediateLengthArms(&bytes, PE_APPEND_CONSUMER, false);
    const allocator = std.testing.allocator;
    const result = try patch_executable.patchWithRelocation(
        allocator,
        &bytes,
        "Hello,Hello long\nOther,Other much longer",
    );
    const output = result.expanded_image.?;
    defer allocator.free(output);
    try std.testing.expectEqual(@as(usize, 2), result.stats.relocated);
    try std.testing.expectEqualSlices(u8, bytes[660..666], output[660..666]);
    for ([_]usize{ 644, 653 }, [_]u32{ 10, 17 }) |offset, length| {
        const entry = try decoder.decode(output[offset..], 0x1000 + offset - 640);
        const address = entry.branch_target.?;
        const stub = (try pe.codeAt(output, address)).?;
        try std.testing.expectEqual(length, std.mem.readInt(u32, stub[9..13], .little));
        const continuation = try decoder.decode(stub[13..], address + 13);
        try std.testing.expectEqual(@as(?u64, 0x101a), continuation.branch_target);
    }
}

test "padding_patch: marks snake_case identifier pointer tables as technical" {
    const data = "text_set\x00music\x00sound\x00Hello World\x00";
    const section_address: u64 = 0x2000;
    var refs = [_]Reference{
        .{
            .kind = .dir64,
            .source = 0x3000,
            .file_offset = 100,
            .target = section_address,
            .instruction_length = null,
            .code_remaining = 0,
        },
        .{
            .kind = .dir64,
            .source = 0x3008,
            .file_offset = 108,
            .target = section_address + 9,
            .instruction_length = null,
            .code_remaining = 0,
        },
        .{
            .kind = .dir64,
            .source = 0x3010,
            .file_offset = 116,
            .target = section_address + 15,
            .instruction_length = null,
            .code_remaining = 0,
        },
        .{
            .kind = .dir64,
            .source = 0x4000,
            .file_offset = 200,
            .target = section_address + 21,
            .instruction_length = null,
            .code_remaining = 0,
        },
        .{
            .kind = .dir64,
            .source = 0x4008,
            .file_offset = 208,
            .target = section_address + 9,
            .instruction_length = null,
            .code_remaining = 0,
        },
        .{
            .kind = .dir64,
            .source = 0x4010,
            .file_offset = 216,
            .target = section_address + 15,
            .instruction_length = null,
            .code_remaining = 0,
        },
    };
    markPointerTables(&refs, data, section_address);
    try std.testing.expectEqual(true, hasTechnicalTableReference(refs[0..3]));
    try std.testing.expectEqual(false, hasTechnicalTableReference(refs[3..6]));
}

test "padding_patch: marks FMOD biome parameter pointer tables as technical" {
    const section_address: u64 = 0x2000;
    const data = "Fortress\x00Mountains\x00Lake\x00Ocean\x00Forest\x00Glacier\x00";
    var refs = [_]Reference{
        .{
            .kind = .dir64,
            .source = 0x3000,
            .file_offset = 100,
            .target = section_address,
            .instruction_length = null,
            .code_remaining = 0,
        },
        .{
            .kind = .dir64,
            .source = 0x3008,
            .file_offset = 108,
            .target = section_address + 9,
            .instruction_length = null,
            .code_remaining = 0,
        },
        .{
            .kind = .dir64,
            .source = 0x3010,
            .file_offset = 116,
            .target = section_address + 19,
            .instruction_length = null,
            .code_remaining = 0,
        },
        .{
            .kind = .dir64,
            .source = 0x3018,
            .file_offset = 124,
            .target = section_address + 24,
            .instruction_length = null,
            .code_remaining = 0,
        },
        .{
            .kind = .dir64,
            .source = 0x3020,
            .file_offset = 132,
            .target = section_address + 30,
            .instruction_length = null,
            .code_remaining = 0,
        },
        .{
            .kind = .dir64,
            .source = 0x3028,
            .file_offset = 140,
            .target = section_address + 37,
            .instruction_length = null,
            .code_remaining = 0,
        },
    };
    markPointerTables(&refs, data, section_address);
    for (refs) |ref| {
        try std.testing.expectEqual(true, ref.technical_table);
    }
}

test "padding_patch: tracks PE pointer loaded into another register before MOV RDX" {
    const pe_fixture = @import("../pe/pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    var bytes: [768]u8 = undefined;
    const consumer = try pe_fixture.buildPaddingCandidate(&bytes, PE_APPEND_CONSUMER, false);
    // Replace lea rdx (652..659) + mov r8d, 5 (659..665) + call (665..670)
    // with: lea rcx, [rip+disp] (652..659); mov r8d, 5 (659..665); mov rdx, rcx (665..668); nop (668..670)
    // and shift call to 670..675 -> wait: buildPaddingCandidate places consumer at `consumer`,
    // so let's place lea rcx at 649..656, mov r8d, 5 at 656..662, mov rdx, rcx at 662..665, call at 665..670!
    const lea_bytes = bytes[652..659].*;
    @memset(bytes[640..652], x86_constants.NOP_OPCODE);
    @memcpy(bytes[649..656], &lea_bytes);
    bytes[651] = 0x0d; // lea rcx, [rip + disp]
    std.mem.writeInt(i32, bytes[652..656], std.mem.readInt(i32, lea_bytes[3..7], .little) + 3, .little);
    @memcpy(bytes[656..662], encoder.movImm32Prefix(.r8) ++ "\x05\x00\x00\x00");
    @memcpy(bytes[662..665], encoder.movRegToRm(.rdx, .rcx));
    const call_disp: i32 = @intCast(@as(isize, @intCast(consumer)) - 670);
    bytes[665] = x86_constants.CALL_REL32_OPCODE;
    std.mem.writeInt(i32, bytes[666..670], call_disp, .little);

    const allocator = std.testing.allocator;
    const stats = try patch_executable.patch(allocator, &bytes, "Hello,Hello!!");
    try std.testing.expectEqual(@as(usize, 1), stats.patched_with_padding);
    try std.testing.expectEqual(@as(u32, 7), std.mem.readInt(u32, bytes[658..662], .little));
}

test "padding_patch: follows backward jump to PE length consumer" {
    const pe_fixture = @import("../pe/pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    var bytes: [768]u8 = undefined;
    const consumer = try pe_fixture.buildPaddingCandidate(&bytes, PE_APPEND_CONSUMER, false);
    const lea_bytes = bytes[652..659].*;
    @memset(bytes[640..670], x86_constants.NOP_OPCODE);
    const call_disp: i32 = @intCast(@as(isize, @intCast(consumer)) - 645);
    bytes[640] = x86_constants.CALL_REL32_OPCODE;
    std.mem.writeInt(i32, bytes[641..645], call_disp, .little);
    bytes[645] = x86_constants.RET_NEAR_OPCODE;
    @memcpy(bytes[646..652], encoder.movImm32Prefix(.r8) ++ "\x05\x00\x00\x00");
    @memcpy(bytes[652..659], &lea_bytes);
    bytes[659] = x86_constants.JMP_REL8_OPCODE; // jmp rel8
    bytes[660] = @bitCast(@as(i8, 640 - 661));

    const stats = try patch_executable.patch(std.testing.allocator, &bytes, "Hello,Hello!!");
    try std.testing.expectEqual(@as(usize, 1), stats.patched_with_padding);
    try std.testing.expectEqual(@as(u32, 7), std.mem.readInt(u32, bytes[648..652], .little));
}

test "padding_patch: recognizes ELF _M_replace with reordered arguments" {
    const elf_fixture = @import("../elf/elf_fixture.zig");
    var bytes: [768]u8 = undefined;
    try elf_fixture.buildCStringCandidate(&bytes, ELF_REPLACE_PREFIX, false, false);
    // mov r8d, 5 (6) + lea rcx, [rip+0] (7) + xor esi, esi (2) + call 0x1014 (5) = 20 bytes at 544..564
    const call_disp: i32 = @intCast(@as(i64, 0x1014) - @as(i64, 0x1000 + 20));
    var disp_bytes: [4]u8 = undefined;
    std.mem.writeInt(i32, &disp_bytes, call_disp, .little);
    const caller =
        encoder.movImm32Prefix(.r8) ++ "\x05\x00\x00\x00" ++ // mov r8d, 5
        encoder.leaRipPrefix(.rcx) ++ "\x00\x00\x00\x00" ++ // lea rcx, [rip+0]
        x86_constants.XOR_ESI_ESI ++ // xor esi, esi
        "\xe8" ++ disp_bytes; // call _M_replace
    @memcpy(bytes[544..][0..caller.len], caller);

    const ref: Reference = .{
        .kind = .rip_relative,
        .source = 0x1000 + 6,
        .preceding_r8d_distance = 6,
        .file_offset = 544 + 6,
        .target = 0,
        .instruction_length = 7,
        .code_remaining = caller.len - 6,
    };
    const edit = (try elfReplaceLengthOperand(&bytes, ref, 5, &.{})).?;
    try std.testing.expectEqual(@as(usize, 544 + 2), edit.file_offset);

    // Reject a movabs immediate whose tail bytes resemble `mov r8d, 5` (no instruction boundary).
    const unaligned_ref: Reference = .{
        .kind = .rip_relative,
        .source = 0x1000 + 6,
        .preceding_r8d_distance = 0,
        .file_offset = 544 + 6,
        .target = 0,
        .instruction_length = 7,
        .code_remaining = caller.len - 6,
    };
    try std.testing.expect((try elfReplaceLengthOperand(&bytes, unaligned_ref, 5, &.{})) == null);

    // Reject an independent read of r8d before or after lea rcx, while accepting harmless instructions.
    const consumer_offset: usize = 576;
    const consumer_address: u64 = 0x1020;
    @memcpy(bytes[consumer_offset..][0..ELF_REPLACE_PREFIX.len], ELF_REPLACE_PREFIX);
    const r8_call_disp: i32 = @intCast(@as(i64, @intCast(consumer_address)) - @as(i64, 0x1000 + 21));
    var r8_disp_bytes: [4]u8 = undefined;
    std.mem.writeInt(i32, &r8_disp_bytes, r8_call_disp, .little);
    const r8_read_caller =
        encoder.movImm32Prefix(.r8) ++ "\x05\x00\x00\x00" ++ // mov r8d, 5
        encoder.leaRipPrefix(.rcx) ++ "\x00\x00\x00\x00" ++ // lea rcx, [rip+0]
        "\x44\x89\xc3" ++ // mov ebx, r8d
        "\xe8" ++ r8_disp_bytes; // call _M_replace
    @memcpy(bytes[544..][0..r8_read_caller.len], r8_read_caller);
    const r8_read_ref: Reference = .{
        .kind = .rip_relative,
        .source = 0x1000 + 6,
        .preceding_r8d_distance = 6,
        .file_offset = 544 + 6,
        .target = 0,
        .instruction_length = 7,
        .code_remaining = r8_read_caller.len - 6,
    };
    try std.testing.expect((try elfReplaceLengthOperand(&bytes, r8_read_ref, 5, &.{})) == null);

    // Replace `mov ebx, r8d` with `xor esi, esi; nop` and verify the same fixture is accepted.
    @memcpy(bytes[544 + 13 ..][0..3], x86_constants.XOR_ESI_ESI ++ x86_constants.NOP_1_BYTE);
    const valid_edit = (try elfReplaceLengthOperand(&bytes, r8_read_ref, 5, &.{})).?;
    try std.testing.expectEqual(@as(usize, 544 + 2), valid_edit.file_offset);
}

test "padding_patch: follows ELF switch-tail jumps to _M_replace" {
    const elf_fixture = @import("../elf/elf_fixture.zig");
    var bytes: [768]u8 = undefined;
    try elf_fixture.buildCStringCandidate(&bytes, ELF_REPLACE_PREFIX, false, false);

    // Place ELF_REPLACE_PREFIX at 0x1040 (offset 608), shared tail at 0x1020 (offset 576),
    // and switch arm at 0x1000 (offset 544): mov r8d, 5; lea rcx, [rip+0]; jmp 0x1020.
    const tail_offset: usize = 576;
    const tail_address: u64 = 0x1020;
    const consumer_offset: usize = 608;
    const consumer_address: u64 = 0x1040;
    @memcpy(bytes[consumer_offset..][0..ELF_REPLACE_PREFIX.len], ELF_REPLACE_PREFIX);

    const call_disp: i32 = @intCast(@as(i64, @intCast(consumer_address)) - @as(i64, @intCast(tail_address + 7)));
    var call_disp_bytes: [4]u8 = undefined;
    std.mem.writeInt(i32, &call_disp_bytes, call_disp, .little);
    const shared_tail = x86_constants.XOR_ESI_ESI ++ "\xe8" ++ call_disp_bytes;
    @memcpy(bytes[tail_offset..][0..shared_tail.len], shared_tail);

    const jmp_disp: i32 = @intCast(@as(i64, @intCast(tail_address)) - @as(i64, 0x1000 + 18));
    var jmp_disp_bytes: [4]u8 = undefined;
    std.mem.writeInt(i32, &jmp_disp_bytes, jmp_disp, .little);
    const arm =
        encoder.movImm32Prefix(.r8) ++ "\x05\x00\x00\x00" ++ // mov r8d, 5
        encoder.leaRipPrefix(.rcx) ++ "\x00\x00\x00\x00" ++ // lea rcx, [rip+0]
        "\xe9" ++ jmp_disp_bytes; // jmp shared_tail
    @memcpy(bytes[544..][0..arm.len], arm);

    const ref: Reference = .{
        .kind = .rip_relative,
        .source = 0x1000 + 6,
        .preceding_r8d_distance = 6,
        .file_offset = 544 + 6,
        .target = 0,
        .instruction_length = 7,
        .code_remaining = arm.len - 6,
    };
    const edit = (try elfReplaceLengthOperand(&bytes, ref, 5, &.{})).?;
    try std.testing.expectEqual(@as(usize, 544 + 2), edit.file_offset);

    // An external jump to the shared tail is allowed, while an interior jump into the arm rejects it.
    const tail_branch = [_]branch_index.DirectBranch{.{ .source = 0x1080, .target = tail_address }};
    try std.testing.expect((try elfReplaceLengthOperand(&bytes, ref, 5, &tail_branch)) != null);
    const arm_branch = [_]branch_index.DirectBranch{.{ .source = 0x1080, .target = 0x1000 + 6 }};
    try std.testing.expect((try elfReplaceLengthOperand(&bytes, ref, 5, &arm_branch)) == null);
}

test "padding_patch: recognizes ELF _M_replace with length loaded after lea rcx" {
    const elf_fixture = @import("../elf/elf_fixture.zig");
    var bytes: [768]u8 = undefined;
    try elf_fixture.buildCStringCandidate(&bytes, ELF_REPLACE_PREFIX, false, false);
    // lea rcx, [rip+0] (7) + mov r8d, 5 (6) + xor esi, esi (2) + call 0x1014 (5) = 20 bytes at 544..564
    const call_disp: i32 = @intCast(@as(i64, 0x1014) - @as(i64, 0x1000 + 20));
    var disp_bytes: [4]u8 = undefined;
    std.mem.writeInt(i32, &disp_bytes, call_disp, .little);
    const caller =
        encoder.leaRipPrefix(.rcx) ++ "\x00\x00\x00\x00" ++ // lea rcx, [rip+0]
        encoder.movImm32Prefix(.r8) ++ "\x05\x00\x00\x00" ++ // mov r8d, 5
        x86_constants.XOR_ESI_ESI ++ // xor esi, esi
        "\xe8" ++ disp_bytes; // call _M_replace
    @memcpy(bytes[544..][0..caller.len], caller);

    const ref: Reference = .{
        .kind = .rip_relative,
        .source = 0x1000,
        .preceding_r8d_distance = 0,
        .file_offset = 544,
        .target = 0,
        .instruction_length = 7,
        .code_remaining = caller.len,
    };
    const edit = (try elfReplaceLengthOperand(&bytes, ref, 5, &.{})).?;
    try std.testing.expectEqual(@as(usize, 544 + 9), edit.file_offset);
}

test "padding_patch: rejects PE stack string-view when base register, pair, or call target is unsafe" {
    const pe_fixture = @import("../pe/pe_fixture.zig");
    var bytes: [768]u8 = undefined;
    const consumer_offset = try pe_fixture.buildPaddingCandidate(&bytes, PE_CONSUMER, false);
    const consumer_addr: i64 = @intCast(0x1000 + (consumer_offset - 640));

    const valid_prefix =
        "\x48\x8d\x05\x00\x00\x00\x00" ++ // lea rax, [rip+0] (7)
        "\x48\x89\x45\x40" ++ // mov [rbp+0x40], rax (4)
        "\x48\xc7\x45\x48\x05\x00\x00\x00" ++ // mov qword ptr [rbp+0x48], 5 (8)
        "\x0f\x10\x45\x40" ++ // movups xmm0, [rbp+0x40] (4)
        "\x48\x8b\x55\x40" ++ // mov rdx, [rbp+0x40] (4)
        "\x4c\x8b\x45\x48"; // mov r8, [rbp+0x48] (4)
    var valid_disp: [4]u8 = undefined;
    std.mem.writeInt(i32, &valid_disp, @intCast(consumer_addr - @as(i64, 0x1000 + valid_prefix.len + 5)), .little);
    const valid_code = valid_prefix ++ "\xe8" ++ valid_disp;
    const valid_ref: Reference = .{
        .kind = .rip_relative,
        .source = 0x1000,
        .file_offset = 0,
        .target = 0,
        .instruction_length = 7,
        .code_remaining = valid_code.len,
        .next_entry_distance = valid_code.len,
    };
    const edit = peStackStringViewOperand(
        &bytes,
        valid_code,
        valid_ref,
        7,
        Gpr.rax.slot(),
        5,
    ).?;
    try std.testing.expectEqual(@as(usize, 15), edit.file_offset);

    // Modifying rbp between the pair stores and the XMM load must reject the sequence,
    // because [rbp+0x30] after `add rbp, 0x10` aliases the original [rbp+0x40] slot.
    const modified_base_prefix =
        "\x48\x8d\x05\x00\x00\x00\x00" ++ // lea rax, [rip+0] (7)
        "\x48\x89\x45\x40" ++ // mov [rbp+0x40], rax (4)
        "\x48\xc7\x45\x48\x05\x00\x00\x00" ++ // mov qword ptr [rbp+0x48], 5 (8)
        "\x48\x83\xc5\x10" ++ // add rbp, 0x10 (4)
        "\x48\x89\x7d\x30" ++ // mov [rbp+0x30], rdi (4)
        "\x48\x83\xed\x10" ++ // sub rbp, 0x10 (4)
        "\x0f\x10\x45\x40"; // movups xmm0, [rbp+0x40] (4)
    var mod_disp: [4]u8 = undefined;
    std.mem.writeInt(i32, &mod_disp, @intCast(consumer_addr - @as(i64, 0x1000 + modified_base_prefix.len + 5)), .little);
    const modified_base_code = modified_base_prefix ++ "\xe8" ++ mod_disp;
    const modified_base_ref: Reference = .{
        .kind = .rip_relative,
        .source = 0x1000,
        .file_offset = 0,
        .target = 0,
        .instruction_length = 7,
        .code_remaining = modified_base_code.len,
        .next_entry_distance = modified_base_code.len,
    };
    try std.testing.expect(peStackStringViewOperand(
        &bytes,
        modified_base_code,
        modified_base_ref,
        7,
        Gpr.rax.slot(),
        5,
    ) == null);

    // Overwriting the pair after `movups` must also reject the sequence.
    const pair_overwrite_prefix =
        valid_prefix ++
        "\x48\xc7\x45\x48\x05\x00\x00\x00"; // mov qword ptr [rbp+0x48], 5 (8)
    var ov_disp: [4]u8 = undefined;
    std.mem.writeInt(i32, &ov_disp, @intCast(consumer_addr - @as(i64, 0x1000 + pair_overwrite_prefix.len + 5)), .little);
    const pair_overwrite_code = pair_overwrite_prefix ++ "\xe8" ++ ov_disp;
    const pair_overwrite_ref: Reference = .{
        .kind = .rip_relative,
        .source = 0x1000,
        .file_offset = 0,
        .target = 0,
        .instruction_length = 7,
        .code_remaining = pair_overwrite_code.len,
        .next_entry_distance = pair_overwrite_code.len,
    };
    try std.testing.expect(peStackStringViewOperand(
        &bytes,
        pair_overwrite_code,
        pair_overwrite_ref,
        7,
        Gpr.rax.slot(),
        5,
    ) == null);

    // An independent scalar R8 length (`mov r8d, 5`) instead of loading from the pair must be rejected.
    const scalar_r8_prefix =
        "\x48\x8d\x05\x00\x00\x00\x00" ++ // lea rax, [rip+0] (7)
        "\x48\x89\x45\x40" ++ // mov [rbp+0x40], rax (4)
        "\x48\xc7\x45\x48\x05\x00\x00\x00" ++ // mov qword ptr [rbp+0x48], 5 (8)
        "\x0f\x10\x45\x40" ++ // movups xmm0, [rbp+0x40] (4)
        "\x48\x8b\x55\x40" ++ // mov rdx, [rbp+0x40] (4)
        "\x41\xb8\x05\x00\x00\x00"; // mov r8d, 5 (6)
    var scalar_disp: [4]u8 = undefined;
    std.mem.writeInt(i32, &scalar_disp, @intCast(consumer_addr - @as(i64, 0x1000 + scalar_r8_prefix.len + 5)), .little);
    const scalar_r8_code = scalar_r8_prefix ++ "\xe8" ++ scalar_disp;
    const scalar_r8_ref: Reference = .{
        .kind = .rip_relative,
        .source = 0x1000,
        .file_offset = 0,
        .target = 0,
        .instruction_length = 7,
        .code_remaining = scalar_r8_code.len,
        .next_entry_distance = scalar_r8_code.len,
    };
    try std.testing.expect(peStackStringViewOperand(
        &bytes,
        scalar_r8_code,
        scalar_r8_ref,
        7,
        Gpr.rax.slot(),
        5,
    ) == null);

    // An unverified call target (even without an immediate conditional branch) must be rejected.
    bytes[consumer_offset] = x86_constants.RET_NEAR_OPCODE;
    const unverified_call_code = valid_code ++ "\x89\xc3\x85\xdb\x75\x00"; // mov ebx, eax; test ebx, ebx; jne +0
    const unverified_call_ref: Reference = .{
        .kind = .rip_relative,
        .source = 0x1000,
        .file_offset = 0,
        .target = 0,
        .instruction_length = 7,
        .code_remaining = unverified_call_code.len,
        .next_entry_distance = unverified_call_code.len,
    };
    try std.testing.expect(peStackStringViewOperand(
        &bytes,
        unverified_call_code,
        unverified_call_ref,
        7,
        Gpr.rax.slot(),
        5,
    ) == null);
}
