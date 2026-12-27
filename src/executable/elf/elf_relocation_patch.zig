//! Recognizes ELF string consumers and their length fields.

const std = @import("std");
const x86 = @import("../x86/x86_constants.zig");
const decoder = @import("../x86/x86_decoder.zig");
const encoder = @import("../x86/x86_encoder.zig");
const registers = @import("../x86/x86_registers.zig");
const elf_constants = @import("elf_constants.zig");
const Gpr = registers.Gpr;
const branch_index = @import("../common/branch_index.zig");
const padding = @import("../common/padding_patch.zig");
const intersections = @import("../common/trace_intersections.zig");
const elf = @import("elf.zig");

const MUTATION_ARGUMENT_SETUP_PREFIX =
    x86.XOR_EDX_EDX ++ // xor edx, edx
    x86.XOR_ESI_ESI ++ // xor esi, esi
    encoder.leaRipPrefix(.rcx); // lea rcx, [rip + disp32] (operand follows)

const StackMutation = struct {
    argument: usize,
    finalization: padding.RelocationLengths.Finalization,
    suffix_len: usize,
};
const MUTATION_PREFIX_SIZE = 18;
const MUTATION_SUFFIX_SIZE = 39;

/// Finds the length fields for a recognized ELF consumer and checks shared code, using `cache` when provided.
pub fn relocationLengthsCached(
    cache: ?*CStringCache,
    allocator: ?std.mem.Allocator,
    executable: []const u8,
    ref: padding.Reference,
    index: *const intersections.Index,
    owner: u64,
    old_length: usize,
    new_length: usize,
    branches: []const branch_index.DirectBranch,
    allow_mutation: bool,
    imports: CStringImports,
) !?padding.RelocationLengths {
    const length = try padding.elfReplaceLengthOperand(executable, ref, old_length, branches);
    if (length) |operand| {
        if (index.touchesOtherOwner(operand.address, 4, owner)) return null;
        return .{ .argument = operand.file_offset };
    }
    if (allow_mutation) {
        if (try mutationLengths(
            executable,
            ref,
            index,
            owner,
            old_length,
            new_length,
            branches,
        )) |lengths|
            return lengths;
    }
    return if (try usesNullTerminatorWithImportsCached(
        cache,
        allocator,
        executable,
        ref,
        imports,
    )) .{} else null;
}

/// Finds the length fields for a recognized ELF consumer and checks shared code.
pub fn relocationLengths(
    executable: []const u8,
    ref: padding.Reference,
    index: *const intersections.Index,
    owner: u64,
    old_length: usize,
    new_length: usize,
    branches: []const branch_index.DirectBranch,
    allow_mutation: bool,
    imports: CStringImports,
) !?padding.RelocationLengths {
    return relocationLengthsCached(
        null,
        null,
        executable,
        ref,
        index,
        owner,
        old_length,
        new_length,
        branches,
        allow_mutation,
        imports,
    );
}

/// Finds the allocation, size and terminator edits for one verified stack mutation.
pub fn mutationLengths(
    executable: []const u8,
    ref: padding.Reference,
    index: *const intersections.Index,
    owner: u64,
    old_length: usize,
    new_length: usize,
    branches: []const branch_index.DirectBranch,
) !?padding.RelocationLengths {
    const match = (try stackMutation(executable, ref, old_length, new_length)) orelse return null;
    const start = ref.source - MUTATION_PREFIX_SIZE;
    const end = ref.source + match.suffix_len;
    if (branch_index.hasInteriorEntry(branches, start, end) or
        index.touchesOtherOwner(start, @intCast(MUTATION_PREFIX_SIZE + match.suffix_len), owner)) return null;
    return .{ .argument = match.argument, .finalization = match.finalization };
}

/// Matches an empty-range _M_mutate followed by direct finalization of the same stack object.
fn stackMutation(bytes: []const u8, ref: padding.Reference, old_length: usize, new_length: usize) !?StackMutation {
    if (old_length > std.math.maxInt(i8) or new_length > std.math.maxInt(i8) or
        ref.source < MUTATION_PREFIX_SIZE or ref.file_offset < MUTATION_PREFIX_SIZE or
        ref.code_remaining < MUTATION_SUFFIX_SIZE - 3) return null;
    const start = ref.file_offset - MUTATION_PREFIX_SIZE;
    const raw = bytes[start..];
    if (raw.len < MUTATION_PREFIX_SIZE + MUTATION_SUFFIX_SIZE - 3 or
        !std.mem.startsWith(u8, raw, x86.LEA_RDI_RSP_DISP32_PREFIX) or
        !std.mem.eql(u8, raw[8..10], encoder.movImm32Prefix(.r8)) or
        !std.mem.eql(u8, raw[14..21], MUTATION_ARGUMENT_SETUP_PREFIX) or
        std.mem.readInt(u32, raw[10..14], .little) != old_length) return null;
    const code = (try elf.codeAt(bytes, ref.source - MUTATION_PREFIX_SIZE)) orelse return null;
    if (code.ptr != raw.ptr or code.len < MUTATION_PREFIX_SIZE + MUTATION_SUFFIX_SIZE - 3) return null;
    const call = decoder.decode(code[25..], ref.source + 7) catch return null;
    if (call.flow != .call or call.length != 5) return null;
    const mutate_target = call.branch_target orelse return null;
    const body = (try elf.codeAt(bytes, mutate_target)) orelse return null;
    if (!elf.isMutatePrologue(body, mutate_target)) return null;

    if (!std.mem.eql(u8, code[30..34], x86.MOV_RAX_RSP_DISP32_PREFIX)) return null;
    // Allow an optional self-XOR of a high register between the pointer load and the size store.
    const has_high_xor = code.len >= MUTATION_PREFIX_SIZE + MUTATION_SUFFIX_SIZE and
        code[38] == 0x45 and code[39] == 0x31 and code[40] & 0xc0 == 0xc0 and
        (code[40] >> 3) & 7 == code[40] & 7;
    const size_store_off: usize = if (has_high_xor) 41 else 38;
    const suffix_len: usize = if (has_high_xor) MUTATION_SUFFIX_SIZE else MUTATION_SUFFIX_SIZE - 3;
    if (ref.code_remaining < suffix_len or code.len < MUTATION_PREFIX_SIZE + suffix_len) return null;
    if (!std.mem.eql(u8, code[size_store_off..][0..4], x86.MOV_QWORD_RSP_DISP32_IMM32_PREFIX) or
        !std.mem.eql(u8, code[size_store_off + 12 ..][0..2], x86.MOV_BYTE_AT_RAX_DISP8_IMM8_PREFIX) or
        code[size_store_off + 15] != 0) return null;
    const slot = std.mem.readInt(i32, code[4..8], .little);
    if (std.mem.readInt(i32, code[34..38], .little) != slot or
        std.mem.readInt(i32, code[size_store_off + 4 ..][0..4], .little) != @as(i64, slot) + 8 or
        std.mem.readInt(u32, code[size_store_off + 8 ..][0..4], .little) != old_length or
        code[size_store_off + 14] != old_length) return null;

    return .{
        .argument = start + 10,
        .finalization = .{ .size = start + size_store_off + 8, .terminator = start + size_store_off + 14 },
        .suffix_len = suffix_len,
    };
}

const HEAP_OBJECT_SETUP =
    "\x48\x89\xc5" ++ // mov rbp, rax
    "\x48\x8d\x40\x10"; // lea rax, [rax+0x10]
const STORE_HEAP_OBJECT_POINTER = "\x48\x89\x45\x00";
const INIT_EMPTY_HEAP_OBJECT =
    "\x48\xc7\x45\x08\x00\x00\x00\x00" ++ // mov QWORD PTR [rbp+0x8], 0x0
    "\xc6\x45\x10\x00"; // mov BYTE PTR [rbp+0x10], 0x0
const LOAD_HEAP_OBJECT_POINTER = "\x48\x8b\x45\x00";

/// Matches straight-line initialization and finalization of a heap-allocated string object.
pub fn heapMutationLengths(
    executable: []const u8,
    ref: padding.Reference,
    index: *const intersections.Index,
    old_length: usize,
    new_length: usize,
    branches: []const branch_index.DirectBranch,
) !?padding.RelocationLengths {
    if (old_length > 127 or new_length > 127) return null;
    const before_size = HEAP_OBJECT_SETUP.len + encoder.movImm32Prefix(.r8).len + 4 +
        x86.XOR_EDX_EDX.len + STORE_HEAP_OBJECT_POINTER.len;
    if (ref.file_offset < before_size or ref.source < before_size) return null;
    const early_pointer = std.mem.startsWith(u8, executable[ref.file_offset - before_size ..], HEAP_OBJECT_SETUP);
    const later_size = before_size - STORE_HEAP_OBJECT_POINTER.len + x86.XOR_ESI_ESI.len;
    const prefix_size = if (early_pointer) before_size else later_size;
    const start = ref.source - prefix_size;
    const offset = ref.file_offset - prefix_size;
    const raw = executable[offset..];
    if (raw.len < prefix_size) return null;
    const prefix = raw[0..prefix_size];
    const length_load = if (early_pointer) HEAP_OBJECT_SETUP.len else x86.XOR_ESI_ESI.len;
    if (!std.mem.startsWith(u8, prefix[length_load..], encoder.movImm32Prefix(.r8))) return null;
    const argument = length_load + encoder.movImm32Prefix(.r8).len;
    if (std.mem.readInt(u32, prefix[argument..][0..4], .little) != old_length) return null;
    const tail = prefix[argument + 4 ..];
    const expected_tail = if (early_pointer)
        x86.XOR_EDX_EDX ++ STORE_HEAP_OBJECT_POINTER
    else
        x86.XOR_EDX_EDX ++ HEAP_OBJECT_SETUP;
    if ((!early_pointer and !std.mem.startsWith(u8, prefix, x86.XOR_ESI_ESI)) or
        !std.mem.eql(u8, tail, expected_tail)) return null;
    const code = (try elf.codeAt(executable, start)) orelse return null;
    if (code.len < prefix_size or code.ptr != raw.ptr) return null;

    const setup = if (early_pointer) x86.XOR_ESI_ESI else STORE_HEAP_OBJECT_POINTER;
    const setup_start = prefix_size + x86.RIP_LEA_SIZE;
    const call_offset = setup_start + setup.len + encoder.movRegToRm(.rdi, .rbp).len + INIT_EMPTY_HEAP_OBJECT.len +
        x86.MOV_RSP_DISP8_RBP_PREFIX.len + 1;
    const final = call_offset + 5;
    const length = final + LOAD_HEAP_OBJECT_POINTER.len + x86.MOV_QWORD_RBP_PLUS_8_IMM32_PREFIX.len;
    const nul = length + 4 + x86.MOV_BYTE_AT_RAX_DISP8_IMM8_PREFIX.len;
    const end = nul + 2;
    const initialization = encoder.movRegToRm(.rdi, .rbp) ++ INIT_EMPTY_HEAP_OBJECT ++ x86.MOV_RSP_DISP8_RBP_PREFIX;
    if (code.len < end or !std.mem.startsWith(u8, code[prefix_size..], encoder.leaRipPrefix(.rcx)) or
        !std.mem.startsWith(u8, code[setup_start..], setup) or
        !std.mem.startsWith(u8, code[setup_start + setup.len ..], initialization) or
        !std.mem.startsWith(u8, code[final..], LOAD_HEAP_OBJECT_POINTER ++ x86.MOV_QWORD_RBP_PLUS_8_IMM32_PREFIX) or
        !std.mem.startsWith(u8, code[length + 4 ..], x86.MOV_BYTE_AT_RAX_DISP8_IMM8_PREFIX) or
        std.mem.readInt(u32, code[length..][0..4], .little) != old_length or code[nul] != old_length or
        code[nul + 1] != 0) return null;
    const call = decoder.decode(code[call_offset..], start + call_offset) catch return null;
    if (call.flow != .call or call.length != 5) return null;
    const mutate_target = call.branch_target orelse return null;
    const consumer = (try elf.codeAt(executable, mutate_target)) orelse return null;
    if (!elf.isMutatePrologue(consumer, mutate_target) or
        branch_index.hasInteriorEntry(branches, start, start + end) or
        index.touchesOtherOwner(start, @intCast(end), ref.target)) return null;
    return .{
        .argument = offset + argument,
        .finalization = .{ .size = offset + length, .terminator = offset + nul },
    };
}

// libstdc++ C-string consumers and the GCC C-string constructor.
const append_prefix =
    x86.ENDBR64 ++ // endbr64
    "\x41\x55" ++ // push r13
    "\x49\x89\xf5" ++ // mov r13, rsi
    "\x41\x54" ++ // push r12
    "\x49\x89\xfc" ++ // mov r12, rdi
    "\x48\x89\xf7" ++ // mov rdi, rsi
    "\x53" ++ // push rbx
    x86.CALL_REL32_PREFIX; // call rel32
const append_after_strlen =
    "\x49\x8b\x74\x24\x08" ++ // mov rsi, QWORD PTR [r12+0x8]
    "\x49\x89\xc0" ++ // mov r8, rax
    "\x48\xb8\xff\xff\xff\xff\xff\xff\xff\x7f" ++ // movabs rax, 0x7fffffffffffffff
    "\x48\x29\xf0" ++ // sub rax, rsi
    "\x4c\x39\xc0"; // cmp rax, r8

/// Resolved GOT/PLT import addresses for C string and libstdc++ functions in an ELF64 image.
pub const CStringImports = struct {
    strlen: ?u64 = null,
    ostream_insert: ?u64 = null,
    checked_append: ?u64 = null,
    memcpy: ?u64 = null,
    memmove: ?u64 = null,
    allocate: ?u64 = null,
    delete_sized: ?u64 = null,
    counted_ostream_insert: ?u64 = null,
    lua_getfield: ?u64 = null,
    lua_setfield: ?u64 = null,
    lua_getglobal: ?u64 = null,
    lua_setglobal: ?u64 = null,
    strcmp: ?u64 = null,
    memcmp: ?u64 = null,
    errorlog_string: ?u64 = null,
    throw_length_error: ?u64 = null,
};

/// Resolves the C-string consumers used by the executable's PLT.
pub fn findCStringImports(executable: []const u8) !CStringImports {
    return .{
        .memcpy = try elf.findImportSlot(executable, "memcpy"),
        .memmove = try elf.findImportSlot(executable, "memmove"),
        .allocate = try elf.findImportSlot(executable, "_Znwm"),
        .delete_sized = try elf.findImportSlot(executable, "_ZdlPvm"),
        .strlen = try elf.findImportSlot(executable, "strlen"),
        .checked_append = try elf.findImportSlot(executable, "__strcat_chk"),
        .counted_ostream_insert = try elf.findImportSlot(
            executable,
            "_ZSt16__ostream_insertIcSt11char_traitsIcEERSt13basic_ostreamIT_T0_ES6_PKS3_l",
        ),
        .ostream_insert = try elf.findImportSlot(executable, "_ZStlsISt11char_traitsIcEERSt13basic_ostreamIcT_ES5_PKc"),
        .lua_getfield = try elf.findImportSlot(executable, "lua_getfield"),
        .lua_setfield = try elf.findImportSlot(executable, "lua_setfield"),
        .lua_getglobal = try elf.findImportSlot(executable, "lua_getglobal"),
        .lua_setglobal = try elf.findImportSlot(executable, "lua_setglobal"),
        .strcmp = try elf.findImportSlot(executable, "strcmp"),
        .memcmp = try elf.findImportSlot(executable, "memcmp"),
        .errorlog_string = try elf.findImportSlot(executable, "_Z15errorlog_stringPKc"),
        .throw_length_error = try elf.findImportSlot(executable, "_ZSt20__throw_length_errorPKc"),
    };
}

const MOV_EDX_IMM32_SIZE = 1 + @sizeOf(u32);
const STREAM_TEXT_AND_LENGTH_REGISTERS: u16 = Gpr.maskOf(&.{ .rsi, .rdx });

const CountedConsumer = union(enum) {
    ostream: u64,
    append: struct { memcpy: u64, allocate: ?u64 },
};

/// Finds a byte count that reaches the imported stream writer with the literal in RSI.
pub fn ostreamLengthOperand(
    bytes: []const u8,
    ref: padding.Reference,
    old_length: usize,
    slot: u64,
    branches: []const branch_index.DirectBranch,
) !?padding.Edit {
    return countedLengthOperand(
        bytes,
        ref,
        old_length,
        .{ .ostream = slot },
        branches,
    );
}

/// Finds a byte count that reaches the explicit-length append with the literal in RSI.
pub fn countedAppendLengthOperand(
    bytes: []const u8,
    ref: padding.Reference,
    old_length: usize,
    memcpy_slot: u64,
    allocate_slot: ?u64,
    branches: []const branch_index.DirectBranch,
) !?padding.Edit {
    return countedLengthOperand(
        bytes,
        ref,
        old_length,
        .{ .append = .{
            .memcpy = memcpy_slot,
            .allocate = allocate_slot,
        } },
        branches,
    );
}

/// Checks the pointer and byte count along a guarded, straight-line argument setup.
fn countedLengthOperand(
    bytes: []const u8,
    ref: padding.Reference,
    old_length: usize,
    consumer: CountedConsumer,
    branches: []const branch_index.DirectBranch,
) !?padding.Edit {
    var code = bytes[ref.file_offset..][0..ref.code_remaining];
    if (!std.mem.startsWith(u8, code, encoder.leaRipPrefix(.rsi))) return null;

    var start = ref.source;
    var length: ?padding.Edit = null;
    if (ref.preceding_edx_distance >= MOV_EDX_IMM32_SIZE and ref.file_offset >= ref.preceding_edx_distance and
        ref.source >= ref.preceding_edx_distance)
    {
        const back: usize = ref.preceding_edx_distance;
        const off = ref.file_offset - back;
        const addr = ref.source - back;
        if (try elf.codeAt(bytes, addr)) |window| {
            if (window.len >= back and window.ptr == bytes[off..].ptr and
                matchesStreamLength(window[0..MOV_EDX_IMM32_SIZE], old_length) and
                reachesCountedLeaWithoutClobber(window[MOV_EDX_IMM32_SIZE..back], addr + MOV_EDX_IMM32_SIZE))
            {
                start = addr;
                length = .{ .file_offset = off + 1, .address = addr + 1 };
            }
        }
    } else if (ref.previous_instruction_length == MOV_EDX_IMM32_SIZE and ref.file_offset >= MOV_EDX_IMM32_SIZE and
        ref.source >= MOV_EDX_IMM32_SIZE)
    {
        const previous = ref.file_offset - MOV_EDX_IMM32_SIZE;
        if (matchesStreamLength(bytes[previous..ref.file_offset], old_length)) {
            start -= MOV_EDX_IMM32_SIZE;
            length = .{ .file_offset = previous + 1, .address = start + 1 };
        }
    }

    var pc = ref.source + x86.RIP_LEA_SIZE;
    const file_base = ref.file_offset + x86.RIP_LEA_SIZE;
    code = code[x86.RIP_LEA_SIZE..];
    var offset: usize = 0;
    var hops: usize = 0;
    var first_block_end: ?u64 = null;
    for (0..16) |_| {
        if (offset >= code.len) return null;
        const address = pc + offset;
        const step = decoder.decode(code[offset..], address) catch return null;
        if (step.flow == .call or step.flow == .jump) {
            if (first_block_end == null) first_block_end = address + step.length;
            const operand = length orelse return null;
            const target = step.branch_target orelse return null;
            const matched = switch (consumer) {
                .ostream => |slot| try elf.isImportThunk(bytes, target, slot),
                .append => |slots| (try isCountedAppend(bytes, target, slots.memcpy)) or
                    (try isFragmentAppend(bytes, target, slots.memcpy, slots.allocate)),
            };
            if (matched) {
                if (branch_index.hasInteriorEntry(branches, start, first_block_end.?)) return null;
                return operand;
            }
            if (step.flow != .jump or hops >= 2 or target == address) return null;
            code = (try elf.codeAt(bytes, target)) orelse return null;
            pc = target;
            offset = 0;
            hops += 1;
            continue;
        }
        if (step.flow != .next) return null;
        if (length == null and hops == 0 and step.length == MOV_EDX_IMM32_SIZE and
            matchesStreamLength(code[offset..][0..step.length], old_length))
        {
            length = .{ .file_offset = file_base + offset + 1, .address = address + 1 };
        } else if (step.effects.registers_accessed & STREAM_TEXT_AND_LENGTH_REGISTERS != 0) return null;
        offset += step.length;
    }
    return null;
}

fn reachesCountedLeaWithoutClobber(between: []const u8, start_address: u64) bool {
    var cursor: usize = 0;
    while (cursor < between.len) {
        const step = decoder.decode(between[cursor..], start_address + cursor) catch return false;
        if (step.flow != .next) return false;
        if (step.effects.registers_accessed & STREAM_TEXT_AND_LENGTH_REGISTERS != 0) return false;
        cursor += step.length;
    }
    return cursor == between.len;
}

const counted_append_setup =
    x86.ENDBR64 ++ // endbr64
    "\x41\x54" ++ // push r12
    "\x49\x89\xfc" ++ // mov r12, rdi
    "\x53" ++ // push rbx
    "\x49\x8d\x44\x24\x10" ++ // lea rax, [r12+0x10]
    "\x48\x83\xec\x08" ++ // sub rsp, 0x8
    "\x4c\x8b\x4f\x08" ++ // mov r9, QWORD PTR [rdi+0x8]
    "\x48\x8b\x3f" ++ // mov rdi, QWORD PTR [rdi]
    "\x49\x8d\x1c\x11" ++ // lea rbx, [r9+rdx*1]
    "\x48\x39\xc7" ++ // cmp rdi, rax
    "\x74"; // je rel8
const counted_append_capacity =
    "\x49\x8b\x44\x24\x10" ++ // mov rax, QWORD PTR [r12+0x10]
    "\x48\x39\xc3" ++ // cmp rbx, rax
    "\x77"; // ja rel8
const counted_append_copy =
    x86.TEST_RDX_RDX ++ // test rdx, rdx
    "\x74\x12" ++ // je rel8 +0x12
    "\x4c\x01\xcf" ++ // add rdi, r9
    "\x48\x83\xfa\x01" ++ // cmp rdx, 0x1
    "\x74\x55"; // je rel8 +0x55
const counted_append_finish =
    "\x49\x8b\x3c\x24" ++ // mov rdi, QWORD PTR [r12]
    "\x49\x89\x5c\x24\x08" ++ // mov QWORD PTR [r12+0x8], rbx
    "\x4c\x89\xe0" ++ // mov rax, r12
    "\xc6\x04\x1f\x00" ++ // mov BYTE PTR [rdi+rbx*1], 0x0
    "\x48\x83\xc4\x08" ++ // add rsp, 0x8
    "\x5b" ++ // pop rbx
    "\x41\x5c" ++ // pop r12
    "\xc3"; // ret
const counted_append_growth =
    "\x49\x89\xd0" ++ // mov r8, rdx
    "\x48\x89\xf1" ++ // mov rcx, rsi
    "\x4c\x89\xe7" ++ // mov rdi, r12
    x86.XOR_EDX_EDX ++ // xor edx, edx
    "\x4c\x89\xce"; // mov rsi, r9
const counted_append_growth_finish = "\x49\x8b\x3c\x24";

/// Verifies _M_append's byte copy and growth calls, and common NUL finalization.
fn isCountedAppend(bytes: []const u8, address: u64, memcpy_slot: u64) !bool {
    const code = (try elf.codeAt(bytes, address)) orelse return false;
    const capacity = counted_append_setup.len + 1;
    const growth_edge = capacity + counted_append_capacity.len - 1;
    const copy_setup = growth_edge + 2;
    const copy = copy_setup + counted_append_copy.len;
    const finish = copy + 5;
    if (code.len < finish + counted_append_finish.len or
        !std.mem.startsWith(u8, code, counted_append_setup) or
        !std.mem.startsWith(u8, code[capacity..], counted_append_capacity) or
        !std.mem.startsWith(u8, code[copy_setup..], counted_append_copy) or
        !std.mem.startsWith(u8, code[finish..], counted_append_finish)) return false;
    const copy_target = directTarget(code, address, copy, .call) orelse return false;
    if (!try elf.isImportThunk(bytes, copy_target, memcpy_slot)) return false;

    const growth = directTarget(code, address, growth_edge, .conditional) orelse return false;
    const grow_code = (try elf.codeAt(bytes, growth)) orelse return false;
    const grow_finish = counted_append_growth.len + 5;
    if (grow_code.len < grow_finish + counted_append_growth_finish.len or
        !std.mem.startsWith(u8, grow_code, counted_append_growth) or
        !std.mem.startsWith(u8, grow_code[grow_finish..], counted_append_growth_finish) or
        directTarget(grow_code, growth, grow_finish + counted_append_growth_finish.len, .jump) != address +
            finish + counted_append_growth_finish.len) return false;
    const mutate = directTarget(grow_code, growth, counted_append_growth.len, .call) orelse return false;
    return elf.isMutatePrologue((try elf.codeAt(bytes, mutate)) orelse return false, mutate);
}

const fragment_append_setup =
    "\x41\x57" ++ // push r15
    "\x49\x89\xf0" ++ // mov r8, rsi
    "\x41\x56" ++ // push r14
    "\x4c\x8d\x77\x10" ++ // lea r14, [rdi+0x10]
    "\x41\x55" ++ // push r13
    "\x41\x54" ++ // push r12
    "\x49\x89\xd4" ++ // mov r12, rdx
    "\x55" ++ // push rbp
    "\x53" ++ // push rbx
    "\x48\x89\xfb" ++ // mov rbx, rdi
    "\x48\x83\xec\x18" ++ // sub rsp, 0x18
    "\x4c\x8b\x6f\x08" ++ // mov r13, QWORD PTR [rdi+0x8]
    "\x48\x8b\x2f" ++ // mov rbp, QWORD PTR [rdi]
    "\x4d\x8d\x7c\x15\x00" ++ // lea r15, [r13+rdx*1+0x0]
    "\x4c\x39\xf5" ++ // cmp rbp, r14
    "\x74"; // je rel8
const fragment_append_capacity =
    "\x48\x8b\x47\x10" ++ // mov rax, QWORD PTR [rdi+0x10]
    "\x49\x39\xc7" ++ // cmp r15, rax
    "\x77"; // ja rel8
const fragment_append_copy_setup =
    "\x4d\x85\xe4" ++ // test r12, r12
    "\x74\x1d" ++ // je rel8 +0x1d
    "\x4a\x8d\x7c\x2d\x00" ++ // lea rdi, [rbp+r13*1+0x0]
    "\x49\x83\xfc\x01" ++ // cmp r12, 0x1
    x86.JE_REL32_PREFIX; // je rel32
const fragment_append_copy_arguments =
    "\x4c\x89\xe2" ++ // mov rdx, r12
    "\x4c\x89\xc6"; // mov rsi, r8
const fragment_append_finish =
    "\x48\x8b\x2b" ++ // mov rbp, QWORD PTR [rbx]
    "\x4c\x89\x7b\x08" ++ // mov QWORD PTR [rbx+0x8], r15
    "\x42\xc6\x44\x3d\x00\x00"; // mov BYTE PTR [rbp+r15*1+0x0], 0x0
const fragment_growth_setup =
    "\x4d\x85\xff" ++ // test r15, r15
    "\x0f\x88"; // js rel32
const fragment_capacity_double =
    "\x48\x01\xc0" ++ // add rax, rax
    x86.MOV_AT_RSP_RAX ++ // mov QWORD PTR [rsp], rax
    "\x49\x39\xc7" ++ // cmp r15, rax
    "\x0f\x82"; // jb rel32
const fragment_capacity_allocate =
    "\x4c\x89\x3c\x24" ++ // mov QWORD PTR [rsp], r15
    "\x48\x8b\x3c\x24" ++ // mov rdi, QWORD PTR [rsp]
    "\x48\x83\xc7\x01" ++ // add rdi, 0x1
    "\x0f\x88"; // js rel32
const fragment_save_source = "\x4c\x89\x44\x24\x08";
const fragment_growth_copy =
    "\x4d\x85\xc0" ++ // test r8, r8
    "\x74\x1b" ++ // je rel8 +0x1b
    "\x4d\x85\xe4" ++ // test r12, r12
    "\x74\x16" ++ // je rel8 +0x16
    "\x4a\x8d\x7c\x2d\x00" ++ // lea rdi, [rbp+r13*1+0x0]
    "\x49\x83\xfc\x01" ++ // cmp r12, 0x1
    "\x74\x67" ++ // je rel8 +0x67
    "\x4c\x89\xe2" ++ // mov rdx, r12
    "\x4c\x89\xc6"; // mov rsi, r8

/// Verifies the game-specific explicit-length append, including the copy after growth.
fn isFragmentAppend(bytes: []const u8, address: u64, memcpy_slot: u64, allocate_slot: ?u64) !bool {
    const allocation = allocate_slot orelse return false;
    const code = (try elf.codeAt(bytes, address)) orelse return false;
    const capacity = fragment_append_setup.len + 1;
    const growth_edge = capacity + fragment_append_capacity.len - 1;
    const copy_setup = growth_edge + 2;
    const copy_arguments = copy_setup + fragment_append_copy_setup.len + @sizeOf(i32);
    const copy = copy_arguments + fragment_append_copy_arguments.len;
    const finish = copy + 5;
    if (code.len < finish + fragment_append_finish.len or
        !std.mem.startsWith(u8, code, fragment_append_setup) or
        !std.mem.startsWith(u8, code[capacity..], fragment_append_capacity) or
        !std.mem.startsWith(u8, code[copy_setup..], fragment_append_copy_setup) or
        !std.mem.startsWith(u8, code[copy_arguments..], fragment_append_copy_arguments) or
        !std.mem.startsWith(u8, code[finish..], fragment_append_finish)) return false;
    if (!try elf.isImportThunk(bytes, directTarget(code, address, copy, .call) orelse
        return false, memcpy_slot)) return false;

    const grow = directTarget(code, address, growth_edge, .conditional) orelse return false;
    const growth = (try elf.codeAt(bytes, grow)) orelse return false;
    const double = fragment_growth_setup.len + @sizeOf(i32);
    const allocate = double + fragment_capacity_double.len + @sizeOf(i32);
    const save = allocate + fragment_capacity_allocate.len + @sizeOf(i32);
    const allocation_call = save + fragment_save_source.len;
    if (growth.len < allocation_call + 5 or
        !std.mem.startsWith(u8, growth, fragment_growth_setup) or
        !std.mem.startsWith(u8, growth[double..], fragment_capacity_double) or
        !std.mem.startsWith(u8, growth[allocate..], fragment_capacity_allocate) or
        !std.mem.startsWith(u8, growth[save..], fragment_save_source)) return false;
    if (!try elf.isImportThunk(bytes, directTarget(growth, grow, allocation_call, .call) orelse
        return false, allocation)) return false;
    const search_start = allocation_call + 5;
    const search_end = @min(growth.len, search_start + 96);
    const tail = std.mem.indexOf(u8, growth[search_start..search_end], fragment_growth_copy) orelse return false;
    const tail_call = search_start + tail + fragment_growth_copy.len;
    return elf.isImportThunk(bytes, directTarget(growth, grow, tail_call, .call) orelse return false, memcpy_slot);
}

/// Matches a zero-extending load of the original byte count into RDX.
fn matchesStreamLength(code: []const u8, old_length: usize) bool {
    return code[0] == x86.MOV_EDX_IMM32_OPCODE and std.mem.readInt(u32, code[1..5], .little) == old_length;
}

const compact_append_prefix =
    "\x41\x54" ++ // push r12
    "\x49\x89\xf4" ++ // mov r12, rsi
    "\x55" ++ // push rbp
    "\x53" ++ // push rbx
    "\x48\x89\xfb" ++ // mov rbx, rdi
    "\x48\x89\xf7"; // mov rdi, rsi
const compact_append_suffix =
    "\x48\x8b\x73\x08" ++ // mov rsi, QWORD PTR [rbx+0x8]
    "\x49\x89\xc0" ++ // mov r8, rax
    "\x48\xb8\xff\xff\xff\xff\xff\xff\xff\x7f" ++ // movabs rax, 0x7fffffffffffffff
    "\x48\x29\xf0" ++ // sub rax, rsi
    "\x49\x39\xc0" ++ // cmp r8, rax
    x86.JA_REL32_PREFIX; // ja rel32
const wide_append_prefix =
    "\x41\x57" ++ // push r15
    "\x41\x56" ++ // push r14
    "\x49\x89\xf6" ++ // mov r14, rsi
    "\x41\x55" ++ // push r13
    "\x41\x54" ++ // push r12
    "\x55" ++ // push rbp
    "\x53" ++ // push rbx
    "\x48\x89\xfb" ++ // mov rbx, rdi
    "\x48\x89\xf7" ++ // mov rdi, rsi
    "\x48\x83\xec\x18"; // sub rsp, 0x18
const wide_append_suffix =
    "\x48\x8b\x53\x08" ++ // mov rdx, QWORD PTR [rbx+0x8]
    "\x49\x89\xc4" ++ // mov r12, rax
    "\x48\xb8\xff\xff\xff\xff\xff\xff\xff\x7f" ++ // movabs rax, 0x7fffffffffffffff
    "\x48\x29\xd0" ++ // sub rax, rdx
    "\x49\x39\xc4" ++ // cmp r12, rax
    x86.JA_REL32_PREFIX; // ja rel32
// Preserves the prefix in R14 and combines its measured length with the suffix length.
const concat_prefix =
    "\x41\x57" ++ // push r15
    "\x41\x56" ++ // push r14
    "\x49\x89\xf6" ++ // mov r14, rsi
    "\x41\x55" ++ // push r13
    "\x41\x54" ++ // push r12
    "\x49\x89\xfc" ++ // mov r12, rdi
    "\x48\x89\xf7" ++ // mov rdi, rsi
    "\x55" ++ // push rbp
    "\x49\x8d\x6c\x24\x10" ++ // lea rbp, [r12+0x10]
    "\x53" ++ // push rbx
    "\x48\x89\xd3" ++ // mov rbx, rdx
    "\x48\x83\xec\x18"; // sub rsp, 0x18
const concat_after_strlen =
    "\x41\xc6\x44\x24\x10\x00" ++ // mov BYTE PTR [r12+0x10], 0x0
    "\x49\xc7\x44\x24\x08\x00\x00\x00\x00" ++ // mov QWORD PTR [r12+0x8], 0x0
    "\x4c\x8b\x7b\x08" ++ // mov r15, QWORD PTR [rbx+0x8]
    "\x49\x89\xc5" ++ // mov r13, rax
    "\x49\x89\x2c\x24" ++ // mov QWORD PTR [r12], rbp
    "\x49\x01\xc7" ++ // add r15, rax
    "\x49\x83\xff\x0f" ++ // cmp r15, 0xf
    x86.JA_REL32_PREFIX; // ja rel32

// Moves the RHS pointer from RDX to RDI for strlen and preserves it in R13.
const concat_rhs_prefix =
    "\x41\x56" ++ // push r14
    "\x41\x55" ++ // push r13
    "\x49\x89\xd5" ++ // mov r13, rdx
    "\x41\x54" ++ // push r12
    "\x49\x89\xfc" ++ // mov r12, rdi
    "\x48\x89\xd7" ++ // mov rdi, rdx
    "\x55" ++ // push rbp
    "\x53" ++ // push rbx
    "\x48\x89\xf3"; // mov rbx, rsi

const CStringMeasurePattern = struct {
    before_call: []const u8,
    after_call: []const u8,
    from_rdx: bool,
};

/// Checks that a known string routine measures the literal with imported strlen.
fn measuresCString(
    executable: []const u8,
    address: u64,
    body: []const u8,
    imports: CStringImports,
    from_rdx: bool,
) !bool {
    const slot = imports.strlen orelse return false;
    const patterns = [_]CStringMeasurePattern{
        .{
            .before_call = append_prefix[x86.ENDBR64.len .. append_prefix.len - x86.CALL_REL32_PREFIX.len],
            .after_call = append_after_strlen,
            .from_rdx = false,
        },
        .{ .before_call = compact_append_prefix, .after_call = compact_append_suffix, .from_rdx = false },
        .{ .before_call = wide_append_prefix, .after_call = wide_append_suffix, .from_rdx = false },
        .{ .before_call = concat_prefix, .after_call = concat_after_strlen, .from_rdx = false },
        .{ .before_call = concat_rhs_prefix, .after_call = compact_append_suffix, .from_rdx = true },
    };
    const endbr = x86.ENDBR64;
    const start: usize = if (std.mem.startsWith(u8, body, endbr)) endbr.len else 0;
    inline for (patterns) |pattern| {
        const call_offset = start + pattern.before_call.len;
        if (from_rdx == pattern.from_rdx and std.mem.startsWith(u8, body[start..], pattern.before_call) and
            body.len >= call_offset + 5 and
            std.mem.startsWith(u8, body[call_offset + 5 ..], pattern.after_call))
        {
            const call = decoder.decode(body[call_offset..], address + call_offset) catch return false;
            if (call.flow != .call or call.length != 5) return false;
            return elf.isImportThunk(executable, call.branch_target orelse return false, slot);
        }
    }
    return measuresCStringStructurally(
        executable,
        address,
        body,
        imports,
        from_rdx,
    );
}

const StrlenPrologue = struct {
    post_offset: usize,
    input_mask: u16,
};

/// Decodes a prologue up to `call strlen@plt` and returns the post-call offset and saved input mask.
fn matchStrlenPrologue(
    executable: []const u8,
    address: u64,
    body: []const u8,
    slot: u64,
    from_rdx: bool,
) !?StrlenPrologue {
    const input_mask: u16 = if (from_rdx) Gpr.rdx.mask() else Gpr.rsi.mask();
    var rdi_holds_input = false;
    var tested_input_null = false;
    var saved_input_mask = input_mask;
    var offset: usize = 0;
    for (0..16) |_| {
        if (offset >= body.len) return null;
        const step = decoder.decode(body[offset..], address + offset) catch return null;
        const bytes = body[offset..][0..step.length];
        if (step.flow == .call) {
            if (!rdi_holds_input or step.length != 5) return null;
            const target = step.branch_target orelse return null;
            if (!try elf.isImportThunk(executable, target, slot)) return null;
            const callee_saved_input = saved_input_mask & CALLEE_SAVED_GPRS;
            if (callee_saved_input == 0) return null;
            return .{ .post_offset = offset + step.length, .input_mask = callee_saved_input };
        }
        if (step.flow == .conditional) {
            const is_je = bytes[0] == x86.JE_REL8_OPCODE or std.mem.startsWith(u8, bytes, x86.JE_REL32_PREFIX);
            if (!tested_input_null or !is_je or
                step.effects.registers_written & (Gpr.rdi.mask() | input_mask) != 0)
                return null;
            tested_input_null = false;
            offset += step.length;
            continue;
        }
        if (step.flow != .next) return null;
        const is_null_test = if (from_rdx)
            std.mem.eql(u8, bytes, x86.TEST_RDX_RDX) or std.mem.eql(u8, bytes, x86.TEST_EDX_EDX)
        else
            std.mem.eql(u8, bytes, x86.TEST_RSI_RSI) or std.mem.eql(u8, bytes, x86.TEST_ESI_ESI);
        tested_input_null = is_null_test;
        saved_input_mask = updateTrackedRegisterMask(saved_input_mask, step.effects);
        rdi_holds_input = (saved_input_mask & Gpr.rdi.mask()) != 0;
        if (step.effects.registers_written & input_mask != 0 and !rdi_holds_input) {
            return null;
        }
        offset += step.length;
    }
    return null;
}

/// Checks whether a routine forwards the literal pointer to `strlen` and uses the measured length for a `std::string`.
fn measuresCStringStructurally(
    executable: []const u8,
    address: u64,
    body: []const u8,
    imports: CStringImports,
    from_rdx: bool,
) !bool {
    const slot = imports.strlen orelse return false;
    if (std.mem.startsWith(u8, body, orders_append_setup)) return false;
    const prologue = (try matchStrlenPrologue(
        executable,
        address,
        body,
        slot,
        from_rdx,
    )) orelse return false;
    return verifiesMeasuredStdString(
        executable,
        body[prologue.post_offset..],
        address + prologue.post_offset,
        imports,
        prologue.input_mask,
    );
}

/// Verifies `std::string::assign(const char*)` by checking `strlen`, SSO/capacity growth, and inline `memcpy`.
fn isCStringAssign(
    executable: []const u8,
    address: u64,
    body: []const u8,
    imports: CStringImports,
) !bool {
    const strlen_slot = imports.strlen orelse return false;
    const memcpy_slot = imports.memcpy orelse return false;
    const prologue = (try matchStrlenPrologue(
        executable,
        address,
        body,
        strlen_slot,
        false,
    )) orelse return false;
    const code = body[prologue.post_offset..];
    const pc = address + prologue.post_offset;
    var len_mask: u16 = Gpr.rax.mask();
    var input_mask: u16 = prologue.input_mask;
    var saw_sso_lea = false;
    var saw_grow_check = false;
    var saw_input_cmp = false;
    var saw_len_cmp = false;
    var offset: usize = 0;

    for (0..24) |_| {
        if (offset >= code.len) return false;
        const step = decoder.decode(code[offset..], pc + offset) catch return false;
        len_mask = updateTrackedRegisterMask(len_mask, step.effects);
        input_mask = updateTrackedRegisterMask(input_mask, step.effects);
        if (step.effects.base_address) |base| {
            if (base.displacement == 0x10) saw_sso_lea = true;
        }
        switch (step.flow) {
            .next => {
                saw_input_cmp = step.effects.registers_written == 0 and
                    !step.effects.writes_memory and
                    (step.effects.registers_read & input_mask) != 0 and
                    (step.effects.registers_read & ~input_mask) != 0;
                saw_len_cmp = (step.effects.registers_read & len_mask) != 0;
                offset += step.length;
            },
            .conditional => {
                const target = step.branch_target orelse return false;
                const bytes = code[offset..][0..step.length];
                const is_je = bytes[0] == x86.JE_REL8_OPCODE or std.mem.startsWith(u8, bytes, x86.JE_REL32_PREFIX);
                const is_jbe_or_jb = bytes[0] == 0x76 or
                    bytes[0] == 0x72 or
                    std.mem.startsWith(u8, bytes, x86.JBE_REL32_PREFIX) or
                    std.mem.startsWith(u8, bytes, "\x0f\x82");
                if (saw_sso_lea and !saw_grow_check and is_je) {
                    const sso_code = (try elf.codeAt(executable, target)) orelse return false;
                    if (!verifiesAssignSsoBranch(target, sso_code, pc + offset + step.length)) return false;
                    offset += step.length;
                    continue;
                }
                if (saw_sso_lea and !saw_grow_check) {
                    const grow_code = (try elf.codeAt(executable, target)) orelse return false;
                    if (!try verifiesAssignGrow(
                        executable,
                        target,
                        grow_code,
                        len_mask,
                        input_mask,
                    )) return false;
                    saw_grow_check = true;
                    offset += step.length;
                    continue;
                }
                if (saw_grow_check and saw_input_cmp and is_jbe_or_jb) {
                    // Unreachable `.rodata` self-overlap branch (`cmp ptr, input; jbe/jb overlap`).
                    offset += step.length;
                    continue;
                }
                if (saw_grow_check and saw_len_cmp and is_je) {
                    const tail_code = (try elf.codeAt(executable, target)) orelse return false;
                    if (!try verifiesAssignTailReturn(executable, target, tail_code)) return false;
                    offset += step.length;
                    continue;
                }
                return false;
            },
            .call => {
                if (!saw_grow_check) return false;
                const target = step.branch_target orelse return false;
                if (!try elf.isImportThunk(executable, target, memcpy_slot)) return false;
                return (len_mask & Gpr.rdx.mask()) != 0 and (input_mask & Gpr.rsi.mask()) != 0;
            },
            else => return false,
        }
    }
    return false;
}

/// Verifies that the SSO capacity block loads `0xf` and jumps back to the capacity compare.
fn verifiesAssignSsoBranch(address: u64, code: []const u8, fallthrough_addr: u64) bool {
    var saw_sso_cap = false;
    var offset: usize = 0;
    for (0..4) |_| {
        if (offset >= code.len) return false;
        const step = decoder.decode(code[offset..], address + offset) catch return false;
        if (step.flow == .jump) {
            const target = step.branch_target orelse return false;
            return saw_sso_cap and target >= fallthrough_addr and target - fallthrough_addr <= 16;
        }
        if (step.flow != .next) return false;
        if (step.immediates[0]) |imm| {
            if (imm.value == 0xf) saw_sso_cap = true;
        }
        offset += step.length;
    }
    return false;
}

/// Verifies that an inline `assign` tail branch returns without an unverified call.
fn verifiesAssignTailReturn(executable: []const u8, entry_addr: u64, entry_code: []const u8) !bool {
    var code = entry_code;
    var addr = entry_addr;
    for (0..2) |_| {
        var offset: usize = 0;
        var jumped = false;
        for (0..16) |_| {
            if (offset >= code.len) return false;
            const step = decoder.decode(code[offset..], addr + offset) catch return false;
            switch (step.flow) {
                .next => offset += step.length,
                .ret => return true,
                .jump => {
                    const target = step.branch_target orelse return false;
                    code = (try elf.codeAt(executable, target)) orelse return false;
                    addr = target;
                    jumped = true;
                    break;
                },
                else => return false,
            }
        }
        if (!jumped) return false;
    }
    return false;
}

/// Verifies that the `assign` growth path calls `_M_mutate` with the measured length in `R8` and input in `RCX`.
fn verifiesAssignGrow(
    executable: []const u8,
    address: u64,
    code: []const u8,
    initial_len_mask: u16,
    initial_input_mask: u16,
) !bool {
    var len_mask = initial_len_mask;
    var input_mask = initial_input_mask;
    var saw_mutate = false;
    var offset: usize = 0;
    for (0..12) |_| {
        if (offset >= code.len) return false;
        const step = decoder.decode(code[offset..], address + offset) catch return false;
        len_mask = updateTrackedRegisterMask(len_mask, step.effects);
        input_mask = updateTrackedRegisterMask(input_mask, step.effects);
        switch (step.flow) {
            .next => {},
            .call => {
                if (saw_mutate) return false;
                const target = step.branch_target orelse return false;
                const body = (try elf.codeAt(executable, target)) orelse return false;
                if (!elf.isMutatePrologue(body, target) or
                    (len_mask & Gpr.r8.mask()) == 0 or
                    (input_mask & Gpr.rcx.mask()) == 0) return false;
                saw_mutate = true;
            },
            .ret => return saw_mutate,
            .jump => {
                if (!saw_mutate) return false;
                const target = step.branch_target orelse return false;
                const tail_code = (try elf.codeAt(executable, target)) orelse return false;
                return verifiesAssignTailReturn(executable, target, tail_code);
            },
            else => return false,
        }
        offset += step.length;
    }
    return false;
}

const CALLEE_SAVED_GPRS: u16 = Gpr.maskOf(&.{ .rbx, .rbp, .r12, .r13, .r14, .r15 });

const MeasuredBlock = struct {
    address: u64,
    code: []const u8,
    measured_mask: u16,
    input_ptr_mask: u16,
    rax_read: bool,
    has_std_string_check: bool,
};

/// Updates a tracked register bitmask across a linear instruction.
fn updateTrackedRegisterMask(mask: u16, effects: decoder.Effects) u16 {
    if (effects.destination_register != 0 and !effects.writes_memory) {
        if (effects.source_register != 0 and
            (registers.registerBit(effects.source_register) & mask != 0) and
            effects.memory_base == 0)
        {
            return mask | registers.registerBit(effects.destination_register);
        }
        if (effects.base_address) |base| {
            if (base.displacement == 0 and (registers.registerBit(base.register) & mask) != 0) {
                return mask | registers.registerBit(effects.destination_register);
            }
        }
    }
    return mask & ~effects.registers_written;
}

const VisitedState = struct {
    address: u64,
    measured_mask: u16,
    input_ptr_mask: u16,
    rax_read: bool,
    has_std_string_check: bool,
};

/// Returns whether the block has already been verified under the exact incoming state.
fn hasVisitedState(visited: []const VisitedState, block: MeasuredBlock) bool {
    for (visited) |entry| {
        if (entry.address == block.address and
            entry.measured_mask == block.measured_mask and
            entry.input_ptr_mask == block.input_ptr_mask and
            entry.rax_read == block.rax_read and
            entry.has_std_string_check == block.has_std_string_check)
            return true;
    }
    return false;
}

/// Verifies all bounded paths after `strlen` so conditional branches and copy counts match `std::string` invariants.
fn verifiesMeasuredStdString(
    executable: []const u8,
    entry_code: []const u8,
    entry_address: u64,
    imports: CStringImports,
    initial_input_ptr_mask: u16,
) !bool {
    const sso_cmp_rax_imm8 = "\x48\x83\xf8\x0f"; // cmp rax, 0xf
    const max_size_bytes = "\xff\xff\xff\xff\xff\xff\xff\x7f"; // 0x7fffffffffffffff
    var queue: [128]MeasuredBlock = undefined;
    var head: usize = 0;
    var tail: usize = 1;
    queue[0] = .{
        .address = entry_address,
        .code = entry_code,
        .measured_mask = Gpr.rax.mask(),
        .input_ptr_mask = initial_input_ptr_mask,
        .rax_read = false,
        .has_std_string_check = false,
    };
    var visited: [64]VisitedState = undefined;
    var visited_len: usize = 0;

    while (head < tail) : (head += 1) {
        const block = queue[head];
        if (hasVisitedState(visited[0..visited_len], block)) continue;
        if (visited_len >= visited.len) return false;
        visited[visited_len] = .{
            .address = block.address,
            .measured_mask = block.measured_mask,
            .input_ptr_mask = block.input_ptr_mask,
            .rax_read = block.rax_read,
            .has_std_string_check = block.has_std_string_check,
        };
        visited_len += 1;

        var rax_read = block.rax_read;
        var has_std_string_check = block.has_std_string_check;
        var measured_mask = block.measured_mask;
        var input_ptr_mask = block.input_ptr_mask;
        var offset: usize = 0;
        var ended = false;
        for (0..32) |_| {
            if (offset >= block.code.len) return false;
            const step = decoder.decode(block.code[offset..], block.address + offset) catch return false;
            const bytes = block.code[offset..][0..step.length];
            if (!rax_read) {
                if (step.effects.registers_read & Gpr.rax.mask() != 0) {
                    rax_read = true;
                } else if (step.effects.registers_written & Gpr.rax.mask() != 0) {
                    return false;
                }
            }
            measured_mask = updateTrackedRegisterMask(measured_mask, step.effects);
            input_ptr_mask = updateTrackedRegisterMask(input_ptr_mask, step.effects);
            const is_sso_address = if (step.effects.base_address) |base|
                base.displacement == 0x10
            else
                false;
            const is_sso_cmp = std.mem.eql(u8, bytes, sso_cmp_rax_imm8);
            const is_max_size = bytes.len >= max_size_bytes.len and
                std.mem.indexOf(u8, bytes, max_size_bytes) != null;
            if (is_sso_address or is_sso_cmp or is_max_size) has_std_string_check = true;

            switch (step.flow) {
                .next => {},
                .ret => {
                    if (!rax_read or !has_std_string_check) return false;
                    ended = true;
                    break;
                },
                .jump => {
                    const target = step.branch_target orelse return false;
                    const target_code = (try elf.codeAt(executable, target)) orelse return false;
                    if (tail >= queue.len) return false;
                    queue[tail] = .{
                        .address = target,
                        .code = target_code,
                        .measured_mask = measured_mask,
                        .input_ptr_mask = input_ptr_mask,
                        .rax_read = rax_read,
                        .has_std_string_check = has_std_string_check,
                    };
                    tail += 1;
                    ended = true;
                    break;
                },
                .conditional => {
                    const target = step.branch_target orelse return false;
                    const target_code = (try elf.codeAt(executable, target)) orelse return false;
                    if (tail + 2 > queue.len) return false;
                    queue[tail] = .{
                        .address = target,
                        .code = target_code,
                        .measured_mask = measured_mask,
                        .input_ptr_mask = input_ptr_mask,
                        .rax_read = rax_read,
                        .has_std_string_check = has_std_string_check,
                    };
                    queue[tail + 1] = .{
                        .address = block.address + offset + step.length,
                        .code = block.code[offset + step.length ..],
                        .measured_mask = measured_mask,
                        .input_ptr_mask = input_ptr_mask,
                        .rax_read = rax_read,
                        .has_std_string_check = has_std_string_check,
                    };
                    tail += 2;
                    ended = true;
                    break;
                },
                .call => {
                    const target = step.branch_target orelse return false;
                    if (imports.throw_length_error) |throw_slot| {
                        if (try elf.isImportThunk(executable, target, throw_slot)) {
                            if (!rax_read or !has_std_string_check) return false;
                            ended = true;
                            break;
                        }
                    }
                    if (imports.allocate) |alloc_slot| {
                        if (try elf.isImportThunk(executable, target, alloc_slot)) {
                            measured_mask &= CALLEE_SAVED_GPRS;
                            input_ptr_mask &= CALLEE_SAVED_GPRS;
                            offset += step.length;
                            continue;
                        }
                    }
                    if (imports.delete_sized) |del_slot| {
                        if (try elf.isImportThunk(executable, target, del_slot)) {
                            measured_mask &= CALLEE_SAVED_GPRS;
                            input_ptr_mask &= CALLEE_SAVED_GPRS;
                            offset += step.length;
                            continue;
                        }
                    }
                    if (imports.memcpy) |memcpy_slot| {
                        if (try elf.isImportThunk(executable, target, memcpy_slot)) {
                            if ((input_ptr_mask & Gpr.rsi.mask()) != 0 and
                                (measured_mask & Gpr.rdx.mask()) == 0) return false;
                            measured_mask &= CALLEE_SAVED_GPRS;
                            input_ptr_mask &= CALLEE_SAVED_GPRS;
                            offset += step.length;
                            continue;
                        }
                    }
                    if (imports.memmove) |memmove_slot| {
                        if (try elf.isImportThunk(executable, target, memmove_slot)) {
                            if ((input_ptr_mask & Gpr.rsi.mask()) != 0 and
                                (measured_mask & Gpr.rdx.mask()) == 0) return false;
                            measured_mask &= CALLEE_SAVED_GPRS;
                            input_ptr_mask &= CALLEE_SAVED_GPRS;
                            offset += step.length;
                            continue;
                        }
                    }
                    const target_body = (try elf.codeAt(executable, target)) orelse return false;
                    if (elf.isMutatePrologue(target_body, target) or
                        std.mem.startsWith(u8, target_body, padding.ELF_REPLACE_PREFIX))
                    {
                        if ((measured_mask & Gpr.r8.mask()) == 0) return false;
                        measured_mask &= CALLEE_SAVED_GPRS;
                        input_ptr_mask &= CALLEE_SAVED_GPRS;
                        offset += step.length;
                        continue;
                    }
                    return false;
                },
                .stop => return false,
            }
            offset += step.length;
        }
        if (!ended) return false;
    }
    return true;
}

// Constructs a heap-owned string for the widget from a NUL-terminated RSI argument.
const health_allocate_setup =
    "\x41\x57" ++ // push r15
    "\x41\x56" ++ // push r14
    "\x41\x55" ++ // push r13
    "\x49\x89\xf5" ++ // mov r13, rsi
    "\x41\x54" ++ // push r12
    "\x49\x89\xfc" ++ // mov r12, rdi
    "\xbf\x20\x00\x00\x00" ++ // mov edi, 0x20
    "\x55" ++ // push rbp
    "\x53" ++ // push rbx
    "\x48\x83\xec\x18" ++ // sub rsp, 0x18
    "\x64\x48\x8b\x04\x25\x28\x00\x00\x00" ++ // mov rax, QWORD PTR fs:0x28
    "\x48\x89\x44\x24\x08" ++ // mov QWORD PTR [rsp+0x8], rax
    "\x31\xc0"; // xor eax, eax
const health_strlen_setup =
    encoder.movRegToRm(.rdi, .r13) ++ // mov rdi, r13
    "\x4c\x8d\x70\x10" ++ // lea r14, [rax+0x10]
    "\x48\xc7\x40\x08\x00\x00\x00\x00" ++ // mov QWORD PTR [rax+0x8], 0x0
    "\x48\x89\xc3" ++ // mov rbx, rax
    "\x4c\x89\x30" ++ // mov QWORD PTR [rax], r14
    "\xc6\x40\x10\x00" ++ // mov BYTE PTR [rax+0x10], 0x0
    x86.MOV_AT_RSP_RAX; // mov QWORD PTR [rsp], rax
const health_length_check =
    "\x48\x89\xc5" ++ // mov rbp, rax
    "\x48\x83\xf8\x0f" ++ // cmp rax, 0xf
    "\x77"; // ja rel8
const health_finish =
    "\x48\x89\x6b\x08" ++ // mov QWORD PTR [rbx+0x8], rbp
    "\x41\xc6\x07\x00" ++ // mov BYTE PTR [r15], 0x0
    "\x49\x8b\x74\x24\x08" ++ // mov rsi, QWORD PTR [r12+0x8]
    "\x49\x3b\x74\x24\x10"; // cmp rsi, QWORD PTR [r12+0x10]
const health_copy_check =
    "\x48\x83\xf8\x01" ++ // cmp rax, 0x1
    "\x74"; // je rel8
const health_copy_setup =
    "\x48\x89\xc2" ++ // mov rdx, rax
    "\x4c\x89\xee" ++ // mov rsi, r13
    "\x4c\x89\xf7"; // mov rdi, r14
const health_grow_setup =
    "\x49\x89\xc0" ++ // mov r8, rax
    "\x4c\x89\xe9" ++ // mov rcx, r13
    x86.XOR_EDX_EDX ++ // xor edx, edx
    x86.XOR_ESI_ESI ++ // xor esi, esi
    "\x48\x89\xdf"; // mov rdi, rbx
const health_grow_finish =
    "\x4c\x8b\x3b" ++ // mov r15, QWORD PTR [rbx]
    "\x49\x01\xef"; // add r15, rbp
const health_single_byte_copy =
    "\x41\x0f\xb6\x45\x00" ++ // movzx eax, BYTE PTR [r13+0x0]
    "\x88\x43\x10"; // mov BYTE PTR [rbx+0x10], al

/// Reads an expected direct transfer from a bounded instruction window.
fn directTarget(code: []const u8, address: u64, offset: usize, flow: decoder.Flow) ?u64 {
    if (offset >= code.len) return null;
    const step = decoder.decode(code[offset..], address + offset) catch return null;
    return if (step.flow == flow) step.branch_target else null;
}

/// Matches the health description wrapper and verifies both string storage paths.
fn isHealthDescriptionConsumer(bytes: []const u8, address: u64, body: []const u8, imports: CStringImports) !bool {
    const allocate_slot = imports.allocate orelse return false;
    const strlen_slot = imports.strlen orelse return false;
    const memcpy_slot = imports.memcpy orelse return false;
    const allocate = health_allocate_setup.len;
    const strlen_setup = allocate + 5;
    const strlen = strlen_setup + health_strlen_setup.len;
    const length_check = strlen + 5;
    const heap_branch = length_check + health_length_check.len - 1;
    const inline_setup = heap_branch + 2;
    const inline_compare = "\x4d\x8d\x3c\x06\x4d\x39\xf5\x0f\x84";
    const zero_check = inline_setup + inline_compare.len + @sizeOf(i32);
    const zero_length_test = "\x48\x85\xc0\x75";
    const copy_branch = zero_check + zero_length_test.len - 1;
    const finish = copy_branch + 2;
    if (body.len < finish + health_finish.len or
        !std.mem.startsWith(u8, body, health_allocate_setup) or
        !std.mem.startsWith(u8, body[strlen_setup..], health_strlen_setup) or
        !std.mem.startsWith(u8, body[length_check..], health_length_check) or
        !std.mem.startsWith(u8, body[inline_setup..], inline_compare) or
        !std.mem.startsWith(u8, body[zero_check..], zero_length_test) or
        !std.mem.startsWith(u8, body[finish..], health_finish)) return false;

    if (!try elf.isImportThunk(bytes, directTarget(body, address, allocate, .call) orelse
        return false, allocate_slot) or
        !try elf.isImportThunk(bytes, directTarget(body, address, strlen, .call) orelse
            return false, strlen_slot)) return false;
    const heap = directTarget(body, address, heap_branch, .conditional) orelse return false;
    const copy = directTarget(body, address, copy_branch, .conditional) orelse return false;
    const grow_code = (try elf.codeAt(bytes, heap)) orelse return false;
    const copy_code = (try elf.codeAt(bytes, copy)) orelse return false;
    const grow_call = health_grow_setup.len;
    const grow_finish = grow_call + 5;
    const single_branch = health_copy_check.len - 1;
    const copy_setup = single_branch + 2;
    const copy_call = copy_setup + health_copy_setup.len;
    if (grow_code.len < grow_finish + health_grow_finish.len or
        !std.mem.startsWith(u8, grow_code, health_grow_setup) or
        !std.mem.startsWith(u8, grow_code[grow_finish..], health_grow_finish) or
        copy_code.len < copy_call + 5 or !std.mem.startsWith(u8, copy_code, health_copy_check) or
        !std.mem.startsWith(u8, copy_code[copy_setup..], health_copy_setup)) return false;
    const mutate = directTarget(grow_code, heap, grow_call, .call) orelse return false;
    const mutate_code = (try elf.codeAt(bytes, mutate)) orelse return false;
    if (!elf.isMutatePrologue(mutate_code, mutate) or
        !try elf.isImportThunk(bytes, directTarget(copy_code, copy, copy_call, .call) orelse
            return false, memcpy_slot)) return false;
    const single = directTarget(copy_code, copy, single_branch, .conditional) orelse return false;
    const single_code = (try elf.codeAt(bytes, single)) orelse return false;
    return std.mem.startsWith(u8, single_code, health_single_byte_copy) and
        directTarget(single_code, single, health_single_byte_copy.len, .jump) == address + finish and
        directTarget(grow_code, heap, grow_finish + health_grow_finish.len, .jump) == address + finish and
        directTarget(copy_code, copy, copy_call + 5, .jump) == address + finish;
}

// GCC string assignment used for descriptions in the settings interface.
const settings_assign_setup =
    "\x41\x56" ++ // push r14
    "\x41\x55" ++ // push r13
    "\x41\x54" ++ // push r12
    "\x49\x89\xf4" ++ // mov r12, rsi
    "\x55" ++ // push rbp
    "\x53" ++ // push rbx
    "\x48\x89\xfb" ++ // mov rbx, rdi
    "\x48\x89\xf7"; // mov rdi, rsi
const settings_capacity_setup =
    "\x48\x8b\x3b" ++ // mov rdi, QWORD PTR [rbx]
    "\x4c\x8b\x6b\x08" ++ // mov r13, QWORD PTR [rbx+0x8]
    "\x48\x89\xc5" ++ // mov rbp, rax
    "\x48\x8d\x43\x10" ++ // lea rax, [rbx+0x10]
    "\x48\x39\xc7" ++ // cmp rdi, rax
    x86.JE_REL32_PREFIX; // je rel32
const settings_heap_capacity =
    "\x48\x8b\x43\x10" ++ // mov rax, QWORD PTR [rbx+0x10]
    "\x48\x39\xc5" ++ // cmp rbp, rax
    x86.JA_REL32_PREFIX; // ja rel32
const settings_copy_check =
    "\x4c\x39\xe7" ++ // cmp rdi, r12
    "\x76\x31" ++ // jbe rel8 +0x31
    "\x48\x85\xed" ++ // test rbp, rbp
    "\x74\x18" ++ // je rel8 +0x18
    "\x48\x83\xfd\x01" ++ // cmp rbp, 0x1
    x86.JE_REL32_PREFIX; // je rel32
const settings_copy_arguments =
    "\x48\x89\xea" ++ // mov rdx, rbp
    "\x4c\x89\xe6"; // mov rsi, r12
const settings_finish =
    "\x48\x8b\x3b" ++ // mov rdi, QWORD PTR [rbx]
    "\x48\x89\x6b\x08" ++ // mov QWORD PTR [rbx+0x8], rbp
    "\xc6\x04\x2f\x00" ++ // mov BYTE PTR [rdi+rbp*1], 0x0
    "\x5b" ++ // pop rbx
    "\x5d" ++ // pop rbp
    "\x41\x5c" ++ // pop r12
    "\x41\x5d" ++ // pop r13
    "\x41\x5e" ++ // pop r14
    "\xc3"; // ret
const settings_grow_setup =
    "\x49\x89\xe8" ++ // mov r8, rbp
    "\x4c\x89\xe1" ++ // mov rcx, r12
    "\x4c\x89\xea" ++ // mov rdx, r13
    x86.XOR_ESI_ESI ++ // xor esi, esi
    "\x48\x89\xdf"; // mov rdi, rbx
const settings_grow_finish = "\x48\x8b\x3b";

/// Recognizes the settings assignment on both the memcpy and allocation paths.
fn isSettingsAssignment(bytes: []const u8, target: u64, imports: CStringImports) !bool {
    const strlen_slot = imports.strlen orelse return false;
    const memcpy_slot = imports.memcpy orelse return false;
    const code = (try elf.codeAt(bytes, target)) orelse return false;
    const strlen = settings_assign_setup.len;
    const capacity_setup = strlen + 5;
    const heap_capacity = capacity_setup + settings_capacity_setup.len + @sizeOf(i32);
    const growth_branch = heap_capacity + settings_heap_capacity.len - 2;
    const copy_check = heap_capacity + settings_heap_capacity.len + @sizeOf(i32);
    const copy_arguments = copy_check + settings_copy_check.len + @sizeOf(i32);
    const copy = copy_arguments + settings_copy_arguments.len;
    const finish = copy + 5;
    if (code.len < finish + settings_finish.len or
        !std.mem.startsWith(u8, code, settings_assign_setup) or
        !std.mem.startsWith(u8, code[capacity_setup..], settings_capacity_setup) or
        !std.mem.startsWith(u8, code[heap_capacity..], settings_heap_capacity) or
        !std.mem.startsWith(u8, code[copy_check..], settings_copy_check) or
        !std.mem.startsWith(u8, code[copy_arguments..], settings_copy_arguments) or
        !std.mem.startsWith(u8, code[finish..], settings_finish)) return false;
    if (!try elf.isImportThunk(bytes, directTarget(code, target, strlen, .call) orelse return false, strlen_slot) or
        !try elf.isImportThunk(bytes, directTarget(code, target, copy, .call) orelse
            return false, memcpy_slot)) return false;

    const growth = directTarget(code, target, growth_branch, .conditional) orelse return false;
    const grow_code = (try elf.codeAt(bytes, growth)) orelse return false;
    const mutate_call = settings_grow_setup.len;
    const grow_finish = mutate_call + 5;
    if (grow_code.len < grow_finish + settings_grow_finish.len or
        !std.mem.startsWith(u8, grow_code, settings_grow_setup) or
        !std.mem.startsWith(u8, grow_code[grow_finish..], settings_grow_finish)) return false;
    const mutate = directTarget(grow_code, growth, mutate_call, .call) orelse return false;
    const mutate_code = (try elf.codeAt(bytes, mutate)) orelse return false;
    return elf.isMutatePrologue(mutate_code, mutate) and
        directTarget(grow_code, growth, grow_finish + settings_grow_finish.len, .jump) == target +
            finish + settings_grow_finish.len;
}

/// Follows the longer straight-line setup for settings descriptions while preserving RSI.
pub fn usesSettingsAssignment(
    bytes: []const u8,
    ref: padding.Reference,
    imports: CStringImports,
    branches: []const branch_index.DirectBranch,
) !bool {
    if (imports.strlen == null or imports.memcpy == null) return false;
    const code = bytes[ref.file_offset..][0..ref.code_remaining];
    if (!std.mem.startsWith(u8, code, encoder.leaRipPrefix(.rsi))) return false;

    var offset: usize = x86.RIP_LEA_SIZE;
    for (0..40) |_| {
        if (offset >= code.len) return false;
        const address = ref.source + offset;
        const step = decoder.decode(code[offset..], address) catch return false;
        if (step.flow == .call) {
            const target = step.branch_target orelse return false;
            return !branch_index.hasInteriorEntry(branches, ref.source, address + step.length) and
                try isSettingsAssignment(bytes, target, imports);
        }
        if (step.flow != .next or step.effects.registers_accessed & Gpr.rsi.mask() != 0) return false;
        offset += step.length;
    }
    return false;
}

// Appends measured text to the string used by order hints.
const orders_append_setup =
    "\x41\x57" ++ // push r15
    "\x41\x56" ++ // push r14
    "\x41\x55" ++ // push r13
    "\x49\x89\xf5" ++ // mov r13, rsi
    "\x41\x54" ++ // push r12
    "\x55" ++ // push rbp
    "\x53" ++ // push rbx
    "\x48\x89\xfb" ++ // mov rbx, rdi
    "\x48\x89\xf7" ++ // mov rdi, rsi
    "\x48\x83\xec\x18"; // sub rsp, 0x18
const orders_capacity_setup =
    "\x48\x8b\x53\x08" ++ // mov rdx, QWORD PTR [rbx+0x8]
    "\x49\x89\xc4" ++ // mov r12, rax
    "\x48\xb8\xff\xff\xff\xff\xff\xff\xff\x7f" ++ // movabs rax, 0x7fffffffffffffff
    "\x48\x29\xd0" ++ // sub rax, rdx
    "\x49\x39\xc4" ++ // cmp r12, rax
    x86.JA_REL32_PREFIX; // ja rel32
const orders_inline_storage =
    "\x48\x8b\x2b" ++ // mov rbp, QWORD PTR [rbx]
    "\x48\x8d\x43\x10" ++ // lea rax, [rbx+0x10]
    "\x4d\x8d\x34\x14" ++ // lea r14, [r12+rdx*1]
    "\x48\x39\xc5" ++ // cmp rbp, rax
    x86.JE_REL32_PREFIX; // je rel32
const orders_heap_capacity =
    "\x48\x8b\x43\x10" ++ // mov rax, QWORD PTR [rbx+0x10]
    "\x49\x39\xc6" ++ // cmp r14, rax
    x86.JA_REL32_PREFIX; // ja rel32
const orders_copy_check =
    x86.TEST_RDX_RDX ++ // test rdx, rdx
    "\x0f\x95\xc0" ++ // setne al
    "\x4d\x85\xe4" ++ // test r12, r12
    "\x0f\x95\xc1" ++ // setne cl
    "\x21\xc8" ++ // and eax, ecx
    "\x4c\x39\xed"; // cmp rbp, r13
const orders_copy_branch =
    "\x4d\x85\xe4" ++ // test r12, r12
    "\x0f\x85"; // jne rel32
const orders_copy_setup =
    "\x49\x83\xfc\x01" ++ // cmp r12, 0x1
    "\x74"; // je rel8
const orders_copy_arguments =
    encoder.movRegToRm(.rdi, .rbp) ++ // mov rdi, rbp
    "\x4c\x89\xe2" ++ // mov rdx, r12
    "\x4c\x89\xee"; // mov rsi, r13
const orders_finish =
    "\x4c\x89\x73\x08" ++ // mov QWORD PTR [rbx+0x8], r14
    "\x42\xc6\x44\x35\x00\x00"; // mov BYTE PTR [rbp+r14*1+0x0], 0x0
const orders_grow_setup =
    "\x4d\x89\xe0" ++ // mov r8, r12
    "\x4c\x89\xe9" ++ // mov rcx, r13
    x86.XOR_EDX_EDX ++ // xor edx, edx
    x86.XOR_ESI_ESI ++ // xor esi, esi
    "\x48\x89\xdf"; // mov rdi, rbx
const orders_grow_finish = "\x48\x8b\x2b";

/// Verifies the measured append, including its byte copy and growth paths.
fn isOrdersAppend(bytes: []const u8, address: u64, code: []const u8, imports: CStringImports) !bool {
    const strlen_slot = imports.strlen orelse return false;
    const memcpy_slot = imports.memcpy orelse return false;
    const strlen = orders_append_setup.len;
    const capacity = strlen + 5;
    const inline_storage = capacity + orders_capacity_setup.len + @sizeOf(i32);
    const heap_capacity = inline_storage + orders_inline_storage.len + @sizeOf(i32);
    const grow_edge = heap_capacity + orders_heap_capacity.len - 2;
    const copy_check = heap_capacity + orders_heap_capacity.len + @sizeOf(i32);
    const copy_branch = copy_check + orders_copy_check.len + 2 + 2 + 6;
    const finish = copy_branch + orders_copy_branch.len + @sizeOf(i32);
    if (code.len < finish + orders_finish.len or
        !std.mem.startsWith(u8, code, orders_append_setup) or
        !std.mem.startsWith(u8, code[capacity..], orders_capacity_setup) or
        !std.mem.startsWith(u8, code[inline_storage..], orders_inline_storage) or
        !std.mem.startsWith(u8, code[heap_capacity..], orders_heap_capacity) or
        !std.mem.startsWith(u8, code[copy_check..], orders_copy_check) or
        !std.mem.startsWith(u8, code[copy_branch..], orders_copy_branch) or
        !std.mem.startsWith(u8, code[finish..], orders_finish)) return false;
    if (!try elf.isImportThunk(bytes, directTarget(code, address, strlen, .call) orelse
        return false, strlen_slot)) return false;

    const grow = directTarget(code, address, grow_edge, .conditional) orelse return false;
    const grow_body = (try elf.codeAt(bytes, grow)) orelse return false;
    const grow_finish = orders_grow_setup.len + 5;
    if (grow_body.len < grow_finish + orders_grow_finish.len or
        !std.mem.startsWith(u8, grow_body, orders_grow_setup) or
        !std.mem.startsWith(u8, grow_body[grow_finish..], orders_grow_finish) or
        directTarget(grow_body, grow, grow_finish + orders_grow_finish.len, .jump) != address + finish) return false;
    const mutate = directTarget(grow_body, grow, orders_grow_setup.len, .call) orelse return false;
    if (!elf.isMutatePrologue((try elf.codeAt(bytes, mutate)) orelse return false, mutate)) return false;

    const copy = directTarget(code, address, copy_branch + orders_copy_branch.len - 2, .conditional) orelse
        return false;
    const copy_body = (try elf.codeAt(bytes, copy)) orelse return false;
    const arguments = orders_copy_setup.len + 1;
    if (copy_body.len < arguments + orders_copy_arguments.len or
        !std.mem.startsWith(u8, copy_body, orders_copy_setup) or
        !std.mem.startsWith(u8, copy_body[arguments..], orders_copy_arguments)) return false;
    return elf.isImportThunk(bytes, directTarget(copy_body, copy, arguments +
        orders_copy_arguments.len, .call) orelse return false, memcpy_slot);
}

const wide_assign_setup =
    "\x41\x56" ++ // push r14
    "\x41\x55" ++ // push r13
    "\x49\x89\xf5" ++ // mov r13, rsi
    "\x41\x54" ++ // push r12
    "\x49\x89\xfc" ++ // mov r12, rdi
    "\x48\x89\xf7" ++ // mov rdi, rsi
    "\x55" ++ // push rbp
    "\x53"; // push rbx
const wide_assign_inline_check =
    "\x49\x8b\x3c\x24" ++ // mov rdi, QWORD PTR [r12]
    "\x4d\x8b\x74\x24\x08" ++ // mov r14, QWORD PTR [r12+0x8]
    "\x48\x89\xc3" ++ // mov rbx, rax
    "\x49\x8d\x44\x24\x10" ++ // lea rax, [r12+0x10]
    "\x48\x39\xc7" ++ // cmp rdi, rax
    x86.JE_REL32_PREFIX; // je rel32
const wide_assign_capacity =
    "\x49\x8b\x44\x24\x10" ++ // mov rax, QWORD PTR [r12+0x10]
    "\x48\x39\xc3" ++ // cmp rbx, rax
    x86.JA_REL32_PREFIX; // ja rel32
const wide_assign_copy_check =
    "\x4c\x39\xef" ++ // cmp rdi, r13
    "\x76\x39" ++ // jbe rel8 +0x39
    "\x48\x85\xdb" ++ // test rbx, rbx
    "\x74\x19" ++ // je rel8 +0x19
    "\x48\x83\xfb\x01" ++ // cmp rbx, 0x1
    x86.JE_REL32_PREFIX; // je rel32
const wide_assign_copy_arguments =
    "\x48\x89\xda" ++ // mov rdx, rbx
    "\x4c\x89\xee"; // mov rsi, r13
const wide_assign_finish =
    "\x49\x8b\x3c\x24" ++ // mov rdi, QWORD PTR [r12]
    "\x49\x89\x5c\x24\x08" ++ // mov QWORD PTR [r12+0x8], rbx
    "\x4c\x89\xe0" ++ // mov rax, r12
    "\xc6\x04\x1f\x00" ++ // mov BYTE PTR [rdi+rbx*1], 0x0
    "\x5b" ++ // pop rbx
    "\x5d" ++ // pop rbp
    "\x41\x5c" ++ // pop r12
    "\x41\x5d"; // pop r13
const wide_assign_growth =
    "\x49\x89\xd8" ++ // mov r8, rbx
    "\x4c\x89\xe9" ++ // mov rcx, r13
    "\x4c\x89\xf2" ++ // mov rdx, r14
    x86.XOR_ESI_ESI ++ // xor esi, esi
    "\x4c\x89\xe7"; // mov rdi, r12
const wide_assign_growth_finish = "\x49\x8b\x3c\x24";

/// Verifies the wide C-string assignment and its two length-dependent copy paths.
fn isWideCStringAssign(bytes: []const u8, address: u64, code: []const u8, imports: CStringImports) !bool {
    const strlen_slot = imports.strlen orelse return false;
    const memcpy_slot = imports.memcpy orelse return false;
    const endbr = x86.ENDBR64;
    const start: usize = if (std.mem.startsWith(u8, code, endbr)) endbr.len else 0;
    const strlen = start + wide_assign_setup.len;
    const inline_check = strlen + 5;
    const capacity = inline_check + wide_assign_inline_check.len + @sizeOf(i32);
    const growth_edge = capacity + wide_assign_capacity.len - 2;
    const copy_check = capacity + wide_assign_capacity.len + @sizeOf(i32);
    const copy_arguments = copy_check + wide_assign_copy_check.len + @sizeOf(i32);
    const copy = copy_arguments + wide_assign_copy_arguments.len;
    const finish = copy + 5;
    if (code.len < finish + wide_assign_finish.len or
        !std.mem.startsWith(u8, code[start..], wide_assign_setup) or
        !std.mem.startsWith(u8, code[inline_check..], wide_assign_inline_check) or
        !std.mem.startsWith(u8, code[capacity..], wide_assign_capacity) or
        !std.mem.startsWith(u8, code[copy_check..], wide_assign_copy_check) or
        !std.mem.startsWith(u8, code[copy_arguments..], wide_assign_copy_arguments) or
        !std.mem.startsWith(u8, code[finish..], wide_assign_finish)) return false;
    if (!try elf.isImportThunk(bytes, directTarget(code, address, strlen, .call) orelse return false, strlen_slot) or
        !try elf.isImportThunk(bytes, directTarget(code, address, copy, .call) orelse
            return false, memcpy_slot)) return false;

    const growth = directTarget(code, address, growth_edge, .conditional) orelse return false;
    const grow_code = (try elf.codeAt(bytes, growth)) orelse return false;
    const grow_finish = wide_assign_growth.len + 5;
    if (grow_code.len < grow_finish + wide_assign_growth_finish.len or
        !std.mem.startsWith(u8, grow_code, wide_assign_growth) or
        !std.mem.startsWith(u8, grow_code[grow_finish..], wide_assign_growth_finish) or
        directTarget(grow_code, growth, grow_finish + wide_assign_growth_finish.len, .jump) != address +
            finish + wide_assign_growth_finish.len) return false;
    const mutate = directTarget(grow_code, growth, wide_assign_growth.len, .call) orelse return false;
    return elf.isMutatePrologue((try elf.codeAt(bytes, mutate)) orelse return false, mutate);
}

/// Checks that this LEA reaches the verified assignment without another entry or RSI access.
pub fn usesWideCStringAssign(
    bytes: []const u8,
    ref: padding.Reference,
    imports: CStringImports,
    branches: []const branch_index.DirectBranch,
) !bool {
    const code = bytes[ref.file_offset..][0..ref.code_remaining];
    if (!std.mem.startsWith(u8, code, encoder.leaRipPrefix(.rsi))) return false;
    var offset: usize = x86.RIP_LEA_SIZE;
    // Some callers initialize a group of widget fields before assigning the title.
    for (0..40) |_| {
        if (offset >= code.len) return false;
        const address = ref.source + offset;
        const step = decoder.decode(code[offset..], address) catch return false;
        if (step.flow == .call or step.flow == .jump) {
            const target = step.branch_target orelse return false;
            if (branch_index.hasInteriorEntry(branches, ref.source, address + step.length)) return false;
            return isWideCStringAssign(bytes, target, (try elf.codeAt(bytes, target)) orelse return false, imports);
        }
        if (step.flow != .next or step.effects.registers_accessed & Gpr.rsi.mask() != 0) return false;
        offset += step.length;
    }
    return false;
}

/// Follows an untouched pointer register from `first`/`second` LEA to one of the matching PLT import slots.
fn reachesImportLookup(
    executable: []const u8,
    ref: padding.Reference,
    comptime first_reg: Gpr,
    first_slots: [2]?u64,
    comptime second_reg: Gpr,
    second_slots: [2]?u64,
) !bool {
    const lea_size = x86.RIP_LEA_SIZE;
    if (ref.code_remaining < lea_size) return false;
    const code = executable[ref.file_offset..][0..ref.code_remaining];
    const from_first = std.mem.startsWith(u8, code, encoder.leaRipPrefix(first_reg));
    const from_second = std.mem.startsWith(u8, code, encoder.leaRipPrefix(second_reg));
    if (!from_first and !from_second) return false;
    const literal_register = if (from_first) first_reg.mask() else second_reg.mask();
    const slots = if (from_first) first_slots else second_slots;
    var offset: usize = lea_size;
    for (0..12) |_| {
        if (offset >= code.len) return false;
        const step = decoder.decode(code[offset..], ref.source + offset) catch return false;
        if (step.flow == .call or step.flow == .jump) {
            const target = step.branch_target orelse return false;
            for (slots) |maybe_slot| {
                if (maybe_slot) |slot| {
                    if (try elf.isImportThunk(executable, target, slot)) return true;
                }
            }
            if (step.flow != .jump or target <= ref.source + offset or target - ref.source >= code.len) return false;
            offset = @intCast(target - ref.source);
            continue;
        }
        if (step.flow != .next or step.effects.registers_accessed & literal_register != 0) return false;
        offset += step.length;
    }
    return false;
}

/// Checks whether a reference passes its literal as a key to `lua_getfield`, `lua_setfield`,
/// `lua_getglobal`, or `lua_setglobal`.
pub fn isLuaFieldLookup(executable: []const u8, ref: padding.Reference, imports: CStringImports) !bool {
    return reachesImportLookup(
        executable,
        ref,
        .rdx,
        .{ imports.lua_getfield, imports.lua_setfield },
        .rsi,
        .{ imports.lua_getglobal, imports.lua_setglobal },
    );
}

/// Checks whether a reference passes its literal as `RDI` to `errorlog_string`.
pub fn isProtectedConsumer(executable: []const u8, ref: padding.Reference, imports: CStringImports) !bool {
    const slot = imports.errorlog_string orelse return false;
    const lea_size = x86.RIP_LEA_SIZE;
    if (ref.code_remaining < lea_size) return false;
    const initial_code = executable[ref.file_offset..][0..ref.code_remaining];
    if (!std.mem.startsWith(u8, initial_code, encoder.leaRipPrefix(.rdi))) return false;
    var address = ref.source + lea_size;
    var current_code = initial_code[lea_size..];
    var followed_jump = false;
    for (0..12) |_| {
        if (current_code.len == 0) return false;
        const step = decoder.decode(current_code, address) catch return false;
        if (step.flow == .call or step.flow == .jump) {
            const target = step.branch_target orelse return false;
            if (try elf.isImportThunk(executable, target, slot)) return true;
            if (step.flow != .jump or followed_jump or target == address) return false;
            current_code = (try elf.codeAt(executable, target)) orelse return false;
            address = target;
            followed_jump = true;
            continue;
        }
        if (step.flow != .next or step.effects.registers_accessed & Gpr.rdi.mask() != 0) return false;
        address += step.length;
        current_code = current_code[step.length..];
    }
    return false;
}

const STRING_COMPARE_PREFIX =
    "\xf3\x0f\x1e\xfa" ++ // endbr64
    "\x41\x55" ++ // push r13
    "\x49\x89\xf5" ++ // mov r13, rsi
    "\x41\x54" ++ // push r12
    "\x49\x89\xfc" ++ // mov r12, rdi
    "\x55" ++ // push rbp
    "\x53" ++ // push rbx
    "\x48\x83\xec\x08" ++ // sub rsp, 0x8
    "\x48\x8b\x5f\x08" ++ // mov rbx, QWORD PTR [rdi+0x8]
    "\x48\x89\xf7"; // mov rdi, rsi

/// Checks whether `target` is libstdc++ `std::string::compare(const char*)` taking C-string in RSI.
fn isStringCompareWrapper(executable: []const u8, target: u64, imports: CStringImports) !bool {
    const body = (try elf.codeAt(executable, target)) orelse return false;
    const call_offset = STRING_COMPARE_PREFIX.len;
    if (body.len < call_offset + 5 or !std.mem.startsWith(u8, body, STRING_COMPARE_PREFIX)) return false;
    if (body[call_offset] != x86.CALL_REL32_OPCODE) return false;
    const disp = std.mem.readInt(i32, body[call_offset + 1 ..][0..4], .little);
    const strlen_target: u64 = @bitCast(@as(i64, @intCast(target + call_offset + 5)) + disp);
    const strlen_slot = imports.strlen orelse return false;
    if (!try elf.isImportThunk(executable, strlen_target, strlen_slot)) return false;
    const memcmp_slot = imports.memcmp orelse return false;

    var cursor: usize = call_offset + 5;
    for (0..10) |_| {
        if (cursor >= body.len) return false;
        const step = decoder.decode(body[cursor..], target + cursor) catch return false;
        if (step.flow == .call) {
            const cmp_target = step.branch_target orelse return false;
            return try elf.isImportThunk(executable, cmp_target, memcmp_slot);
        }
        if (step.flow != .next and step.flow != .conditional) return false;
        cursor += step.length;
    }
    return false;
}

/// Checks whether a reference passes its literal to `strcmp`, `memcmp`, or `std::string::compare`.
pub fn isComparisonLookup(executable: []const u8, ref: padding.Reference, imports: CStringImports) !bool {
    if (try reachesImportLookup(
        executable,
        ref,
        .rdi,
        .{ imports.strcmp, imports.memcmp },
        .rsi,
        .{ imports.strcmp, imports.memcmp },
    )) return true;

    const lea_size = x86.RIP_LEA_SIZE;
    if (ref.code_remaining < lea_size) return false;
    const code = executable[ref.file_offset..][0..ref.code_remaining];
    if (!std.mem.startsWith(u8, code, encoder.leaRipPrefix(.rsi))) return false;
    var offset: usize = lea_size;
    for (0..12) |_| {
        if (offset >= code.len) return false;
        const step = decoder.decode(code[offset..], ref.source + offset) catch return false;
        if (step.flow == .call) {
            const target = step.branch_target orelse return false;
            return try isStringCompareWrapper(executable, target, imports);
        }
        if (step.flow != .next or step.effects.registers_accessed & Gpr.rsi.mask() != 0) return false;
        offset += step.length;
    }
    return false;
}

/// Checks for C-string consumers recognized directly by their implementation.
pub fn usesNullTerminator(executable: []const u8, ref: padding.Reference) !bool {
    return usesNullTerminatorWithImports(executable, ref, .{});
}

const CStringCacheKey = struct {
    address: u64,
    imports: CStringImports,
};

/// Caches ELF C-string consumer checks across references and import sets in one executable.
pub const CStringCache = struct {
    paths: std.AutoHashMapUnmanaged(CStringCacheKey, bool) = .empty,
    rdx_callees: std.AutoHashMapUnmanaged(CStringCacheKey, bool) = .empty,
    other_callees: std.AutoHashMapUnmanaged(CStringCacheKey, bool) = .empty,

    /// Releases cached classification entries.
    pub fn deinit(self: *CStringCache, allocator: std.mem.Allocator) void {
        self.paths.deinit(allocator);
        self.rdx_callees.deinit(allocator);
        self.other_callees.deinit(allocator);
    }
};

/// Checks whether the literal register reaches a C-string consumer, using `cache` when provided.
pub fn usesNullTerminatorWithImportsCached(
    cache: ?*CStringCache,
    allocator: ?std.mem.Allocator,
    executable: []const u8,
    ref: padding.Reference,
    imports: CStringImports,
) !bool {
    if (ref.kind != .rip_relative or ref.instruction_length != 7 or ref.code_remaining < 7) return false;
    const key: CStringCacheKey = .{ .address = ref.source, .imports = imports };
    if (cache) |c| {
        if (c.paths.get(key)) |cached| return cached;
    }
    const result = try usesNullTerminatorWithImportsUncached(
        cache,
        allocator,
        executable,
        ref,
        imports,
    );
    if (cache) |c| {
        if (allocator) |alloc| try c.paths.put(alloc, key, result);
    }
    return result;
}

/// Checks that the literal register reaches a C-string consumer without any intervening reads or writes.
pub fn usesNullTerminatorWithImports(executable: []const u8, ref: padding.Reference, imports: CStringImports) !bool {
    return usesNullTerminatorWithImportsCached(
        null,
        null,
        executable,
        ref,
        imports,
    );
}

fn usesNullTerminatorWithImportsUncached(
    cache: ?*CStringCache,
    allocator: ?std.mem.Allocator,
    executable: []const u8,
    ref: padding.Reference,
    imports: CStringImports,
) !bool {
    const code = executable[ref.file_offset..][0..ref.code_remaining];
    if (!decoder.isRipLea(code)) return false;
    const lea = decoder.decode(code, ref.source) catch return false;
    if (lea.effects.destination_register == 0) return false;
    var tracked_mask: u16 = registers.registerBit(lea.effects.destination_register);
    var current_code = code[7..];
    var current_address = ref.source + 7;
    for (0..12) |_| {
        if (current_code.len == 0) return false;
        const step = decoder.decode(current_code, current_address) catch return false;
        if (step.flow == .call or step.flow == .jump) {
            const target = step.branch_target orelse return false;
            const from_rsi = (tracked_mask & Gpr.rsi.mask()) != 0;
            const from_rdx = !from_rsi and (tracked_mask & Gpr.rdx.mask()) != 0;
            if (!from_rsi and !from_rdx) return false;
            var recognized = false;
            const arg_mask = if (from_rsi) Gpr.rsi.mask() else Gpr.rdx.mask();
            const callee_map = if (step.flow == .call)
                if (cache) |c|
                    if (from_rdx) &c.rdx_callees else &c.other_callees
                else
                    null
            else
                null;
            const callee_key: CStringCacheKey = .{ .address = target, .imports = imports };
            var resolved_from_cache = false;
            if (callee_map) |map| {
                if (map.get(callee_key)) |cached| {
                    if (cached) {
                        recognized = true;
                        resolved_from_cache = true;
                    } else {
                        if (step.flow != .jump or target == current_address) return false;
                        current_code = (try elf.codeAt(executable, target)) orelse return false;
                        current_address = target;
                        continue;
                    }
                }
            }
            if (!resolved_from_cache) {
                const body = (try elf.codeAt(executable, target)) orelse return false;
                if (!from_rdx) {
                    if (try isHealthDescriptionConsumer(executable, target, body, imports) or
                        try isOrdersAppend(executable, target, body, imports) or
                        try isCStringAssign(executable, target, body, imports) or
                        (step.flow == .call and std.mem.startsWith(
                            u8,
                            body,
                            elf_constants.C_STRING_CONSTRUCTOR_PREFIX,
                        )))
                    {
                        recognized = true;
                    } else if (imports.checked_append) |slot| {
                        if (try elf.isImportThunk(executable, target, slot)) recognized = true;
                    }
                    if (!recognized) {
                        if (imports.ostream_insert) |slot| {
                            if (try elf.isImportThunk(executable, target, slot)) recognized = true;
                        }
                    }
                }
                if (!recognized and imports.strlen != null) {
                    if (try measuresCString(
                        executable,
                        target,
                        body,
                        imports,
                        from_rdx,
                    )) recognized = true;
                }
                if (callee_map) |map| {
                    if (allocator) |alloc| try map.put(alloc, callee_key, recognized);
                }
            }
            if (recognized) {
                const surviving_callee_saved = (tracked_mask & ~arg_mask) & CALLEE_SAVED_GPRS;
                if (surviving_callee_saved == 0) return true;
                return step.flow == .call and
                    calleeSavedAliasDiesAfterCall(
                        current_code[step.length..],
                        current_address + step.length,
                        surviving_callee_saved,
                    );
            }
            if (step.flow != .jump or target == current_address) return false;
            current_code = (try elf.codeAt(executable, target)) orelse return false;
            current_address = target;
            continue;
        }
        if (step.flow != .next) return false;
        const is_reg_copy = step.effects.destination_register != 0 and
            !step.effects.writes_memory and
            !step.effects.reads_memory and
            step.effects.move_width == 8 and
            step.effects.source_register != 0 and
            step.effects.memory_base == 0 and
            (registers.registerBit(step.effects.source_register) & tracked_mask) != 0;
        if (is_reg_copy) {
            tracked_mask = updateTrackedRegisterMask(tracked_mask, step.effects);
        } else if (step.effects.registers_accessed & tracked_mask != 0) {
            return false;
        }
        current_code = current_code[step.length..];
        current_address += step.length;
    }
    return false;
}

/// Verifies that any surviving callee-saved copy of the literal pointer is overwritten before being read.
fn calleeSavedAliasDiesAfterCall(code: []const u8, address: u64, initial_mask: u16) bool {
    var pending = initial_mask;
    var offset: usize = 0;
    for (0..8) |_| {
        if (offset >= code.len) return false;
        const step = decoder.decode(code[offset..], address + offset) catch return false;
        if (step.effects.registers_read & pending != 0) return false;
        pending &= ~step.effects.registers_fully_written;
        if (pending == 0 or step.flow == .ret) return true;
        if (step.flow != .next) return false;
        offset += step.length;
    }
    return false;
}

const unverified_assign_prefix =
    x86.ENDBR64 ++ // endbr64
    "\x41\x56" ++ // push r14
    "\x41\x55" ++ // push r13
    "\x49\x89\xf5" ++ // mov r13, rsi
    "\x41\x54" ++ // push r12
    "\x49\x89\xfc" ++ // mov r12, rdi
    "\x48\x89\xf7" ++ // mov rdi, rsi
    "\x55" ++ // push rbp
    "\x53" ++ // push rbx
    x86.CALL_REL32_PREFIX; // call rel32

test "elf_relocation_patch: preserves original width for assignment with an unverified measurement call" {
    const patch_executable = @import("../patch_executable.zig");
    const elf_fixture = @import("elf_fixture.zig");
    for ([_]bool{ false, true }) |tail_jump| {
        for ([_]bool{ false, true }) |interior| {
            var bytes: [768]u8 = undefined;
            const body = unverified_assign_prefix ++ "\x12\x34\x56\x78";
            try elf_fixture.buildCStringCandidate(&bytes, body, interior, tail_jump);

            const original_code = bytes;
            const stats = try patch_executable.patch(std.testing.allocator, &bytes, "Hello,Hi");
            try std.testing.expectEqual(@as(usize, 0), stats.shortened_without_spaces);
            try std.testing.expectEqualSlices(u8, if (interior) "Hello\x00" else "Hi   \x00", bytes[512..518]);
            try std.testing.expectEqualSlices(u8, original_code[544..557], bytes[544..557]);
        }
    }
}

test "elf_relocation_patch: stack mutation requires matching size and terminator operands" {
    const elf_fixture = @import("elf_fixture.zig");
    var bytes: [768]u8 = undefined;
    try elf_fixture.buildStackMutation(&bytes, padding.ELF_CONSUMER);
    const ref: padding.Reference = .{
        .kind = .rip_relative,
        .source = 0x1012,
        .file_offset = 562,
        .target = 0,
        .instruction_length = 7,
        .code_remaining = 80,
    };
    try std.testing.expectEqualDeep(StackMutation{
        .argument = 554,
        .finalization = .{ .size = 593, .terminator = 599 },
        .suffix_len = MUTATION_SUFFIX_SIZE,
    }, (try stackMutation(&bytes, ref, 5, 20)).?);
    try std.testing.expectEqual(@as(?StackMutation, null), try stackMutation(&bytes, ref, 5, 128));
    const index: intersections.Index = .{};
    const edge: branch_index.DirectBranch = .{ .source = 0x1300, .target = ref.source + 12 };
    try std.testing.expect((try mutationLengths(
        &bytes,
        ref,
        &index,
        0,
        5,
        20,
        &.{},
    )) != null);
    try std.testing.expect((try mutationLengths(
        &bytes,
        ref,
        &index,
        0,
        5,
        20,
        &.{edge},
    )) == null);
    bytes[589] ^= 1;
    try std.testing.expectEqual(@as(?StackMutation, null), try stackMutation(&bytes, ref, 5, 20));
}

test "elf_relocation_patch: shortens the literal and finalizes its stack mutation" {
    const patch_executable = @import("../patch_executable.zig");
    const elf_fixture = @import("elf_fixture.zig");
    var bytes: [768]u8 = undefined;
    try elf_fixture.buildStackMutation(&bytes, padding.ELF_CONSUMER);
    const stats = try patch_executable.patch(std.testing.allocator, &bytes, "Hello,Hi");
    try std.testing.expectEqual(@as(usize, 1), stats.shortened_without_spaces);
    try std.testing.expectEqualSlices(u8, "Hi\x00\x00\x00\x00", bytes[512..518]);
    try std.testing.expectEqual(@as(u32, 2), std.mem.readInt(u32, bytes[554..558], .little));
    try std.testing.expectEqual(@as(u32, 2), std.mem.readInt(u32, bytes[593..597], .little));
    try std.testing.expectEqual(@as(u8, 2), bytes[599]);
}

test "elf_relocation_patch: assignment, append and concat must call the strlen import" {
    const elf_fixture = @import("elf_fixture.zig");
    const patterns = [_]CStringMeasurePattern{
        .{
            .before_call = append_prefix[0 .. append_prefix.len - x86.CALL_REL32_PREFIX.len],
            .after_call = append_after_strlen,
            .from_rdx = false,
        },
        .{ .before_call = compact_append_prefix, .after_call = compact_append_suffix, .from_rdx = false },
        .{ .before_call = concat_prefix, .after_call = concat_after_strlen, .from_rdx = false },
        .{ .before_call = concat_rhs_prefix, .after_call = compact_append_suffix, .from_rdx = true },
    };
    inline for (patterns) |pattern| {
        const body = pattern.before_call ++ x86.CALL_REL32_PREFIX ++ "\x00\x00\x00\x00" ++ pattern.after_call;
        var bytes: [768]u8 = undefined;
        try elf_fixture.buildCStringCandidate(&bytes, body, false, false);

        // The wrapper's call lands after the suffix, at a synthetic PLT thunk.
        const body_offset = 564;
        const body_address = 0x1014;
        const thunk_offset = body_offset + body.len;
        const thunk_address = body_address + body.len;
        const strlen_slot = 0x3000;
        const call_displacement = body_offset + pattern.before_call.len + 1;
        std.mem.writeInt(i32, bytes[call_displacement..][0..4], pattern.after_call.len, .little);
        @memcpy(bytes[thunk_offset..][0..2], x86.JMP_INDIRECT_RIP_PREFIX);
        std.mem.writeInt(i32, bytes[thunk_offset + 2 ..][0..4], strlen_slot - (thunk_address + 6), .little);

        const ref: padding.Reference = .{
            .kind = .rip_relative,
            .source = 0x1000,
            .file_offset = 544,
            .target = 0x2000,
            .instruction_length = 7,
            .code_remaining = 80,
        };
        if (pattern.from_rdx) {
            try std.testing.expect(!try usesNullTerminatorWithImports(&bytes, ref, .{ .strlen = strlen_slot }));
            @memcpy(
                bytes[ref.file_offset..][0..encoder.leaRipPrefix(.rdx).len],
                encoder.leaRipPrefix(.rdx),
            );
        }
        try std.testing.expect(try usesNullTerminatorWithImports(&bytes, ref, .{ .strlen = strlen_slot }));
        try std.testing.expect(!try usesNullTerminatorWithImports(&bytes, ref, .{ .strlen = strlen_slot + 8 }));
        const index = intersections.Index{};
        try std.testing.expect(
            try relocationLengths(
                &bytes,
                ref,
                &index,
                ref.target,
                5,
                2,
                &.{},
                false,
                .{ .strlen = strlen_slot },
            ) != null,
        );
        try std.testing.expect(try relocationLengths(
            &bytes,
            ref,
            &index,
            ref.target,
            5,
            2,
            &.{},
            false,
            .{
                .strlen = strlen_slot + 8,
            },
        ) == null);
    }
}

test "elf_relocation_patch: only a confirmed C-string reference redirects a suffix" {
    const elf_fixture = @import("elf_fixture.zig");
    const relocation_patch = @import("../common/relocation_patch.zig");
    const allocator = std.testing.allocator;
    const body = elf_constants.C_STRING_CONSTRUCTOR_PREFIX;
    var bytes: [768]u8 = undefined;
    try elf_fixture.buildCStringCandidate(&bytes, body, true, false);

    // Both LEAs address the same suffix, but only the first calls the C-string append.
    bytes[547] += 2;
    var plan: relocation_patch.Plan = .{ .allocator = allocator };
    defer plan.deinit();
    const index: intersections.Index = .{};
    const confirmed: padding.Reference = .{
        .kind = .rip_relative,
        .source = 0x1000,
        .file_offset = 544,
        .target = 2,
        .instruction_length = 7,
        .code_remaining = 80,
    };
    var unconfirmed = confirmed;
    unconfirmed.source += 13;
    unconfirmed.file_offset += 13;
    const refs = [_]padding.Reference{ confirmed, unconfirmed };
    try std.testing.expect(try plan.recordNonGrowingElfReferences(
        &bytes,
        &refs,
        &index,
        0,
        3,
        "lo",
        .{},
    ));
    try std.testing.expectEqual(@as(usize, 1), plan.replacements.items[0].edits.len);
    try std.testing.expectEqualSlices(u8, "lo\x00", plan.payload.items);
    try std.testing.expect(!try plan.recordLongIndependentReferences(
        &bytes,
        refs[1..],
        &index,
        0,
        3,
        "long suffix",
    ));
    try std.testing.expect(try plan.recordLongIndependentReferences(
        &bytes,
        &refs,
        &index,
        0,
        3,
        "long suffix",
    ));
    try std.testing.expectEqual(@as(usize, 1), plan.replacements.items[1].edits.len);
    try std.testing.expectEqualSlices(u8, "lo\x00long suffix\x00", plan.payload.items);

    var shared_index: intersections.Index = .{};
    defer shared_index.deinit(allocator);
    try shared_index.collect(
        allocator,
        bytes[544..556],
        confirmed.source,
        confirmed.source,
        .{ .address = 123, .text = "another literal" },
    );
    var overlaps = try shared_index.intersections(allocator);
    defer overlaps.deinit();
    try std.testing.expect(shared_index.touchesOtherOwner(confirmed.source, 7, 0));
    try std.testing.expect(try plan.recordLongIndependentReferences(
        &bytes,
        &refs,
        &shared_index,
        0,
        3,
        "shared suffix",
    ));
    try std.testing.expectEqual(@as(usize, 1), plan.replacements.items[2].edits.len);
    try std.testing.expectEqual(@as(?usize, null), plan.replacements.items[2].edits[0].lengths.argument);

    plan.branches = &.{.{ .source = 0x2000, .target = confirmed.source + 1 }};
    try std.testing.expect(!try plan.recordLongIndependentReferences(
        &bytes,
        &refs,
        &shared_index,
        0,
        3,
        "blocked suffix",
    ));
}

test "elf_relocation_patch: growth through stream insertion requires the matching PLT slot" {
    const elf_fixture = @import("elf_fixture.zig");
    var bytes: [768]u8 = undefined;
    try elf_fixture.buildCStringCandidate(&bytes, x86.JMP_INDIRECT_RIP_PREFIX ++ "\x00\x00\x00\x00", false, false);
    const ref = padding.Reference{
        .kind = .rip_relative,
        .source = 0x1000,
        .file_offset = 544,
        .target = 0,
        .instruction_length = 7,
        .code_remaining = 20,
    };
    const index = intersections.Index{};
    const slot = ref.source + (564 - 544) + 6;
    try std.testing.expect(
        try relocationLengths(
            &bytes,
            ref,
            &index,
            0,
            5,
            2,
            &.{},
            false,
            .{ .ostream_insert = slot },
        ) != null,
    );
    try std.testing.expect(try relocationLengths(
        &bytes,
        ref,
        &index,
        0,
        5,
        2,
        &.{},
        false,
        .{ .ostream_insert = slot +
            8 },
    ) == null);
}

test "elf_relocation_patch: separates a full translation from an interior reference" {
    const elf_fixture = @import("elf_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    const executable_layout = @import("../common/executable_layout.zig");
    const analysis = @import("../analyze_executable.zig");
    const allocator = std.testing.allocator;
    var bytes: [768]u8 = undefined;
    try elf_fixture.buildCStringCandidate(&bytes, elf_constants.C_STRING_CONSTRUCTOR_PREFIX, true, false);
    const csv = "Hello,Longer greeting";
    var report: std.Io.Writer.Allocating = .init(allocator);
    defer report.deinit();
    // Without a loadable segment the patcher cannot place the longer translation.
    try analysis.analyzeExecutable(
        allocator,
        &bytes,
        csv,
        true,
        &report.writer,
    );
    try std.testing.expect(std.mem.indexOf(u8, report.written(), "\"status\":\"protected_interior\"") != null);
    var blocked_image = bytes;
    const blocked = try patch_executable.patchWithRelocation(allocator, &blocked_image, csv);
    defer if (blocked.expanded_image) |image| allocator.free(image);
    try std.testing.expectEqual(@as(usize, 1), blocked.stats.protected_interior);
    const Header = std.elf.Elf64.Ehdr;
    const Program = std.elf.Elf64.Phdr;
    var header = try executable_layout.read(Header, &bytes, 0);
    header.ehsize = @sizeOf(Header);
    header.phoff = 320;
    header.phentsize = @sizeOf(Program);
    header.phnum = 1;
    executable_layout.writeFixture(Header, &bytes, 0, header);
    executable_layout.writeFixture(Program, &bytes, header.phoff, .{
        .type = .LOAD,
        .flags = .{ .R = true, .X = true },
        .offset = 0,
        .vaddr = 0,
        .paddr = 0,
        .filesz = bytes.len,
        .memsz = 0x4000,
        .@"align" = 4096,
    });
    const examples = [_]struct { csv: []const u8, payload: []const u8 }{
        .{ .csv = csv, .payload = "Longer greeting\x00" },
        .{ .csv = "Hello,Howdy", .payload = "Howdy\x00" },
    };
    for (examples) |example| {
        report.clearRetainingCapacity();
        try analysis.analyzeExecutable(
            allocator,
            &bytes,
            example.csv,
            true,
            &report.writer,
        );
        try std.testing.expect(std.mem.indexOf(u8, report.written(), "\"status\":\"relocated\"") != null);
        try std.testing.expect(std.mem.indexOf(u8, report.written(), "\"relocated\":1") != null);
        try std.testing.expect(std.mem.indexOf(u8, report.written(), "\"elf_relocation\":\"redirected\"") != null);
        const interior_instruction = bytes[557..564].*;
        var input = bytes;
        const result = try patch_executable.patchWithRelocation(allocator, &input, example.csv);
        const output = result.expanded_image orelse return error.TestUnexpectedResult;
        defer allocator.free(output);
        try std.testing.expectEqual(@as(usize, 1), result.stats.relocated);
        try std.testing.expectEqualSlices(u8, "Hello\x00", output[512..518]);
        try std.testing.expectEqualSlices(u8, &interior_instruction, output[557..564]);
        const translated = try decoder.decode(output[544..], 0x1000);
        const target = translated.rip_relative_address orelse return error.TestUnexpectedResult;
        const patched_header = try executable_layout.read(Header, output, 0);
        const target_offset = for (0..patched_header.phnum) |i| {
            const program = try executable_layout.read(Program, output, patched_header.phoff + i * @sizeOf(Program));
            if (program.type != .LOAD or target < program.vaddr) continue;
            const delta = target - program.vaddr;
            if (delta >= program.filesz or example.payload.len > program.filesz - delta) continue;
            break program.offset + delta;
        } else return error.TestUnexpectedResult;
        try std.testing.expect(target >= 0x4000);
        try std.testing.expectEqualSlices(u8, example.payload, try executable_layout.region(
            output,
            target_offset,
            example.payload.len,
        ));
    }
}

test "elf_relocation_patch: counted stream output requires both arguments to reach the import" {
    const elf_fixture = @import("elf_fixture.zig");
    const original_length = 5;
    const length_load = "\xba\x05\x00\x00\x00";
    const stream_setup = encoder.movRegToRm(.rdi, .rax);
    const thunk = x86.JMP_INDIRECT_RIP_PREFIX ++ "\x00\x00\x00\x00";
    var bytes: [768]u8 = undefined;

    for ([_]bool{ false, true }) |length_first| {
        try elf_fixture.buildCStringCandidate(&bytes, thunk, false, false);
        const lea = bytes[544..551].*;
        const call = bytes[551..556].*;
        const pointer_offset: usize = if (length_first) 549 else 544;
        const length_offset: usize = if (length_first) 544 else 551;
        @memcpy(bytes[pointer_offset..][0..lea.len], &lea);
        @memcpy(bytes[length_offset..][0..length_load.len], length_load);
        @memcpy(bytes[556..][0..stream_setup.len], stream_setup);
        @memcpy(bytes[559..564], &call);
        std.mem.writeInt(i32, bytes[560..564], 0, .little);

        const address = 0x1000 + pointer_offset - 544;
        const ref = padding.Reference{
            .kind = .rip_relative,
            .source = address,
            .file_offset = pointer_offset,
            .target = 0,
            .instruction_length = lea.len,
            .code_remaining = 570 - pointer_offset,
            .previous_instruction_length = if (length_first) length_load.len else 0,
        };
        const slot = 0x1000 + 570 - 544;
        const operand = (try ostreamLengthOperand(
            &bytes,
            ref,
            original_length,
            slot,
            &.{},
        )).?;
        try std.testing.expectEqual(length_offset + 1, operand.file_offset);
        try std.testing.expectEqual(0x1000 + length_offset - 544 + 1, operand.address);
        try std.testing.expect(try ostreamLengthOperand(
            &bytes,
            ref,
            original_length + 1,
            slot,
            &.{},
        ) == null);
        try std.testing.expect(try ostreamLengthOperand(
            &bytes,
            ref,
            original_length,
            slot + 8,
            &.{},
        ) == null);
        const bypass = 0x1000 + @max(pointer_offset, length_offset) - 544;
        try std.testing.expect(try ostreamLengthOperand(
            &bytes,
            ref,
            original_length,
            slot,
            &.{.{
                .source = 0x1100,
                .target = bypass,
            }},
        ) == null);
    }
}

test "elf_relocation_patch: health text requires the expected imports and copy paths" {
    const elf_fixture = @import("elf_fixture.zig");
    const call = x86.CALL_REL32_PREFIX ++ "\x00\x00\x00\x00";
    const jump = x86.JMP_REL32_PREFIX ++ "\x00\x00\x00\x00";
    const inline_setup = "\x4d\x8d\x3c\x06\x4d\x39\xf5\x0f\x84\x00\x00\x00\x00\x48\x85\xc0\x75\x00";
    const main = health_allocate_setup ++ call ++ health_strlen_setup ++ call ++
        health_length_check ++ "\x00" ++ inline_setup ++ health_finish;
    const grow = health_grow_setup ++ call ++ health_grow_finish ++ jump;
    const copy = health_copy_check ++ "\x00" ++ health_copy_setup ++ call ++ jump;
    const single = health_single_byte_copy ++ jump;
    const thunk = x86.JMP_INDIRECT_RIP_PREFIX ++ "\x00\x00\x00\x00";
    const thunks = main.len + grow.len + copy.len + single.len;
    const finish = main.len - health_finish.len;
    var body = (main ++ grow ++ copy ++ single ++ thunk ++ thunk ++ thunk ++ padding.ELF_CONSUMER).*;
    const grow_edge = finish - inline_setup.len - 1;
    const single_edge = main.len + grow.len + health_copy_check.len;
    body[grow_edge] = @intCast(main.len - grow_edge - 1);
    body[finish - 1] = @intCast(main.len + grow.len - finish);
    body[single_edge] = @intCast(main.len + grow.len + copy.len - single_edge - 1);
    const sites = [_]usize{
        health_allocate_setup.len,        health_allocate_setup.len + call.len + health_strlen_setup.len,
        main.len + health_grow_setup.len, main.len + grow.len + health_copy_check.len + 1 + health_copy_setup.len,
        main.len + grow.len - jump.len,   main.len + grow.len + copy.len - jump.len,
        thunks - jump.len,
    };
    const targets = [_]usize{ thunks, thunks + thunk.len, thunks + 3 * thunk.len, thunks +
        2 * thunk.len, finish, finish, finish };
    for (sites, targets) |site, target| {
        const relative = @as(i32, @intCast(target)) - @as(i32, @intCast(site + call.len));
        std.mem.writeInt(i32, body[site + 1 ..][0..4], relative, .little);
    }

    var bytes: [1024]u8 = undefined;
    try elf_fixture.buildCStringCandidate(&bytes, &body, false, false);
    const ref = padding.Reference{
        .kind = .rip_relative,
        .source = 0x1000,
        .file_offset = 544,
        .target = 0x2000,
        .instruction_length = 7,
        .code_remaining = 20,
    };
    const allocate_slot = ref.source + (564 - 544) + thunks + thunk.len;
    const imports: CStringImports = .{ .allocate = allocate_slot, .strlen = allocate_slot +
        thunk.len, .memcpy = allocate_slot + 2 * thunk.len };
    try std.testing.expect(try usesNullTerminatorWithImports(&bytes, ref, imports));
    bytes[564 + sites[3] + 1] ^= 1;
    try std.testing.expect(!try usesNullTerminatorWithImports(&bytes, ref, imports));
}

test "elf_relocation_patch: settings assignment preserves RSI across the extended setup" {
    const elf_fixture = @import("elf_fixture.zig");
    const rel32 = "\x00\x00\x00\x00";
    const relative_call = "\xe8" ++ rel32;
    const relative_jump = "\xe9" ++ rel32;
    const thunk = "\xff\x25" ++ rel32;
    const main = settings_assign_setup ++ relative_call ++ settings_capacity_setup ++ rel32 ++
        settings_heap_capacity ++ rel32 ++ settings_copy_check ++ rel32 ++ settings_copy_arguments ++
        relative_call ++ settings_finish;
    const growth = settings_grow_setup ++ relative_call ++ settings_grow_finish ++ relative_jump;
    const thunks = main.len + growth.len;
    var body = (main ++ growth ++ thunk ++ thunk ++ padding.ELF_CONSUMER).*;
    const growth_edge = settings_assign_setup.len + relative_call.len + settings_capacity_setup.len +
        @sizeOf(i32) + settings_heap_capacity.len;
    const sites = [_]usize{
        settings_assign_setup.len + 1,          growth_edge,           main.len - settings_finish.len - @sizeOf(i32),
        main.len + settings_grow_setup.len + 1, thunks - @sizeOf(i32),
    };
    const targets = [_]usize{ thunks, main.len, thunks + thunk.len, thunks + 2 *
        thunk.len, main.len - settings_finish.len + settings_grow_finish.len };
    for (sites, targets) |site, target| {
        std.mem.writeInt(i32, body[site..][0..4], @as(i32, @intCast(target)) - @as(i32, @intCast(site + 4)), .little);
    }

    var bytes: [1024]u8 = undefined;
    try elf_fixture.buildCStringCandidate(&bytes, &body, false, false);
    const ref = padding.Reference{
        .kind = .rip_relative,
        .source = 0x1000,
        .file_offset = 544,
        .target = 0x2000,
        .instruction_length = 7,
        .code_remaining = 44,
    };
    @memcpy(bytes[720..][0..body.len], &body);
    const Header = std.elf.Elf64.Ehdr;
    const SectionHeader = std.elf.Elf64.Shdr;
    const layout = @import("../common/executable_layout.zig");
    const text_offset = @sizeOf(Header) + 3 * @sizeOf(SectionHeader);
    var text = try layout.read(SectionHeader, &bytes, text_offset);
    text.size = 720 - 544 + body.len;
    layout.writeFixture(SectionHeader, &bytes, text_offset, text);
    @memset(bytes[551..581], x86.NOP_OPCODE);
    @memcpy(bytes[581..][0..relative_call.len], relative_call);
    std.mem.writeInt(i32, bytes[582..586], 720 - 586, .little);
    const strlen_slot = ref.source + (720 - 544) + thunks + thunk.len;
    const imports: CStringImports = .{ .strlen = strlen_slot, .memcpy = strlen_slot + thunk.len };
    try std.testing.expect(try usesSettingsAssignment(&bytes, ref, imports, &.{}));
    try std.testing.expect(!try usesSettingsAssignment(&bytes, ref, imports, &.{.{
        .source = 0x1100,
        .target = 0x1007,
    }}));
    @memcpy(bytes[551..554], "\x48\x89\xf0");
    try std.testing.expect(!try usesSettingsAssignment(&bytes, ref, imports, &.{}));
}

test "elf_relocation_patch: orders append follows the measured capacity and copy branches" {
    const elf_fixture = @import("elf_fixture.zig");
    const rel32 = "\x00\x00\x00\x00";
    const call = "\xe8" ++ rel32;
    const jump = "\xe9" ++ rel32;
    const thunk = "\xff\x25" ++ rel32;
    const main = orders_append_setup ++ call ++ orders_capacity_setup ++ rel32 ++
        orders_inline_storage ++ rel32 ++ orders_heap_capacity ++ rel32 ++ orders_copy_check ++
        "\x76\x00\x84\xc0\x0f\x85" ++ rel32 ++ orders_copy_branch ++ rel32 ++ orders_finish;
    const grow = orders_grow_setup ++ call ++ orders_grow_finish ++ jump;
    const copy = orders_copy_setup ++ "\x00" ++ orders_copy_arguments ++ call;
    const thunks = main.len + grow.len + copy.len;
    var body = (main ++ grow ++ copy ++ thunk ++ thunk ++ padding.ELF_CONSUMER).*;
    const growth_edge = orders_append_setup.len + call.len + orders_capacity_setup.len + rel32.len +
        orders_inline_storage.len + rel32.len + orders_heap_capacity.len;
    const finish = main.len - orders_finish.len;
    const edits = [_]usize{ orders_append_setup.len + 1, growth_edge, finish - 4, main.len +
        orders_grow_setup.len + 1, main.len + grow.len - 4, thunks - 4 };
    const targets = [_]usize{ thunks, main.len, main.len + grow.len, thunks + 2 *
        thunk.len, finish, thunks + thunk.len };
    for (edits, targets) |edit, target| {
        std.mem.writeInt(i32, body[edit..][0..4], @as(i32, @intCast(target)) - @as(i32, @intCast(edit + 4)), .little);
    }

    var bytes: [1024]u8 = undefined;
    try elf_fixture.buildCStringCandidate(&bytes, &body, false, false);
    const ref = padding.Reference{
        .kind = .rip_relative,
        .source = 0x1000,
        .file_offset = 544,
        .target = 0x2000,
        .instruction_length = 7,
        .code_remaining = 20,
    };
    const slot = ref.source + (564 - 544) + thunks + thunk.len;
    const imports: CStringImports = .{ .strlen = slot, .memcpy = slot + thunk.len };
    try std.testing.expect(try usesNullTerminatorWithImports(&bytes, ref, imports));
    bytes[564 + edits[5]] ^= 1;
    try std.testing.expect(!try usesNullTerminatorWithImports(&bytes, ref, imports));
}

test "elf_relocation_patch: counted append checks the literal length and call paths" {
    const elf_fixture = @import("elf_fixture.zig");
    const rel32 = "\x00\x00\x00\x00";
    const call = "\xe8" ++ rel32;
    const jump = "\xe9" ++ rel32;
    const thunk = "\xff\x25" ++ rel32;
    const main = counted_append_setup ++ "\x00" ++ counted_append_capacity ++ "\x00" ++
        counted_append_copy ++ call ++ counted_append_finish;
    const grow = counted_append_growth ++ call ++ counted_append_growth_finish ++ jump;
    var body = (main ++ grow ++ thunk ++ padding.ELF_CONSUMER).*;
    const branch_imm = counted_append_setup.len + 1 + counted_append_capacity.len;
    body[branch_imm] = @intCast(main.len - branch_imm - 1);
    const finish = main.len - counted_append_finish.len;
    const edits = [_]usize{ finish - 4, main.len + counted_append_growth.len + 1, main.len + grow.len - 4 };
    const targets = [_]usize{ main.len + grow.len, main.len + grow.len + thunk.len, finish +
        counted_append_growth_finish.len };
    for (edits, targets) |edit, target| {
        std.mem.writeInt(i32, body[edit..][0..4], @as(i32, @intCast(target)) - @as(i32, @intCast(edit + 4)), .little);
    }
    var bytes: [1024]u8 = undefined;
    try elf_fixture.buildCStringCandidate(&bytes, &body, false, false);
    const caller = "\xba\x05\x00\x00\x00\x48\x8d\x35\xf4\x0f\x00\x00\xe8\x03\x00\x00\x00";
    @memcpy(bytes[544..][0..caller.len], caller);
    const ref = padding.Reference{
        .kind = .rip_relative,
        .source = 0x1005,
        .file_offset = 549,
        .target = 0x2000,
        .instruction_length = 7,
        .code_remaining = 15,
        .previous_instruction_length = 5,
    };
    const slot = 0x1014 + main.len + grow.len + thunk.len;
    const operand = (try countedAppendLengthOperand(
        &bytes,
        ref,
        5,
        slot,
        null,
        &.{},
    )).?;
    try std.testing.expectEqual(@as(usize, 545), operand.file_offset);
    try std.testing.expect(try countedAppendLengthOperand(
        &bytes,
        ref,
        4,
        slot,
        null,
        &.{},
    ) == null);
    try std.testing.expect(try countedAppendLengthOperand(
        &bytes,
        ref,
        5,
        slot,
        null,
        &.{.{
            .source = 0x1200,
            .target = 0x1005,
        }},
    ) == null);
    try std.testing.expect(try countedAppendLengthOperand(
        &bytes,
        ref,
        5,
        slot + 8,
        null,
        &.{},
    ) == null);
}

test "elf_relocation_patch: wide C-string assignment checks its imports and growth path" {
    const elf_fixture = @import("elf_fixture.zig");
    const rel32 = "\x00\x00\x00\x00";
    const call = "\xe8" ++ rel32;
    const jump = "\xe9" ++ rel32;
    const thunk = "\xff\x25" ++ rel32;
    const main = x86.ENDBR64 ++ wide_assign_setup ++ call ++ wide_assign_inline_check ++ rel32 ++
        wide_assign_capacity ++ rel32 ++ wide_assign_copy_check ++ rel32 ++
        wide_assign_copy_arguments ++ call ++ wide_assign_finish;
    const grow = wide_assign_growth ++ call ++ wide_assign_growth_finish ++ jump;
    const thunks = main.len + grow.len;
    var body = (main ++ grow ++ thunk ++ thunk ++ padding.ELF_CONSUMER).*;
    const strlen = x86.ENDBR64.len + wide_assign_setup.len;
    const growth_edge = strlen + call.len + wide_assign_inline_check.len + rel32.len + wide_assign_capacity.len;
    const finish = main.len - wide_assign_finish.len;
    const edits = [_]usize{ strlen + 1, growth_edge, finish - 4, main.len + wide_assign_growth.len + 1, thunks - 4 };
    const targets = [_]usize{ thunks, main.len, thunks + thunk.len, thunks + 2 *
        thunk.len, finish + wide_assign_growth_finish.len };
    for (edits, targets) |edit, target| {
        std.mem.writeInt(i32, body[edit..][0..4], @as(i32, @intCast(target)) - @as(i32, @intCast(edit + 4)), .little);
    }

    var bytes: [1024]u8 = undefined;
    const padding_bytes = "\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90" ++
        "\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90\x90";
    const setup = padding_bytes ++ call;
    try elf_fixture.buildCStringCandidate(&bytes, setup ++ body, false, false);
    const stub_offset = 564;
    const original_call = 551;
    const setup_call = stub_offset + setup.len - call.len;
    @memset(bytes[original_call..stub_offset], x86.NOP_OPCODE);
    const ref = padding.Reference{
        .kind = .rip_relative,
        .source = 0x1000,
        .file_offset = 544,
        .target = 0x2000,
        .instruction_length = 7,
        .code_remaining = setup_call + call.len - 544,
    };
    const slot = 0x1014 + setup.len + thunks + thunk.len;
    const imports: CStringImports = .{ .strlen = slot, .memcpy = slot + thunk.len };
    try std.testing.expect(try usesWideCStringAssign(&bytes, ref, imports, &.{}));
    try std.testing.expect(!try usesWideCStringAssign(&bytes, ref, imports, &.{.{
        .source = 0x1100,
        .target = 0x1007,
    }}));
    // Jump past the prologue into `_M_mutate` (`^= 1` only skips `endbr64` into a valid NOP).
    bytes[stub_offset + setup.len + edits[3]] ^= 0x20;
    try std.testing.expect(!try usesWideCStringAssign(&bytes, ref, imports, &.{}));
}

test "elf_relocation_patch: fragment append verifies allocation and copies on both paths" {
    const fixture = @import("elf_fixture.zig");
    const rel32 = "\x00\x00\x00\x00";
    const call = "\xe8" ++ rel32;
    const thunk = "\xff\x25" ++ rel32;
    const main = fragment_append_setup ++ "\x00" ++ fragment_append_capacity ++ "\x00" ++
        fragment_append_copy_setup ++ rel32 ++ fragment_append_copy_arguments ++ call ++ fragment_append_finish;
    const growth = fragment_growth_setup ++ rel32 ++ fragment_capacity_double ++ rel32 ++
        fragment_capacity_allocate ++ rel32 ++ fragment_save_source ++ call ++ fragment_growth_copy ++ call;
    var body = (main ++ growth ++ thunk ++ thunk).*;
    const branch = fragment_append_setup.len + 1 + fragment_append_capacity.len;
    body[branch] = @intCast(main.len - branch - 1);
    const allocator_call = main.len + growth.len - fragment_growth_copy.len - 2 * call.len;
    const thunks = main.len + growth.len;
    const offsets = [_]usize{ main.len - fragment_append_finish.len - 4, allocator_call + 1, thunks - 4 };
    const targets = [_]usize{ thunks, thunks + thunk.len, thunks };
    for (offsets, targets) |offset, target| {
        std.mem.writeInt(i32, body[offset..][0..4], @as(i32, @intCast(target)) - @as(i32, @intCast(offset +
            4)), .little);
    }
    var bytes: [1024]u8 = undefined;
    try fixture.buildCStringCandidate(&bytes, &body, false, false);
    const function = 0x1014;
    const slot = function + thunks + thunk.len;
    try std.testing.expect(try isFragmentAppend(&bytes, function, slot, slot + thunk.len));
    bytes[564 + offsets[2]] ^= 1;
    try std.testing.expect(!try isFragmentAppend(&bytes, function, slot, slot + thunk.len));
}

test "elf_relocation_patch: heap object mutation requires a straight-line finalization" {
    const fixture = @import("elf_fixture.zig");
    var bytes: [768]u8 = undefined;
    try fixture.buildReferenceImage(&bytes, 0);
    const prefix = HEAP_OBJECT_SETUP ++ encoder.movImm32Prefix(.r8) ++ "\x05\x00\x00\x00" ++
        x86.XOR_EDX_EDX ++ STORE_HEAP_OBJECT_POINTER;
    const middle = encoder.leaRipPrefix(.rcx) ++ "\xe6\xef\xff\xff" ++ x86.XOR_ESI_ESI ++
        encoder.movRegToRm(.rdi, .rbp) ++ INIT_EMPTY_HEAP_OBJECT ++ x86.MOV_RSP_DISP8_RBP_PREFIX ++ "\x40\xe8\x10\x00\x00\x00";
    const tail = LOAD_HEAP_OBJECT_POINTER ++ x86.MOV_QWORD_RBP_PLUS_8_IMM32_PREFIX ++ "\x05\x00\x00\x00" ++
        x86.MOV_BYTE_AT_RAX_DISP8_IMM8_PREFIX ++ "\x05\x00";
    const code = prefix ++ middle ++ tail ++ padding.ELF_CONSUMER;
    @memcpy(bytes[544..][0..code.len], code);
    const ref: padding.Reference = .{
        .kind = .rip_relative,
        .source = 0x1000 + prefix.len,
        .file_offset = 544 + prefix.len,
        .target = 0,
        .instruction_length = 7,
        .code_remaining = code.len - prefix.len,
    };
    const index: intersections.Index = .{};
    const fields = (try heapMutationLengths(
        &bytes,
        ref,
        &index,
        5,
        20,
        &.{},
    )).?;
    try std.testing.expectEqual(@as(?usize, 544 + HEAP_OBJECT_SETUP.len + 2), fields.argument);
    try std.testing.expectEqual(@as(usize, 544 + prefix.len + middle.len + 8), fields.finalization.?.size);
    const edge: branch_index.DirectBranch = .{ .source = 0x1300, .target = ref.source };
    try std.testing.expect((try heapMutationLengths(
        &bytes,
        ref,
        &index,
        5,
        20,
        &.{edge},
    )) == null);
}

const compact_assign_prefix =
    "\x41\x56" ++ // push r14
    "\x41\x55" ++ // push r13
    "\x41\x54" ++ // push r12
    "\x49\x89\xf4" ++ // mov r12, rsi
    "\x55" ++ // push rbp
    "\x53" ++ // push rbx
    "\x48\x89\xfb" ++ // mov rbx, rdi
    "\x48\x89\xf7"; // mov rdi, rsi
const compact_assign_suffix =
    "\x48\x8b\x3b" ++ // mov rdi, QWORD PTR [rbx]
    "\x4c\x8b\x6b\x08" ++ // mov r13, QWORD PTR [rbx+0x8]
    "\x48\x89\xc5" ++ // mov rbp, rax
    "\x48\x8d\x43\x10" ++ // lea rax, [rbx+0x10]
    "\x48\x39\xc7"; // cmp rdi, rax

test "elf_relocation_patch: rejects assignment that calls strlen but copies a fixed count" {
    const fixture = @import("elf_fixture.zig");
    const fixed_copy =
        x86.MOV_EDX_IMM32_PREFIX ++ "\x05\x00\x00\x00" ++ // mov edx, 5
        "\x4c\x89\xe6" ++ // mov rsi, r12
        "\x48\x8b\x3b" ++ // mov rdi, [rbx]
        x86.CALL_REL32_PREFIX ++ "\x06\x00\x00\x00"; // call memcpy thunk
    const thunk = x86.JMP_INDIRECT_RIP_PREFIX ++ "\x00\x00\x00\x00";
    const prologue = compact_assign_prefix ++ x86.CALL_REL32_PREFIX;
    const continuation = compact_assign_suffix ++ fixed_copy;
    const body = prologue ++ "\x00\x00\x00\x00" ++ continuation ++ thunk ++ thunk;
    var bytes: [768]u8 = undefined;
    try fixture.buildCStringCandidate(&bytes, body, false, false);

    const body_offset = 564;
    const body_address = 0x1014;
    const first_thunk_offset = body_offset + body.len - 2 * thunk.len;
    const first_thunk_address = body_address + body.len - 2 * thunk.len;
    const strlen_slot = 0x3000;
    const memcpy_slot = 0x3008;
    std.mem.writeInt(i32, bytes[body_offset + prologue.len ..][0..4], continuation.len, .little);
    const strlen_displacement = strlen_slot - first_thunk_address - thunk.len;
    std.mem.writeInt(i32, bytes[first_thunk_offset + 2 ..][0..4], strlen_displacement, .little);
    const second_thunk_offset = first_thunk_offset + thunk.len;
    const second_thunk_address = first_thunk_address + thunk.len;
    std.mem.writeInt(
        i32,
        bytes[second_thunk_offset + 2 ..][0..4],
        memcpy_slot - second_thunk_address - thunk.len,
        .little,
    );
    const ref: padding.Reference = .{
        .kind = .rip_relative,
        .source = 0x1000,
        .file_offset = 544,
        .target = 0,
        .instruction_length = 7,
        .code_remaining = 20,
    };
    const imports: CStringImports = .{ .strlen = strlen_slot, .memcpy = memcpy_slot };
    const code = bytes[body_offset..][0..body.len];
    const strlen_call = directTarget(code, body_address, prologue.len - 1, .call).?;
    const memcpy_call = directTarget(code, body_address, prologue.len + 4 + continuation.len - 5, .call).?;
    try std.testing.expect(try elf.isImportThunk(&bytes, strlen_call, strlen_slot));
    try std.testing.expect(try elf.isImportThunk(&bytes, memcpy_call, memcpy_slot));
    try std.testing.expect(!try usesNullTerminatorWithImports(&bytes, ref, imports));
    try std.testing.expect(!try usesWideCStringAssign(&bytes, ref, imports, &.{}));
}

test "elf_relocation_patch: detects Lua field and global lookup thunks" {
    const elf_fixture = @import("elf_fixture.zig");
    const thunk_offset = 640;
    const thunk_address = 0x1000 + (thunk_offset - 544);
    const thunk = "\xf3\x0f\x1e\xfa\xff\x25\x00\x00\x00\x00";
    const field_slot: u64 = 0x3000;
    const global_slot: u64 = 0x3008;

    for ([_]bool{ true, false }) |is_field| {
        var bytes: [1024]u8 = undefined;
        try elf_fixture.buildCStringCandidate(&bytes, "\xc3", false, false);
        @memcpy(bytes[thunk_offset..][0..thunk.len], thunk);
        const slot = if (is_field) field_slot else global_slot;
        std.mem.writeInt(i32, bytes[thunk_offset + 6 ..][0..4], @intCast(slot - thunk_address - thunk.len), .little);

        const lea = if (is_field) encoder.leaRipPrefix(.rdx) else encoder.leaRipPrefix(.rsi);
        const call_disp: i32 = @intCast(@as(i64, thunk_address) - @as(i64, 0x1000 + 12));
        var disp_bytes: [4]u8 = undefined;
        std.mem.writeInt(i32, &disp_bytes, call_disp, .little);
        const caller = lea ++ "\x00\x00\x00\x00" ++ "\xe8" ++ disp_bytes;
        @memcpy(bytes[544..][0..caller.len], caller);

        const ref: padding.Reference = .{
            .kind = .rip_relative,
            .source = 0x1000,
            .file_offset = 544,
            .target = 0,
            .instruction_length = 7,
            .code_remaining = caller.len,
        };
        const imports: CStringImports = .{ .lua_setfield = field_slot, .lua_getglobal = global_slot };
        try std.testing.expect(try isLuaFieldLookup(&bytes, ref, imports));
        try std.testing.expect(!try isLuaFieldLookup(&bytes, ref, .{}));
    }
}

test "elf_relocation_patch: isComparisonLookup matches strcmp and memcmp" {
    const elf_fixture = @import("elf_fixture.zig");
    const thunk = x86.ENDBR64 ++ x86.JMP_INDIRECT_RIP_PREFIX ++ "\x00\x00\x00\x00";
    const thunk_offset: usize = 564;
    const thunk_address: u64 = 0x1014;
    const strcmp_slot: u64 = 0x4020;
    const memcmp_slot: u64 = 0x4028;

    for ([_]bool{ true, false }) |use_rdi| {
        var bytes: [1024]u8 = undefined;
        try elf_fixture.buildCStringCandidate(&bytes, "\xc3", false, false);
        @memcpy(bytes[thunk_offset..][0..thunk.len], thunk);
        const slot = if (use_rdi) strcmp_slot else memcmp_slot;
        std.mem.writeInt(i32, bytes[thunk_offset + 6 ..][0..4], @intCast(slot - thunk_address - thunk.len), .little);

        const lea = if (use_rdi) encoder.leaRipPrefix(.rdi) else encoder.leaRipPrefix(.rsi);
        const call_disp: i32 = @intCast(@as(i64, thunk_address) - @as(i64, 0x1000 + 12));
        var disp_bytes: [4]u8 = undefined;
        std.mem.writeInt(i32, &disp_bytes, call_disp, .little);
        const caller = lea ++ "\x00\x00\x00\x00" ++ "\xe8" ++ disp_bytes;
        @memcpy(bytes[544..][0..caller.len], caller);

        const ref: padding.Reference = .{
            .kind = .rip_relative,
            .source = 0x1000,
            .file_offset = 544,
            .target = 0,
            .instruction_length = 7,
            .code_remaining = caller.len,
        };
        const imports: CStringImports = .{ .strcmp = strcmp_slot, .memcmp = memcmp_slot };
        try std.testing.expect(try isComparisonLookup(&bytes, ref, imports));
        try std.testing.expect(!try isComparisonLookup(&bytes, ref, .{}));
    }
}

test "elf_relocation_patch: isComparisonLookup rejects STRING_COMPARE_PREFIX without memcmp continuation" {
    const elf_fixture = @import("elf_fixture.zig");
    const thunk = x86.ENDBR64 ++ x86.JMP_INDIRECT_RIP_PREFIX ++ "\x00\x00\x00\x00";
    const strlen_slot: u64 = 0x4020;
    const memcmp_slot: u64 = 0x4028;

    var bytes: [1024]u8 = undefined;
    try elf_fixture.buildCStringCandidate(&bytes, "\xc3", false, false);
    const thunk_offset: usize = 564;
    const thunk_address: u64 = 0x1014;
    @memcpy(bytes[thunk_offset..][0..thunk.len], thunk);
    std.mem.writeInt(i32, bytes[thunk_offset + 6 ..][0..4], @intCast(strlen_slot - thunk_address - thunk.len), .little);

    const wrapper_offset: usize = 600;
    const wrapper_address: u64 = 0x1038;
    const strlen_disp: i32 = @intCast(@as(i64, thunk_address) -
        @as(i64, wrapper_address + STRING_COMPARE_PREFIX.len + 5));
    var strlen_disp_bytes: [4]u8 = undefined;
    std.mem.writeInt(i32, &strlen_disp_bytes, strlen_disp, .little);
    const wrapper = STRING_COMPARE_PREFIX ++ "\xe8" ++ strlen_disp_bytes ++ "\xc3";
    @memcpy(bytes[wrapper_offset..][0..wrapper.len], wrapper);

    const call_disp: i32 = @intCast(@as(i64, wrapper_address) - @as(i64, 0x1000 + 12));
    var disp_bytes: [4]u8 = undefined;
    std.mem.writeInt(i32, &disp_bytes, call_disp, .little);
    const caller = encoder.leaRipPrefix(.rsi) ++ "\x00\x00\x00\x00" ++ "\xe8" ++ disp_bytes;
    @memcpy(bytes[544..][0..caller.len], caller);

    const ref: padding.Reference = .{
        .kind = .rip_relative,
        .source = 0x1000,
        .file_offset = 544,
        .target = 0,
        .instruction_length = 7,
        .code_remaining = caller.len,
    };
    try std.testing.expect(!try isComparisonLookup(&bytes, ref, .{ .strlen = strlen_slot, .memcmp = memcmp_slot }));
}

test "elf_relocation_patch: structurally recognizes strlen std::string wrappers and errorlog_string" {
    const elf_fixture = @import("elf_fixture.zig");
    const thunk = x86.ENDBR64 ++ x86.JMP_INDIRECT_RIP_PREFIX ++ "\x00\x00\x00\x00";
    const thunk_offset: usize = 564;
    const thunk_address: u64 = 0x1014;
    const strlen_slot: u64 = 0x4020;
    const errorlog_slot: u64 = 0x4028;

    // 1. Structural strlen wrapper with SSO address check ([r12+0x10]) after strlen.
    {
        const call_strlen_disp: i32 = @intCast(13);
        _ = call_strlen_disp;
        const wrapper_prefix =
            "\x41\x56" ++ // push r14
            "\x49\x89\xf6" ++ // mov r14, rsi
            "\x49\x89\xfc" ++ // mov r12, rdi
            "\x48\x89\xf7" ++ // mov rdi, rsi
            "\xe8"; // call rel32
        const wrapper_suffix =
            "\x48\x89\xc3" ++ // mov rbx, rax
            "\x49\x8d\x44\x24\x10" ++ // lea rax, [r12+0x10]
            "\xc3"; // ret
        const wrapper_len = wrapper_prefix.len + 4 + wrapper_suffix.len;
        var body: [wrapper_len + thunk.len]u8 = undefined;
        @memcpy(body[0..wrapper_prefix.len], wrapper_prefix);
        std.mem.writeInt(
            i32,
            body[wrapper_prefix.len..][0..4],
            @intCast(@as(i64, @intCast(wrapper_len)) - @as(i64, @intCast(wrapper_prefix.len + 4))),
            .little,
        );
        @memcpy(body[wrapper_prefix.len + 4 ..][0..wrapper_suffix.len], wrapper_suffix);
        @memcpy(body[wrapper_len..][0..thunk.len], thunk);
        const stub_address = thunk_address + wrapper_len;
        std.mem.writeInt(
            i32,
            body[wrapper_len + 6 ..][0..4],
            @intCast(strlen_slot - stub_address - thunk.len),
            .little,
        );

        var bytes: [1024]u8 = undefined;
        try elf_fixture.buildCStringCandidate(&bytes, &body, false, false);

        const call_wrapper_disp: i32 = @intCast(@as(i64, thunk_address) - @as(i64, 0x1000 + 12));
        var wrapper_disp_bytes: [4]u8 = undefined;
        std.mem.writeInt(i32, &wrapper_disp_bytes, call_wrapper_disp, .little);
        const caller = encoder.leaRipPrefix(.rsi) ++ "\x00\x00\x00\x00" ++ "\xe8" ++ wrapper_disp_bytes;
        @memcpy(bytes[544..][0..caller.len], caller);

        const ref: padding.Reference = .{
            .kind = .rip_relative,
            .source = 0x1000,
            .file_offset = 544,
            .target = 0,
            .instruction_length = 7,
            .code_remaining = caller.len,
        };
        try std.testing.expect(try usesNullTerminatorWithImports(&bytes, ref, .{ .strlen = strlen_slot }));
        try std.testing.expect(!try usesNullTerminatorWithImports(&bytes, ref, .{}));
    }

    // 2. Direct lea rdi -> errorlog_string@plt consumer.
    {
        var bytes: [1024]u8 = undefined;
        try elf_fixture.buildCStringCandidate(&bytes, "\xc3", false, false);
        @memcpy(bytes[thunk_offset..][0..thunk.len], thunk);
        std.mem.writeInt(
            i32,
            bytes[thunk_offset + 6 ..][0..4],
            @intCast(errorlog_slot - thunk_address - thunk.len),
            .little,
        );

        const call_disp: i32 = @intCast(@as(i64, thunk_address) - @as(i64, 0x1000 + 12));
        var disp_bytes: [4]u8 = undefined;
        std.mem.writeInt(i32, &disp_bytes, call_disp, .little);
        const caller = encoder.leaRipPrefix(.rdi) ++ "\x00\x00\x00\x00" ++ "\xe8" ++ disp_bytes;
        @memcpy(bytes[544..][0..caller.len], caller);

        const ref: padding.Reference = .{
            .kind = .rip_relative,
            .source = 0x1000,
            .file_offset = 544,
            .target = 0,
            .instruction_length = 7,
            .code_remaining = caller.len,
        };
        try std.testing.expect(try isProtectedConsumer(
            &bytes,
            ref,
            .{ .errorlog_string = errorlog_slot },
        ));
        try std.testing.expect(!try usesNullTerminatorWithImports(
            &bytes,
            ref,
            .{ .errorlog_string = errorlog_slot },
        ));
        try std.testing.expect(!try isProtectedConsumer(&bytes, ref, .{}));
    }

    // 3. Backward jump to errorlog_string@plt.
    {
        var bytes: [1024]u8 = undefined;
        const body = "\xe8\x00\x00\x00\x00" ++ thunk ++ encoder.leaRipPrefix(.rdi) ++ "\x00\x00\x00\x00\xeb\x00";
        try elf_fixture.buildCStringCandidate(&bytes, body, false, false);
        const target_thunk_offset = 564 + 5;
        const target_thunk_address = 0x1014 + 5;
        @memcpy(bytes[target_thunk_offset..][0..thunk.len], thunk);
        std.mem.writeInt(
            i32,
            bytes[target_thunk_offset + 6 ..][0..4],
            @intCast(errorlog_slot - target_thunk_address - thunk.len),
            .little,
        );
        const call_to_target: i32 = @intCast(@as(i64, target_thunk_address) - @as(i64, 0x1014 + 5));
        std.mem.writeInt(i32, bytes[564 + 1 ..][0..4], call_to_target, .little);
        const lea_offset = 564 + 5 + thunk.len;
        const lea_address = 0x1014 + 5 + thunk.len;
        const caller = encoder.leaRipPrefix(.rdi) ++ "\x00\x00\x00\x00";
        @memcpy(bytes[lea_offset..][0..caller.len], caller);
        const back_disp: i8 = @intCast(@as(i64, 0x1014) - @as(i64, lea_address + caller.len + 2));
        bytes[lea_offset + caller.len] = 0xeb;
        bytes[lea_offset + caller.len + 1] = @bitCast(back_disp);

        const ref: padding.Reference = .{
            .kind = .rip_relative,
            .source = lea_address,
            .file_offset = lea_offset,
            .target = 0,
            .instruction_length = 7,
            .code_remaining = caller.len + 2,
        };
        try std.testing.expect(try isProtectedConsumer(
            &bytes,
            ref,
            .{ .errorlog_string = errorlog_slot },
        ));
        try std.testing.expect(!try usesNullTerminatorWithImports(
            &bytes,
            ref,
            .{ .errorlog_string = errorlog_slot },
        ));
    }

    // 4. Reject indirect fixed-count copy (mov ecx, 5; mov edx, ecx; call memcpy) and unverified conditional branch.
    {
        const bad_copy_prefix =
            "\x49\x89\xfc" ++ // mov r12, rdi
            "\x48\x89\xf7" ++ // mov rdi, rsi
            "\xe8"; // call strlen
        const bad_copy_suffix =
            "\x48\x89\xc3" ++ // mov rbx, rax
            "\x49\x8d\x44\x24\x10" ++ // lea rax, [r12+0x10]
            "\xb9\x05\x00\x00\x00" ++ // mov ecx, 5
            "\x89\xca" ++ // mov edx, ecx
            "\xe8\x00\x00\x00\x00"; // call memcpy
        const body_len = bad_copy_prefix.len + 4 + bad_copy_suffix.len;
        var body: [body_len + thunk.len]u8 = undefined;
        @memcpy(body[0..bad_copy_prefix.len], bad_copy_prefix);
        std.mem.writeInt(
            i32,
            body[bad_copy_prefix.len..][0..4],
            @intCast(@as(i64, @intCast(body_len)) - @as(i64, @intCast(bad_copy_prefix.len + 4))),
            .little,
        );
        @memcpy(body[bad_copy_prefix.len + 4 ..][0..bad_copy_suffix.len], bad_copy_suffix);
        @memcpy(body[body_len..][0..thunk.len], thunk);
        const stub_address = thunk_address + body_len;
        std.mem.writeInt(
            i32,
            body[body_len + 6 ..][0..4],
            @intCast(strlen_slot - stub_address - thunk.len),
            .little,
        );
        var bytes: [1024]u8 = undefined;
        try elf_fixture.buildCStringCandidate(&bytes, &body, false, false);
        const call_wrapper_disp: i32 = @intCast(@as(i64, thunk_address) - @as(i64, 0x1000 + 12));
        var wrapper_disp_bytes: [4]u8 = undefined;
        std.mem.writeInt(i32, &wrapper_disp_bytes, call_wrapper_disp, .little);
        const caller = encoder.leaRipPrefix(.rsi) ++ "\x00\x00\x00\x00" ++ "\xe8" ++ wrapper_disp_bytes;
        @memcpy(bytes[544..][0..caller.len], caller);
        const ref: padding.Reference = .{
            .kind = .rip_relative,
            .source = 0x1000,
            .file_offset = 544,
            .target = 0,
            .instruction_length = 7,
            .code_remaining = caller.len,
        };
        try std.testing.expect(!try usesNullTerminatorWithImports(&bytes, ref, .{ .strlen = strlen_slot }));
    }
}

test "elf_relocation_patch: CStringCache distinguishes different CStringImports sets" {
    const elf_fixture = @import("elf_fixture.zig");
    const slot_address: u64 = 0x3000;
    const thunk_address: u64 = 0x1014;
    var thunk = (x86.JMP_INDIRECT_RIP_PREFIX ++ "\x00\x00\x00\x00").*;
    std.mem.writeInt(i32, thunk[2..6], @intCast(slot_address - thunk_address - thunk.len), .little);
    var bytes: [1024]u8 = undefined;
    try elf_fixture.buildCStringCandidate(&bytes, &thunk, false, false);
    const ref: padding.Reference = .{
        .kind = .rip_relative,
        .source = 0x1000,
        .file_offset = 544,
        .target = 0,
        .instruction_length = 7,
        .code_remaining = 12,
    };

    var cache: CStringCache = .{};
    defer cache.deinit(std.testing.allocator);
    try std.testing.expect(try usesNullTerminatorWithImportsCached(
        &cache,
        std.testing.allocator,
        &bytes,
        ref,
        .{ .checked_append = slot_address },
    ));
    try std.testing.expect(!try usesNullTerminatorWithImportsCached(
        &cache,
        std.testing.allocator,
        &bytes,
        ref,
        .{},
    ));
}

test "elf_relocation_patch: tracks C-string literal loaded into callee-saved register before mov rsi" {
    const elf_fixture = @import("elf_fixture.zig");
    const slot_address: u64 = 0x3000;
    const thunk_address: u64 = 0x1014;
    var thunk = (x86.JMP_INDIRECT_RIP_PREFIX ++ "\x00\x00\x00\x00").*;
    std.mem.writeInt(i32, thunk[2..6], @intCast(slot_address - thunk_address - thunk.len), .little);
    var bytes: [1024]u8 = undefined;
    try elf_fixture.buildCStringCandidate(&bytes, &thunk, false, false);

    // lea r12, [rip+0] (7) + mov rsi, r12 (3) + call 0x1014 (5) + pop r12 (2) + ret (1) = 18 bytes
    const call_disp: i32 = @intCast(@as(i64, @intCast(thunk_address)) - @as(i64, 0x1000 + 15));
    var disp_bytes: [4]u8 = undefined;
    std.mem.writeInt(i32, &disp_bytes, call_disp, .little);
    const caller =
        "\x4c\x8d\x25\x00\x00\x00\x00" ++ // lea r12, [rip+0]
        "\x4c\x89\xe6" ++ // mov rsi, r12
        "\xe8" ++ disp_bytes ++ // call thunk
        "\x41\x5c" ++ // pop r12
        "\xc3"; // ret
    @memcpy(bytes[544..][0..caller.len], caller);

    const ref: padding.Reference = .{
        .kind = .rip_relative,
        .source = 0x1000,
        .file_offset = 544,
        .target = 0,
        .instruction_length = 7,
        .code_remaining = caller.len,
    };
    try std.testing.expect(try usesNullTerminatorWithImports(&bytes, ref, .{ .checked_append = slot_address }));

    // When r12 is read after the call before being overwritten, the surviving alias is rejected
    // even when a shared callee cache already marked the target as recognized.
    var cache: CStringCache = .{};
    defer cache.deinit(std.testing.allocator);
    try std.testing.expect(try usesNullTerminatorWithImportsCached(
        &cache,
        std.testing.allocator,
        &bytes,
        ref,
        .{ .checked_append = slot_address },
    ));
    const unsafe_addr: u64 = 0x1020;
    const unsafe_off: usize = 544 + 32;
    const unsafe_disp: i32 = @intCast(@as(i64, @intCast(thunk_address)) - @as(i64, @intCast(unsafe_addr + 15)));
    var unsafe_disp_bytes: [4]u8 = undefined;
    std.mem.writeInt(i32, &unsafe_disp_bytes, unsafe_disp, .little);
    const unsafe_caller =
        "\x4c\x8d\x25\x00\x00\x00\x00" ++ // lea r12, [rip+0]
        "\x4c\x89\xe6" ++ // mov rsi, r12
        "\xe8" ++ unsafe_disp_bytes ++ // call thunk
        "\x4c\x89\xe6" ++ // mov rsi, r12 (reads surviving alias)
        "\xc3"; // ret
    @memcpy(bytes[unsafe_off..][0..unsafe_caller.len], unsafe_caller);
    const unsafe_ref: padding.Reference = .{
        .kind = .rip_relative,
        .source = unsafe_addr,
        .file_offset = unsafe_off,
        .target = 0,
        .instruction_length = 7,
        .code_remaining = unsafe_caller.len,
    };
    try std.testing.expect(!try usesNullTerminatorWithImports(&bytes, unsafe_ref, .{ .checked_append = slot_address }));
    try std.testing.expect(!try usesNullTerminatorWithImportsCached(
        &cache,
        std.testing.allocator,
        &bytes,
        unsafe_ref,
        .{ .checked_append = slot_address },
    ));
}

test "elf_relocation_patch: ostreamLengthOperand accepts mov edx separated from lea rsi by unrelated instructions" {
    const elf_fixture = @import("elf_fixture.zig");
    const slot_address: u64 = 0x3000;
    const thunk_address: u64 = 0x1014;
    var thunk = (x86.JMP_INDIRECT_RIP_PREFIX ++ "\x00\x00\x00\x00").*;
    std.mem.writeInt(i32, thunk[2..6], @intCast(slot_address - thunk_address - thunk.len), .little);
    var bytes: [1024]u8 = undefined;
    try elf_fixture.buildCStringCandidate(&bytes, &thunk, false, false);

    // mov edx, 5 (5) + mov rdi, rbx (3) + lea rsi, [rip+0] (7) + call thunk (5) + ret (1) = 21 bytes
    const caller_addr: u64 = 0x1020;
    const caller_off: usize = 544 + 32;
    const call_disp: i32 = @intCast(@as(i64, @intCast(thunk_address)) - @as(i64, @intCast(caller_addr + 20)));
    var disp_bytes: [4]u8 = undefined;
    std.mem.writeInt(i32, &disp_bytes, call_disp, .little);
    const caller =
        x86.MOV_EDX_IMM32_PREFIX ++ "\x05\x00\x00\x00" ++ // mov edx, 5
        "\x48\x89\xdf" ++ // mov rdi, rbx
        "\x48\x8d\x35\x00\x00\x00\x00" ++ // lea rsi, [rip+0]
        "\xe8" ++ disp_bytes ++ // call thunk
        "\xc3"; // ret
    @memcpy(bytes[caller_off..][0..caller.len], caller);

    const ref: padding.Reference = .{
        .kind = .rip_relative,
        .source = caller_addr + 8,
        .file_offset = caller_off + 8,
        .target = 0,
        .instruction_length = 7,
        .code_remaining = caller.len - 8,
        .preceding_edx_distance = 8,
    };
    const edit = (try ostreamLengthOperand(
        &bytes,
        ref,
        5,
        slot_address,
        &.{},
    )).?;
    try std.testing.expectEqual(@as(usize, caller_off + 1), edit.file_offset);
    try std.testing.expectEqual(caller_addr + 1, edit.address);

    // A branch entering between mov edx and lea rsi must still be rejected.
    const branch = [_]branch_index.DirectBranch{.{ .source = 0x1050, .target = caller_addr + 5 }};
    try std.testing.expect((try ostreamLengthOperand(
        &bytes,
        ref,
        5,
        slot_address,
        &branch,
    )) == null);
}
