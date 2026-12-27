//! Recognizes short translations of GCC heap-backed std::string assembly.

const std = @import("std");
const BranchIndex = @import("../common/branch_index.zig").BranchIndex;
const x86 = @import("../x86/x86_constants.zig");
const decoder = @import("../x86/x86_decoder.zig");
const encoder = @import("../x86/x86_encoder.zig");
const registers = @import("../x86/x86_registers.zig");
const elf = @import("elf.zig");
const function_cfg = @import("elf_function_cfg.zig");
const Gpr = registers.Gpr;
const Xmm = registers.Xmm;
const Dictionary = @import("../../dictionary/Dictionary.zig");
const assembled = @import("../common/assembled_strings.zig");
const executable_layout = @import("../common/executable_layout.zig");

pub const PAYLOAD_SIZE = 16;
const MAX_BODY_SIZE = 192;
const MAX_GUARDED_BODY_SIZE = 256;
const MAX_ALLOCATION_SIZE = 192;
const MAX_GUARDED_PARAGRAPH_ALLOCATION = 224;
const MAX_GUARDED_PARAGRAPH_BODY = 320;
const ALLOCATION =
    "\x48\x89\x1c\x24" ++ // mov QWORD PTR [rsp], rbx
    x86.CALL_REL32_PREFIX; // call rel32
const CALL_SIZE = 5;
const DIRECT_ALLOCATION_END = 2 * CALL_SIZE;
const LOAD_OFFSET = 14;
const SIMD_LOAD_INSTRUCTION_SIZE = 8;
const FIELD_SIZE = 4;
const JUMP_SIZE = 5;
const CHUNK_CODE_SIZE = x86.MOVDQU_XMM0_RIP_PREFIX.len + FIELD_SIZE +
    x86.MOVUPS_RAX_DISP32_XMM0_PREFIX.len + FIELD_SIZE;
const COMPARE_RDI_SIZE = 3;
const PARAGRAPH_OBJECT_GUARD_SIZE = x86.LEA_R11_RSP_DISP32_PREFIX.len + FIELD_SIZE +
    encoder.cmpReg(.rsi, .r11).len + x86.NEAR_CONDITIONAL_JUMP_SIZE;
const NOTIFICATION_PROLOGUE =
    x86.ENDBR64 ++ // endbr64
    "\x41\x57" ++ // push r15
    "\x41\x56" ++ // push r14
    "\x41\x55" ++ // push r13
    "\x41\x54" ++ // push r12
    "\x55" ++ // push rbp
    "\x53" ++ // push rbx
    "\x48\x81\xec\xb8\x00\x00\x00" ++ // sub rsp, 0xb8
    "\x44\x0f\xb6\x25"; // movzx r12d, BYTE PTR [rip + disp32] (operand follows)
const NOTIFICATION_ARGUMENT_CHECKS =
    "\x64\x48\x8b\x04\x25\x28\x00\x00\x00" ++ // mov rax, QWORD PTR fs:0x28
    "\x48\x89\x84\x24\xa8\x00\x00\x00" ++ // mov QWORD PTR [rsp+0xa8], rax
    "\x31\xc0" ++ // xor eax, eax
    "\x45\x84\xe4" ++ // test r12b, r12b
    "\x74"; // je rel8
const NOTIFICATION_READS_EVENT_AND_LENGTH =
    "\x48\x0f\xbf\x02" ++ // movsx rax, WORD PTR [rdx]
    "\x48\x89\xd5" ++ // mov rbp, rdx
    "\x66\x3d\x63\x01" ++ // cmp ax, 0x163
    "\x77"; // ja rel8
const NOTIFICATION_STRING_LENGTH =
    "\x48\x83\x7e\x08\x00" ++ // cmp QWORD PTR [rsi+0x8], 0x0
    "\x49\x89\xf7" ++ // mov r15, rsi
    x86.JE_REL32_PREFIX; // je rel32
const consumers = [_][]const u8{
    "_ZN17curses_text_boxst13add_paragraphERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEi",
    "_ZN9graphicst5addstERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE13justificationi",
    "_ZN9graphicst10addst_flagERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE13justificationij",
};

const CapacityStore = struct { offset: usize, size: usize };

const DeferredAllocation = struct {
    call_offset: usize,
    skip_target: u64,
    object_displacement: i64,
    target: u64 = 0,
};

const MenuTail = struct { offset: usize, width: usize };

/// Recognized heap-allocated ELF string construction candidate eligible for relocation.
pub const Candidate = struct {
    block: u64,
    address: u64,
    span: usize,
    load_file_offset: usize,
    length_file_offset: usize,
    original: []const u8,
    capacity_store: ?CapacityStore = null,
    late_length_store: ?CapacityStore = null,
    guarded_paragraph: ?i32 = null,
    paragraph_tail: ?CapacityStore = null,
    growable: bool = false,
    deferred_allocation: ?DeferredAllocation = null,
    rep_copy: bool = false,
    menu: ?MenuShape = null,
    sso_allocator: ?u64 = null,
    general_sso_allocator: ?u64 = null,
    inline_paragraph: ?InlineParagraph = null,
    sso_immediate: bool = false,
    sso_dword_store: ?u64 = null,
    inline_object: ?i32 = null,
    inline_frame: bool = false,
    inline_dialogue: bool = false,
    general_sso: bool = false,
    inline_length_size: usize = 0,
    dialogue_heap: ?DialogueHeap = null,
    general_heap: ?GeneralHeap = null,
    preserve_rcx: bool = false,
    blocked: bool = false,
};

/// Returns the size of a stub that copies the translation including its NUL.
pub fn stubSize(candidate: Candidate, length: usize) usize {
    if (candidate.dialogue_heap != null)
        return DIALOGUE_STUB_HEAD + DIALOGUE_FIELDS_SIZE + copyStubSize(length) + DIALOGUE_STUB_TAIL;
    if (candidate.general_heap != null) return GENERAL_HEAP_STUB_SIZE;
    if (candidate.inline_object != null) {
        const length_size = if (candidate.inline_length_size != 0)
            candidate.inline_length_size
        else
            inlineLengthPrefix(candidate.inline_frame).len + 2 * FIELD_SIZE;
        const fallback = if (candidate.general_sso)
            if (length >= PAYLOAD_SIZE)
                generalSsoHeapFallback(candidate.inline_frame, length_size)
            else
                generalSsoFallback(candidate.inline_frame, length_size, length)
        else
            inlineFallback(candidate.inline_frame, length_size);
        return fallback + candidate.span + JUMP_SIZE;
    }
    const copy_store = candidate.late_length_store orelse candidate.capacity_store;
    const capacity_size = if (copy_store) |store|
        store.size
    else
        x86.MOV_QWORD_RSP_PLUS_16_IMM32_PREFIX.len + FIELD_SIZE;
    const allocation_size: usize = if (candidate.deferred_allocation != null and length > candidate.original.len)
        DIRECT_ALLOCATION_END
    else
        0;
    const guard_size: usize = if (candidate.guarded_paragraph != null)
        PARAGRAPH_OBJECT_GUARD_SIZE + JUMP_SIZE + if (candidate.paragraph_tail) |tail| tail.size else capacity_size
    else
        0;
    const copy_len = if (candidate.preserve_rcx) @max(length, PAYLOAD_SIZE - 1) else length;
    return copyStubSize(copy_len) + capacity_size + allocation_size + guard_size;
}

const ScalarChunk = struct {
    width: usize,
    load: []const u8,
    store: []const u8,
};

const SCALAR_CHUNKS = [_]ScalarChunk{
    .{ .width = 8, .load = x86.MOV_RCX_RIP_PREFIX, .store = x86.MOV_RAX_DISP8_RCX_PREFIX },
    .{ .width = 4, .load = x86.MOV_ECX_RIP_PREFIX, .store = x86.MOV_RAX_DISP8_ECX_PREFIX },
    .{ .width = 2, .load = x86.MOV_CX_RIP_PREFIX, .store = x86.MOV_RAX_DISP8_CX_PREFIX },
    .{ .width = 1, .load = x86.MOV_CL_RIP_PREFIX, .store = x86.MOV_RAX_DISP8_CL_PREFIX },
};

/// Returns the size of a bounded copy and its return jump.
pub fn copyStubSize(length: usize) usize {
    const count = length + 1;
    if (count < PAYLOAD_SIZE) {
        var size: usize = JUMP_SIZE;
        for (SCALAR_CHUNKS) |chunk| {
            if (count & chunk.width != 0) size += chunk.load.len + FIELD_SIZE + chunk.store.len + 1;
        }
        return size;
    }
    const chunks = length / PAYLOAD_SIZE + 1;
    return chunks * CHUNK_CODE_SIZE + JUMP_SIZE;
}

const Assembly = struct {
    end: usize,
    length_offset: usize,
    call_offset: usize,
    length_store: CapacityStore,
    consumer: u64,
    capacity_store: CapacityStore,
    paragraph_tail: ?CapacityStore = null,
    late_length_store: ?CapacityStore = null,
    object_displacement: i64,
};

/// Finds the first vector load after bounded tail stores or register setup.
fn findHeadLoad(
    code: []const u8,
    address: u64,
    original_length: u32,
    start: usize,
) ?usize {
    var cursor = start;
    for (0..8) |_| {
        if (cursor >= code.len) return null;
        const tail = code[cursor..];
        if (std.mem.startsWith(u8, tail, x86.MOVDQA_XMM0_RIP_PREFIX))
            return if (tail.len >= SIMD_LOAD_INSTRUCTION_SIZE) cursor else null;
        const instruction = decoder.decode(tail, address + cursor) catch return null;
        if (instruction.flow != .next or instruction.effects.registers_written & Gpr.maskOf(&.{ .rax, .rsp }) != 0 or instruction.vector.accessed != 0 or !safeInstruction(instruction, tail, original_length)) return null;
        cursor += instruction.length;
    }
    return null;
}

/// Verifies the initial vector store and final heap string fields.
fn matchBody(
    code: []const u8,
    address: u64,
    original_length: u32,
    load_offset: usize,
    notification: bool,
) ?Assembly {
    var cursor = load_offset + SIMD_LOAD_INSTRUCTION_SIZE;
    var stores_head = false;
    var object: ?i64 = null;
    var pointer_offset: usize = 0;
    var original_vector_live = true;
    while (cursor < code.len) {
        const tail = code[cursor..];
        if (stackOperand(tail, x86.MOV_REG_TO_RM_OPCODE, Gpr.rax.encoding())) |pointer| {
            if (object != null or pointer.displacement < 0) return null;
            object = pointer.displacement;
            pointer_offset = cursor;
        } else if (stackOperand(tail, x86.MOV_IMM_TO_RM_OPCODE, 0) != null) {
            if (!stores_head) return null;
            const displacement = object orelse return null;
            var shape = matchObject(
                tail,
                address + cursor,
                cursor,
                original_length,
                displacement,
            ) orelse return null;
            const pointer = stackOperand(code[pointer_offset..], x86.MOV_REG_TO_RM_OPCODE, Gpr.rax.encoding()).?;
            if (shape.late_length_store == null and shape.paragraph_tail == null and pointer_offset + pointer.size == cursor)
                shape.end = pointer_offset;
            return shape;
        }

        const instruction = decoder.decode(tail, address + cursor) catch return null;
        if (instruction.flow != .next or instruction.effects.registers_written & (Gpr.rax.mask() | Gpr.rsp.mask()) != 0)
            return null;
        if (std.mem.startsWith(u8, tail, x86.MOVUPS_AT_RAX_XMM0)) {
            if (stores_head) return null;
            stores_head = true;
        } else {
            const installs_pointer = stackOperand(tail, x86.MOV_REG_TO_RM_OPCODE, Gpr.rax.encoding()) != null;
            if (!installs_pointer and !safeInstruction(instruction, tail, original_length) and !(notification and (stackOperand(tail, x86.LEA_OPCODE, Gpr.rsi.encoding()) != null or stackOperand(tail, x86.LEA_OPCODE, Gpr.rdx.encoding()) != null))) return null;
            if (original_vector_live and instruction.vector.accessed & Xmm.xmm0.mask() != 0) {
                // A subsequent independent load can reuse XMM0 once the head was written.
                if (!stores_head or instruction.vector.load_register != Xmm.xmm0.slot()) return null;
                original_vector_live = false;
            }
        }
        cursor += instruction.length;
    }
    return null;
}

/// Allows only register bookkeeping, constant loads, and stores beyond the translated head.
fn safeInstruction(instruction: decoder.Instruction, code: []const u8, original_length: u32) bool {
    const effects = instruction.effects;
    if (effects.writes_memory) {
        return effects.memory_base == Gpr.rax.slot() and effects.displacement >= PAYLOAD_SIZE and effects.displacement + effects.memory_width <= @as(i64, original_length) + 1 and (effects.immediate_source or effects.source_register != 0 or instruction.vector.store_register != 0);
    }
    return instruction.vector.load_register != 0 or std.mem.startsWith(u8, code, encoder.leaRipPrefix(.rdi)) or (effects.destination_register != 0 and (effects.immediate_source or effects.source_register != 0 or effects.zero_source or stackOperand(code, x86.MOV_RM_TO_REG_OPCODE, Gpr.rsi.encoding()) != null));
}

const StackStore = struct { displacement: i64, size: usize };

/// Decodes a 64-bit stack operand with no index and the expected ModRM register.
fn stackOperand(code: []const u8, opcode: u8, register: u8) ?StackStore {
    return stackOperandWithRex(code, 0x48, opcode, register);
}

/// Decodes an RSP-relative operand with the specified register extension.
fn stackOperandWithRex(code: []const u8, rex: u8, opcode: u8, register: u8) ?StackStore {
    if (code.len < 4 or code[0] != rex or code[1] != opcode or code[3] != x86.RSP_SIB) return null;
    if ((code[2] >> 3) & 7 != register) return null;
    const displacement_size: usize = switch (code[2] & 0xc7) {
        0x04 => 0,
        0x44 => 1,
        0x84 => 4,
        else => return null,
    };
    if (code.len < 4 + displacement_size) return null;
    const displacement: i64 = switch (displacement_size) {
        0 => 0,
        1 => @as(i8, @bitCast(code[4])),
        4 => std.mem.readInt(i32, code[4..8], .little),
        else => unreachable,
    };
    return .{ .displacement = displacement, .size = 4 + displacement_size };
}

/// Permits only literal vector loads and bounded output stores around the paragraph fields.
fn paragraphVectorInstruction(
    code: []const u8,
    address: u64,
    original_length: u32,
) ?decoder.Instruction {
    const instruction = decoder.decode(code, address) catch return null;
    if (instruction.flow != .next or instruction.effects.registers_written != 0) return null;
    const vector = instruction.vector;
    if (vector.store_register == Xmm.xmm0.slot() and safeInstruction(instruction, code, original_length))
        return instruction;
    if (vector.load_register == Xmm.xmm0.slot() and instruction.rip_relative_address != null)
        return instruction;
    return null;
}

/// Checks the stored pointer, capacity, length, and following direct call.
fn matchObject(
    code: []const u8,
    address: u64,
    start: usize,
    original_length: u32,
    object: i64,
) ?Assembly {
    const capacity = stackOperand(code, x86.MOV_IMM_TO_RM_OPCODE, 0) orelse return null;
    const capacity_end = capacity.size + FIELD_SIZE;
    var length_start = capacity_end;
    if (capacity.displacement != object + 16 or code.len < length_start or std.mem.readInt(u32, code[capacity.size..][0..FIELD_SIZE], .little) != original_length) return null;
    // GCC can schedule the last vector loads and stores around both object fields.
    while (length_start < code.len and stackOperand(code[length_start..], x86.MOV_IMM_TO_RM_OPCODE, 0) == null) {
        const instruction = paragraphVectorInstruction(
            code[length_start..],
            address + length_start,
            original_length,
        ) orelse return null;
        length_start += instruction.length;
    }
    const length = stackOperand(code[length_start..], x86.MOV_IMM_TO_RM_OPCODE, 0) orelse return null;
    const length_operand = length_start + length.size;
    const length_end = length_operand + FIELD_SIZE;
    if (length.displacement != object + 8 or code.len < length_end or std.mem.readInt(u32, code[length_operand..][0..FIELD_SIZE], .little) != original_length) return null;
    var call = length_end;
    var tail: ?CapacityStore = null;
    while (call < code.len and code[call] != x86.CALL_REL32_OPCODE) {
        const instruction = paragraphVectorInstruction(code[call..], address + call, original_length) orelse
            return null;
        tail = if (instruction.vector.store_register != 0 and instruction.length >= JUMP_SIZE)
            .{ .offset = start + call, .size = instruction.length }
        else
            null;
        call += instruction.length;
    }
    if (code.len < call + CALL_SIZE or (call != length_end and tail == null)) return null;
    const consumer = decoder.decode(code[call..], address + call) catch return null;
    return .{
        .end = start + if (tail != null) call else if (length_start == capacity_end) @as(usize, 0) else length_start,
        .object_displacement = object,
        .length_offset = start + length_operand,
        .call_offset = start + call,
        .paragraph_tail = tail,
        .length_store = .{ .offset = start + length_start, .size = length.size + FIELD_SIZE },
        .consumer = consumer.branch_target orelse return null,
        .capacity_store = .{ .offset = start, .size = capacity_end },
        .late_length_store = if (length_start != capacity_end)
            .{ .offset = start + length_start, .size = length.size + FIELD_SIZE }
        else
            null,
    };
}

/// Checks that the terminator byte was written as zero and survives the remaining stores.
fn hasExplicitTerminator(code: []const u8, address: u64, length: usize) bool {
    var cursor: usize = 0;
    var zero = false;
    while (cursor < code.len) {
        const tail = code[cursor..];
        const instruction = decoder.decode(tail, address + cursor) catch return false;
        const effects = instruction.effects;
        if (instruction.flow != .next or effects.registers_written & Gpr.rax.mask() != 0) return false;
        if (effects.writes_memory and effects.memory_base == Gpr.rax.slot() and effects.displacement <= length and effects.displacement + effects.memory_width > length) {
            zero = effects.displacement == length and effects.memory_width == 1 and effects.immediate_source and tail[instruction.length - 1] == 0;
        }
        cursor += instruction.length;
    }
    return zero;
}

/// Confirms that the sized delete reads the same pointer and computes its size from capacity.
fn sizedDeleteTarget(code: []const u8, address: u64, object_displacement: i64) ?u64 {
    return sizedDeleteTargetWithInlineBuffer(
        code,
        address,
        object_displacement,
        Gpr.rbx.mask(),
        false,
    );
}

/// Verifies a sized delete with a proved inline-buffer register and optional join padding.
fn sizedDeleteTargetWithInlineBuffer(
    code: []const u8,
    address: u64,
    object_displacement: i64,
    inline_buffers: u16,
    allow_padding: bool,
) ?u64 {
    const pointer = stackOperand(code, x86.MOV_RM_TO_REG_OPCODE, Gpr.rdi.encoding()) orelse return null;
    if (pointer.displacement != object_displacement) return null;
    const compare = code[pointer.size..];
    if (compare.len < COMPARE_RDI_SIZE or (compare[0] != 0x48 and compare[0] != 0x4c) or compare[1] != x86.CMP_REG_TO_RM_OPCODE or compare[2] & 0xc7 != 0xc7) return null;
    const inline_slot = ((compare[2] >> 3) & 7) + @as(u8, if (compare[0] == 0x4c) 8 else 0) + 1;
    if (inline_buffers & registers.registerBit(inline_slot) == 0) return null;
    const skip = pointer.size + COMPARE_RDI_SIZE;
    if (code.len < skip + 2 or code[skip] != x86.JE_REL8_OPCODE) return null;
    const capacity_start = skip + 2;
    const capacity = stackOperand(code[capacity_start..], x86.MOV_RM_TO_REG_OPCODE, Gpr.rax.encoding()) orelse
        return null;
    if (capacity.displacement != object_displacement + 16) return null;
    const size_setup = capacity_start + capacity.size;
    if (!std.mem.startsWith(u8, code[size_setup..], x86.LEA_RSI_RAX_PLUS_ONE)) return null;
    const call = size_setup + x86.LEA_RSI_RAX_PLUS_ONE.len;
    const after_call = call + CALL_SIZE;
    if (code.len < after_call or code[call] != x86.CALL_REL32_OPCODE) return null;
    const skip_target = capacity_start + @as(usize, code[skip + 1]);
    if (skip_target != after_call) {
        if (!allow_padding or skip_target < after_call or skip_target > code.len) return null;
        const padding = code[after_call..skip_target];
        if (!(padding.len == 1 and padding[0] == x86.NOP_OPCODE) and !std.mem.eql(u8, padding, x86.NOP_7_BYTES)) return null;
    }
    const instruction = decoder.decode(code[call..], address + call) catch return null;
    return instruction.branch_target;
}

/// Rejects escapes of the allocation and requires register setup for the object argument.
fn setsObjectArgument(code: []const u8, address: u64, require_rbp: bool) bool {
    var cursor: usize = 0;
    var sets_rsi = false;
    while (cursor < code.len) {
        const instruction = decoder.decode(code[cursor..], address + cursor) catch return false;
        const effects = instruction.effects;
        if (effects.registers_read & Gpr.rax.mask() != 0 and stackOperand(code[cursor..], x86.MOV_REG_TO_RM_OPCODE, Gpr.rax.encoding()) == null and (!effects.writes_memory or effects.memory_base != Gpr.rax.slot() or effects.source_register == Gpr.rax.slot()))
            return false;
        if (require_rbp and effects.registers_written & (Gpr.rbp.mask() | Gpr.rbx.mask()) != 0) return false;
        if (effects.destination_register == Gpr.rsi.slot() or (require_rbp and effects.registers_written & Gpr.rsi.mask() != 0)) {
            sets_rsi = if (require_rbp)
                std.mem.eql(u8, code[cursor..][0..instruction.length], encoder.movRegToRm(.rsi, .rbp))
            else
                (effects.move_width == 8 and effects.source_size == 8 and effects.source_register != 0) or stackOperand(code[cursor..], x86.MOV_RM_TO_REG_OPCODE, Gpr.rsi.encoding()) != null;
        }
        cursor += instruction.length;
    }
    return sets_rsi;
}

const SET_COPY_DESTINATION_AND_SAVE_POINTER =
    encoder.movRegToRm(.rdi, .rax) ++ // mov rdi, rax
    x86.MOV_AT_RSP_RAX; // mov QWORD PTR [rsp], rax
const PARAGRAPH_ARGUMENT_SETUP_PREFIX =
    encoder.movRegToRm(.rsi, .rbp) ++ // mov rsi, rbp
    encoder.leaRipPrefix(.rdi); // lea rdi, [rip + disp32] (operand follows)

const REP_COUNT_LOAD_OFFSET = LOAD_OFFSET;
const PARAGRAPH_FLAGS_LOAD_OFFSET = REP_COUNT_LOAD_OFFSET + 1 + FIELD_SIZE;
const REP_SOURCE_LEA_OFFSET = PARAGRAPH_FLAGS_LOAD_OFFSET + 1 + FIELD_SIZE;
const COPY_DESTINATION_SETUP_OFFSET = REP_SOURCE_LEA_OFFSET + x86.RIP_LEA_SIZE;
const REP_PREFIX_OFFSET = COPY_DESTINATION_SETUP_OFFSET + SET_COPY_DESTINATION_AND_SAVE_POINTER.len;
const REP_OPCODE_OFFSET = REP_PREFIX_OFFSET + x86.REP_PREFIX.len;
const REP_NUL_STORE_OFFSET = REP_OPCODE_OFFSET + 1;
const REP_NUL_DISPLACEMENT_OFFSET = REP_NUL_STORE_OFFSET + x86.MOV_BYTE_AT_RAX_DISP8_IMM8_PREFIX.len;
const REP_NUL_VALUE_OFFSET = REP_NUL_DISPLACEMENT_OFFSET + 1;
const PARAGRAPH_ARGUMENT_SETUP_OFFSET = REP_NUL_VALUE_OFFSET + 1;
const REP_CAPACITY_STORE_OFFSET = PARAGRAPH_ARGUMENT_SETUP_OFFSET + PARAGRAPH_ARGUMENT_SETUP_PREFIX.len + FIELD_SIZE;
const REP_CAPACITY_OFFSET = REP_CAPACITY_STORE_OFFSET + x86.MOV_QWORD_RSP_PLUS_16_IMM32_PREFIX.len;
const REP_LENGTH_STORE_OFFSET = REP_CAPACITY_OFFSET + FIELD_SIZE;
const REP_LENGTH_OFFSET = REP_LENGTH_STORE_OFFSET + x86.MOV_QWORD_RSP_PLUS_8_IMM32_PREFIX.len;
const PARAGRAPH_CALL_OFFSET = REP_LENGTH_OFFSET + FIELD_SIZE;

/// Matches a heap string fully copied by REP MOVSB or REP MOVSD before add_paragraph.
fn matchRepCopy(
    body: []const u8,
    address: u64,
    file_offset: usize,
    length: u32,
    literals: []const u8,
    strings: executable_layout.Section,
) ?Candidate {
    const long_nul = length > 127;
    const nul_delta: usize = if (long_nul) 3 else 0;
    const arg_setup_offset = PARAGRAPH_ARGUMENT_SETUP_OFFSET + nul_delta;
    const capacity_store_offset = REP_CAPACITY_STORE_OFFSET + nul_delta;
    const capacity_offset = REP_CAPACITY_OFFSET + nul_delta;
    const length_store_offset = REP_LENGTH_STORE_OFFSET + nul_delta;
    const length_offset = REP_LENGTH_OFFSET + nul_delta;
    const call_offset = PARAGRAPH_CALL_OFFSET + nul_delta;
    if (body.len < call_offset + CALL_SIZE or body[REP_COUNT_LOAD_OFFSET] != x86.MOV_ECX_IMM32_OPCODE or body[PARAGRAPH_FLAGS_LOAD_OFFSET] != x86.MOV_EDX_IMM32_OPCODE or !std.mem.startsWith(u8, body[REP_SOURCE_LEA_OFFSET..], encoder.leaRipPrefix(.rsi)) or !std.mem.startsWith(u8, body[COPY_DESTINATION_SETUP_OFFSET..], SET_COPY_DESTINATION_AND_SAVE_POINTER ++
        x86.REP_PREFIX)) return null;
    if (long_nul) {
        if (!std.mem.startsWith(u8, body[REP_NUL_STORE_OFFSET..], x86.MOV_BYTE_AT_RAX_DISP32_IMM8_PREFIX) or std.mem.readInt(u32, body[REP_NUL_DISPLACEMENT_OFFSET..][0..FIELD_SIZE], .little) != length or body[REP_NUL_VALUE_OFFSET + nul_delta] != 0) return null;
    } else {
        if (!std.mem.startsWith(u8, body[REP_NUL_STORE_OFFSET..], x86.MOV_BYTE_AT_RAX_DISP8_IMM8_PREFIX) or body[REP_NUL_DISPLACEMENT_OFFSET] != length or body[REP_NUL_VALUE_OFFSET] != 0) return null;
    }
    if (!std.mem.startsWith(u8, body[arg_setup_offset..], PARAGRAPH_ARGUMENT_SETUP_PREFIX) or !std.mem.startsWith(u8, body[capacity_store_offset..], x86.MOV_QWORD_RSP_PLUS_16_IMM32_PREFIX) or !std.mem.startsWith(u8, body[length_store_offset..], x86.MOV_QWORD_RSP_PLUS_8_IMM32_PREFIX) or std.mem.readInt(u32, body[capacity_offset..][0..FIELD_SIZE], .little) != length or std.mem.readInt(u32, body[length_offset..][0..FIELD_SIZE], .little) != length) return null;
    const count = switch (body[REP_OPCODE_OFFSET]) {
        x86.MOVSB_OPCODE => length,
        x86.MOVSD_OPCODE => if (length % 4 == 0) length / 4 else return null,
        else => return null,
    };
    if (std.mem.readInt(u32, body[REP_COUNT_LOAD_OFFSET + 1 ..][0..FIELD_SIZE], .little) != count) return null;
    const lea = decoder.decode(body[REP_SOURCE_LEA_OFFSET..], address + REP_SOURCE_LEA_OFFSET) catch return null;
    const source = lea.rip_relative_address orelse return null;
    if (source < strings.address or source - strings.address >= literals.len) return null;
    const text = literals[@intCast(source - strings.address)..];
    if (text.len <= length or text[length] != 0 or std.mem.indexOfScalar(u8, text[0..length], 0) != null) return null;
    return .{
        .block = address,
        .address = address,
        .span = call_offset,
        .load_file_offset = file_offset + REP_SOURCE_LEA_OFFSET,
        .length_file_offset = file_offset + length_offset,
        .original = text[0..length],
        .rep_copy = true,
    };
}

const SSO_POINTER_INIT = "\x48\x89\x1c\x24"; // mov QWORD PTR [rsp], rbx
const SSO_COPY_COUNT = SSO_POINTER_INIT ++ x86.MOV_ECX_IMM32_PREFIX;
const SSO_COPY_ARGUMENTS =
    "\x48\x89\xdf" ++ // mov rdi, rbx
    x86.MOV_EDX_IMM32_PREFIX; // mov edx, imm32 (operand follows)
const SSO_CLEANUP =
    "\x48\x8b\x3c\x24" ++ // mov rdi, QWORD PTR [rsp]
    "\x48\x39\xdf" ++ // cmp rdi, rbx
    "\x74\x0e" ++ // je rel8 +0xe
    "\x48\x8b\x44\x24\x10" ++ // mov rax, QWORD PTR [rsp+0x10]
    "\x48\x8d\x70\x01"; // lea rsi, [rax+0x1]
const SSO_FLAGS = SSO_COPY_COUNT.len + FIELD_SIZE + SSO_COPY_ARGUMENTS.len;
const SSO_LOAD = SSO_FLAGS + FIELD_SIZE;
const SSO_DRAW = SSO_LOAD + x86.RIP_LEA_SIZE + x86.REP_MOVSB.len;
const SSO_LENGTH_STORE = SSO_DRAW + PARAGRAPH_ARGUMENT_SETUP_PREFIX.len + FIELD_SIZE;
const SSO_LENGTH = SSO_LENGTH_STORE + x86.MOV_QWORD_RSP_PLUS_8_IMM32_PREFIX.len;
const SSO_NUL = SSO_LENGTH + FIELD_SIZE;
const SSO_CALL = SSO_NUL + x86.MOV_BYTE_RSP_DISP8_IMM8_PREFIX.len + 2;

/// Locates the executable import thunk for requests made by the copy stub.
fn findAllocationThunk(executable: []const u8, slot: u64) !?u64 {
    for ([_][]const u8{ ".plt.sec", ".plt" }) |name| {
        const section = (try elf.namedCodeSection(executable, name)) orelse continue;
        const code = executable[section.offset..][0..section.size];
        var cursor: usize = 0;
        while (std.mem.indexOfPos(u8, code, cursor, x86.JMP_INDIRECT_RIP_PREFIX)) |offset| {
            const address = section.address + offset;
            if (try elf.isImportThunk(executable, address, slot)) return address;
            cursor = offset + x86.JMP_INDIRECT_RIP_PREFIX.len;
        }
    }
    return null;
}

/// Validates the inline copy, explicit string length, and conditional sized deletion.
fn matchParagraphSso(
    executable: []const u8,
    code: []const u8,
    address: u64,
    file_offset: usize,
    strings: executable_layout.Section,
    allocator_thunk: u64,
    paragraph_slot: u64,
    delete_slot: u64,
) !?Candidate {
    const cleanup = SSO_CALL + CALL_SIZE;
    const deletion = cleanup + SSO_CLEANUP.len;
    if (code.len < deletion + CALL_SIZE or !std.mem.startsWith(u8, code, SSO_COPY_COUNT) or !std.mem.startsWith(u8, code[SSO_COPY_COUNT.len + FIELD_SIZE ..], SSO_COPY_ARGUMENTS) or !std.mem.startsWith(u8, code[SSO_LOAD..], encoder.leaRipPrefix(.rsi)) or !std.mem.startsWith(
        u8,
        code[SSO_DRAW - x86.REP_MOVSB.len ..],
        x86.REP_MOVSB ++ PARAGRAPH_ARGUMENT_SETUP_PREFIX,
    ) or !std.mem.startsWith(u8, code[SSO_LENGTH_STORE..], x86.MOV_QWORD_RSP_PLUS_8_IMM32_PREFIX) or !std.mem.startsWith(u8, code[SSO_NUL..], x86.MOV_BYTE_RSP_DISP8_IMM8_PREFIX) or !std.mem.startsWith(u8, code[cleanup..], SSO_CLEANUP)) return null;
    const length = std.mem.readInt(u32, code[SSO_LENGTH..][0..4], .little);
    if (length == 0 or length >= PAYLOAD_SIZE or std.mem.readInt(u32, code[SSO_COPY_COUNT.len..][0..4], .little) != length or code[SSO_NUL + x86.MOV_BYTE_RSP_DISP8_IMM8_PREFIX.len] != PAYLOAD_SIZE + length or code[SSO_CALL - 1] != 0) return null;

    for ([_]usize{ SSO_CALL, deletion }, [_]u64{ paragraph_slot, delete_slot }) |offset, slot| {
        const call = decoder.decode(code[offset..], address + offset) catch return null;
        if (call.flow != .call or call.length != CALL_SIZE or !try elf.isImportThunk(executable, call.branch_target orelse return null, slot)) return null;
    }
    const lea = decoder.decode(code[SSO_LOAD..], address + SSO_LOAD) catch return null;
    const source = lea.rip_relative_address orelse return null;
    if (source < strings.address or source - strings.address >= strings.size) return null;
    const offset: usize = @intCast(source - strings.address);
    const text = executable[strings.offset + offset ..][0 .. strings.size - offset];
    if (text.len <= length or text[length] != 0 or std.mem.indexOfScalar(u8, text[0..length], 0) != null) return null;
    return .{
        .block = address,
        .address = address,
        .span = SSO_CALL,
        .load_file_offset = file_offset + SSO_LOAD,
        .length_file_offset = file_offset + SSO_LENGTH,
        .original = text[0..length],
        .sso_allocator = allocator_thunk,
    };
}

const InlineParagraph = struct {
    receiver: u64,
    flags: u32,
};

const INLINE_PARAGRAPH_SETUP_SIZE = CALL_SIZE + encoder.movRegToRm(.rsi, .rbp).len;
const INLINE_PARAGRAPH_GUARD =
    "\x48\x39\xe5" ++ // cmp rbp, rsp
    "\x75\x0c" ++ // jne fallback
    "\x48\x8d\x44\x24\x10" ++ // lea rax, [rsp+0x10]
    "\x48\x39\xc3" ++ // cmp rbx, rax
    "\x75\x02" ++ // jne fallback
    "\xeb\x0a"; // jmp allocation
const INLINE_PARAGRAPH_ALLOCATION = INLINE_PARAGRAPH_GUARD.len + CALL_SIZE + JUMP_SIZE;
const INLINE_PARAGRAPH_COPY = INLINE_PARAGRAPH_ALLOCATION + SSO_STUB_COPY +
    x86.MOV_QWORD_RSP_PLUS_8_IMM32_PREFIX.len + FIELD_SIZE + PARAGRAPH_ARGUMENT_SETUP_PREFIX.len + FIELD_SIZE;

const InlineParagraphMatch = struct {
    receiver: u64,
    length: usize,
    end: usize,
};

/// Recognizes immediate assembly of the stack string passed to the paragraph consumer.
fn inlineParagraphSetup(code: []const u8, address: u64) ?InlineParagraphMatch {
    if (code.len < INLINE_PARAGRAPH_SETUP_SIZE or !std.mem.startsWith(u8, code, x86.MOV_EDX_IMM32_PREFIX) or !std.mem.startsWith(u8, code[CALL_SIZE..], encoder.movRegToRm(.rsi, .rbp))) return null;
    var cursor: usize = INLINE_PARAGRAPH_SETUP_SIZE;
    var receiver: ?u64 = null;
    var pointer_installed = false;
    while (cursor < code.len) {
        const tail = code[cursor..];
        const instruction = decoder.decode(tail, address + cursor) catch return null;
        if (std.mem.startsWith(u8, tail, x86.MOV_QWORD_RSP_PLUS_8_IMM32_PREFIX)) {
            const length = std.mem.readInt(u32, tail[x86.MOV_QWORD_RSP_PLUS_8_IMM32_PREFIX.len..][0..4], .little);
            const nul = tail[instruction.length..];
            if (!pointer_installed or length == 0 or length >= PAYLOAD_SIZE or nul.len < 5 or !std.mem.startsWith(u8, nul, x86.MOV_BYTE_RSP_DISP8_IMM8_PREFIX) or nul[x86.MOV_BYTE_RSP_DISP8_IMM8_PREFIX.len] != PAYLOAD_SIZE + length or nul[x86.MOV_BYTE_RSP_DISP8_IMM8_PREFIX.len + 1] != 0) return null;
            return .{
                .receiver = receiver orelse return null,
                .length = length,
                .end = cursor + instruction.length + x86.MOV_BYTE_RSP_DISP8_IMM8_PREFIX.len + 2,
            };
        }
        const effects = instruction.effects;
        if (instruction.flow != .next) return null;
        if (std.mem.startsWith(u8, tail, encoder.leaRipPrefix(.rdi))) {
            if (receiver != null) return null;
            receiver = instruction.rip_relative_address orelse return null;
        } else if (std.mem.startsWith(u8, tail, SSO_POINTER_INIT)) {
            if (pointer_installed) return null;
            pointer_installed = true;
        } else if (!std.mem.startsWith(u8, tail, encoder.movImm64Prefix(.rax))) {
            if (!effects.writes_memory or effects.memory_base != Gpr.rsp.slot() or effects.displacement < PAYLOAD_SIZE or effects.displacement + effects.memory_width > 2 * PAYLOAD_SIZE or !(effects.immediate_source or effects.source_register == Gpr.rax.slot() or effects.source_register == Gpr.rcx.slot())) return null;
        }
        cursor += instruction.length;
    }
    return null;
}

/// Finds short immediate strings with a verified paragraph call and ownership cleanup.
fn collectInlineParagraphs(
    executable: []const u8,
    text: executable_layout.Section,
    dictionary: *const Dictionary,
    imports: struct { allocate: u64, delete: u64, paragraph: u64 },
    recovered: *std.ArrayList(assembled.Match),
    candidates: *std.ArrayList(Candidate),
    allocator: std.mem.Allocator,
) !void {
    const code = executable[text.offset..][0..text.size];
    var cursor: usize = 0;
    while (std.mem.indexOfScalarPos(u8, code, cursor, x86.MOV_EDX_IMM32_OPCODE)) |start| {
        cursor = start + 1;
        const body = code[start..][0..@min(code.len - start, STACK_SSO_LOOKBACK)];
        const address = text.address + start;
        const shape = inlineParagraphSetup(body, address) orelse continue;
        const call = decoder.decode(body[shape.end..], address + shape.end) catch continue;
        if (call.flow != .call or call.length != CALL_SIZE or !try elf.isImportThunk(executable, call.branch_target orelse continue, imports.paragraph)) continue;
        const cleanup = shape.end + CALL_SIZE;
        const delete = sizedDeleteTarget(body[cleanup..], address + cleanup, 0) orelse continue;
        if (!try elf.isImportThunk(executable, delete, imports.delete)) continue;
        const block = if (start >= CALL_SIZE and std.mem.startsWith(u8, code[start - CALL_SIZE .. start], x86.MOV_ECX_IMM32_PREFIX))
            start - CALL_SIZE
        else
            start;
        recovered.clearRetainingCapacity();
        try assembled.scanCode(
            allocator,
            code[block .. start + shape.end],
            text.address + block,
            "",
            0,
            dictionary,
            recovered,
        );
        for (recovered.items) |match| {
            if (match.base_register_slot != Gpr.rsp.slot() or match.displacement != PAYLOAD_SIZE or match.text.len != shape.length or !match.terminated) continue;
            try candidates.append(allocator, .{
                .block = text.address + block,
                .address = address,
                .span = shape.end,
                .load_file_offset = text.offset + start,
                .length_file_offset = 0,
                .original = match.text,
                .sso_allocator = imports.allocate,
                .inline_paragraph = .{
                    .receiver = shape.receiver,
                    .flags = std.mem.readInt(u32, body[x86.MOV_EDX_IMM32_PREFIX.len..][0..4], .little),
                },
            });
            break;
        }
    }
}

const MenuInstructionBytes = struct { offset: usize, bytes: []const u8 };
const MenuShape = struct {
    instructions: []const MenuInstructionBytes,
    span: usize,
    load: usize,
    allocate: usize,
    render: usize,
    capacity: usize,
    length: usize,
    object_slot: usize,
    pointer_slot: usize,
    capacity_slot: usize,
    length_slot: usize,
    terminator: usize,
    center_operand: usize,
    tails: []const MenuTail,
};

// The relative offsets locate operands within each checked instruction sequence.
const prompt_instructions = [_]MenuInstructionBytes{
    .{ .offset = 0, .bytes = "\xbf" },
    .{ .offset = 5, .bytes = "\x48\x8d\xac\x24" },
    .{ .offset = 13, .bytes = "\x89\xd0\x4c\x8d\xb4\x24" },
    .{ .offset = 23, .bytes = "\x48\x89\x6c\x24" },
    .{ .offset = 28, .bytes = "\xc1\xe8\x1f\x4c\x89\x74\x24" },
    .{ .offset = 36, .bytes = "\x01\xd0\x4c\x89\xb4\x24" },
    .{ .offset = 46, .bytes = "\xc7\x05" },
    .{ .offset = 52, .bytes = "\x07\x00\x01\x01\xd1\xf8\x89\x44\x24" },
    .{ .offset = 62, .bytes = "\x83\xe8" },
    .{ .offset = 65, .bytes = "\x89\x05" },
    .{ .offset = 71, .bytes = "\x8b\x44\x24" },
    .{ .offset = 75, .bytes = "\x83\xe8\x02\x89\x05" },
    .{ .offset = 84, .bytes = "\xe8" },
    .{ .offset = 89, .bytes = "\x31\xc9\x31\xd2\x48\x89\xee\x48\xbf" },
    .{ .offset = 106, .bytes = x86.MOVDQA_XMM0_RIP_PREFIX },
    .{ .offset = 114, .bytes = "\xc6\x40" },
    .{ .offset = 117, .bytes = "\x00\x48\x89\x78\x10\x4c\x89\xff\xc7\x40\x18" },
    .{ .offset = 132, .bytes = "\x0f\x11\x00\x48\x89\x84\x24" },
    .{ .offset = 143, .bytes = "\x48\xc7\x84\x24" },
    .{ .offset = 155, .bytes = "\x48\xc7\x84\x24" },
    .{ .offset = 167, .bytes = "\xe8" },
};
const prompt_shape: MenuShape = .{
    .instructions = &prompt_instructions,
    .span = 172,
    .load = 106,
    .allocate = 84,
    .render = 167,
    .capacity = 151,
    .length = 163,
    .object_slot = 9,
    .pointer_slot = 139,
    .capacity_slot = 147,
    .length_slot = 159,
    .terminator = 116,
    .center_operand = 64,
    .tails = &.{ .{ .offset = 98, .width = 8 }, .{ .offset = 128, .width = 4 } },
};

const back_instructions = [_]MenuInstructionBytes{
    .{ .offset = 0, .bytes = "\xbf" },
    .{ .offset = 5, .bytes = "\x4c\x89\xb4\x24" },
    .{ .offset = 13, .bytes = "\xe8" },
    .{ .offset = 18, .bytes = "\x41\xb8" },
    .{ .offset = 22, .bytes = "\x00\x00\x31\xc9\x31\xd2\x66\x0f\x6f\x05" },
    .{ .offset = 36, .bytes = "\x48\x8b\x74\x24" },
    .{ .offset = 41, .bytes = "\xc6\x40" },
    .{ .offset = 44, .bytes = "\x00\x4c\x89\xff\x48\x89\x84\x24" },
    .{ .offset = 56, .bytes = "\x66\x44\x89\x40\x10\x0f\x11\x00\x8b\x44\x24" },
    .{ .offset = 68, .bytes = "\x48\xc7\x84\x24" },
    .{ .offset = 80, .bytes = "\x48\xc7\x84\x24" },
    .{ .offset = 92, .bytes = "\x83\xe8" },
    .{ .offset = 95, .bytes = "\x89\x05" },
    .{ .offset = 101, .bytes = "\x41\x8d\x44\x24\xff\x89\x05" },
    .{ .offset = 112, .bytes = "\xe8" },
};
const back_shape: MenuShape = .{
    .instructions = &back_instructions,
    .span = 117,
    .load = 28,
    .allocate = 13,
    .render = 112,
    .capacity = 76,
    .length = 88,
    .object_slot = 9,
    .pointer_slot = 52,
    .capacity_slot = 72,
    .length_slot = 84,
    .terminator = 43,
    .center_operand = 94,
    .tails = &.{.{ .offset = 20, .width = 2 }},
};

/// Recognizes a heap-backed menu label passed to graphicst::addst.
fn matchMenuLabel(
    executable: []const u8,
    code: []const u8,
    address: u64,
    shape: MenuShape,
    new_slot: u64,
    render_slot: u64,
) !bool {
    if (code.len < shape.span) return false;
    for (shape.instructions) |part| {
        if (!std.mem.startsWith(u8, code[part.offset..], part.bytes)) return false;
    }

    const capacity = std.mem.readInt(u32, code[1..5], .little);
    var original_length: usize = PAYLOAD_SIZE;
    for (shape.tails) |tail| original_length += tail.width;
    if (capacity != original_length + 1 or code[shape.terminator] != original_length or code[shape.center_operand] != original_length / 2 or std.mem.readInt(u32, code[shape.capacity..][0..4], .little) != original_length or std.mem.readInt(u32, code[shape.length..][0..4], .little) != original_length) return false;
    const slot: i64 = std.mem.readInt(i32, code[shape.pointer_slot..][0..4], .little);
    if (std.mem.readInt(i32, code[shape.object_slot..][0..4], .little) != slot or std.mem.readInt(i32, code[shape.capacity_slot..][0..4], .little) != slot + 16 or std.mem.readInt(i32, code[shape.length_slot..][0..4], .little) != slot + 8) return false;

    const allocation = decoder.decode(code[shape.allocate..], address + shape.allocate) catch return false;
    const render = decoder.decode(code[shape.render..], address + shape.render) catch return false;
    return (try elf.isImportThunk(executable, allocation.branch_target orelse return false, new_slot)) and try elf.isImportThunk(executable, render.branch_target orelse return false, render_slot);
}

/// Discovers the stack-field layout variants used by the mode-selection screen.
fn collectMenuLabels(
    allocator: std.mem.Allocator,
    executable: []const u8,
    section: executable_layout.Section,
    strings: executable_layout.Section,
    dictionary: *const Dictionary,
    new_slot: u64,
    render_slot: u64,
    candidates: *std.ArrayList(Candidate),
) !void {
    const code = executable[section.offset..][0..section.size];
    const literals = executable[strings.offset..][0..strings.size];
    var cursor: usize = 0;
    var recovered: std.ArrayList(assembled.Match) = .empty;
    defer recovered.deinit(allocator);
    while (std.mem.indexOfPos(u8, code, cursor, x86.MOVDQA_XMM0_RIP_PREFIX)) |load| {
        cursor = load + x86.MOVDQA_XMM0_RIP_PREFIX.len;
        for ([_]MenuShape{ prompt_shape, back_shape }) |shape| {
            if (load < shape.load) continue;
            const start = load - shape.load;
            const address = section.address + start;
            const body = code[start..];
            if (!try matchMenuLabel(
                executable,
                body,
                address,
                shape,
                new_slot,
                render_slot,
            )) continue;

            recovered.clearRetainingCapacity();
            const after_allocate = shape.allocate + CALL_SIZE;
            try assembled.scanCode(
                allocator,
                body[after_allocate..shape.render],
                address +
                    after_allocate,
                literals,
                strings.address,
                dictionary,
                &recovered,
            );
            for (recovered.items) |match| {
                if (match.base_register_slot != Gpr.rax.slot() or match.displacement != 0 or !match.terminated or match.text.len + 1 != std.mem.readInt(u32, body[1..5], .little)) continue;
                try candidates.append(allocator, .{
                    .block = address,
                    .address = address,
                    .span = shape.span,
                    .load_file_offset = section.offset + load,
                    .length_file_offset = section.offset + start + shape.length,
                    .original = match.text,
                    .menu = shape,
                });
            }
        }
    }
}

/// Locates a call after the size load and an optional stack initialization.
fn allocationCallOffset(body: []const u8) ?usize {
    if (body.len < DIRECT_ALLOCATION_END) return null;
    if (body[CALL_SIZE] == x86.CALL_REL32_OPCODE) return CALL_SIZE;
    const store = stackOperand(body[CALL_SIZE..], x86.MOV_REG_TO_RM_OPCODE, Gpr.rbx.encoding()) orelse return null;
    var call_offset = CALL_SIZE + store.size;
    if (store.displacement == 0) {
        for (0..3) |_| {
            const tail = body[call_offset..];
            if (tail.len < encoder.movImm32Prefix(.r15).len + FIELD_SIZE or !(std.mem.startsWith(u8, tail, encoder.movImm32Prefix(.r12)) or std.mem.startsWith(u8, tail, encoder.movImm32Prefix(.r13)) or std.mem.startsWith(u8, tail, encoder.movImm32Prefix(.r14)) or std.mem.startsWith(u8, tail, encoder.movImm32Prefix(.r15)))) break;
            call_offset += encoder.movImm32Prefix(.r15).len + FIELD_SIZE;
        }
    }
    if (body.len < call_offset + CALL_SIZE or body[call_offset] != x86.CALL_REL32_OPCODE) return null;
    return call_offset;
}

const SYSV_CALLEE_SAVED_GPRS = [_]Gpr{ .rbx, .rbp, .r12, .r13, .r14, .r15 };

const NotificationAllocation = struct {
    call: usize,
    stack_addresses: [16]?i64,
};

/// Finds an allocator call after straight-line setup that cannot observe its size argument.
fn notificationAllocation(body: []const u8, address: u64) ?NotificationAllocation {
    var cursor: usize = CALL_SIZE;
    var stack_addresses: [16]?i64 = @splat(null);
    while (cursor < body.len) {
        const tail = body[cursor..];
        const instruction = decoder.decode(tail, address + cursor) catch return null;
        if (instruction.flow == .call and tail[0] == x86.CALL_REL32_OPCODE)
            return .{ .call = cursor, .stack_addresses = stack_addresses };
        const effects = instruction.effects;
        if (instruction.flow != .next or effects.registers_accessed & Gpr.rdi.mask() != 0 or effects.registers_written & Gpr.rsp.mask() != 0) return null;
        for (SYSV_CALLEE_SAVED_GPRS) |register| {
            if (effects.registers_written & register.mask() == 0) continue;
            const operand = stackAddress(tail, register);
            stack_addresses[register.encoding()] = if (operand) |field| field.displacement else null;
        }
        cursor += instruction.length;
    }
    return null;
}

/// Decodes an RSP-relative LEA, including the REX.R extension for a high register.
fn stackAddress(code: []const u8, register: Gpr) ?StackStore {
    const rex: u8 = if (register.encoding() < 8) 0x48 else 0x4c;
    return stackOperandWithRex(code, rex, x86.LEA_OPCODE, register.encoding() & 7);
}

/// Verifies that the notification function reads the event and the string in its original argument slots.
fn isNotificationConsumer(code: []const u8) bool {
    if (!std.mem.startsWith(u8, code, NOTIFICATION_PROLOGUE)) return false;
    const checks = NOTIFICATION_PROLOGUE.len + FIELD_SIZE;
    if (checks >= code.len or !std.mem.startsWith(u8, code[checks..], NOTIFICATION_ARGUMENT_CHECKS)) return false;
    const event = checks + NOTIFICATION_ARGUMENT_CHECKS.len + 1;
    if (event >= code.len or !std.mem.startsWith(u8, code[event..], NOTIFICATION_READS_EVENT_AND_LENGTH)) return false;
    const length = event + NOTIFICATION_READS_EVENT_AND_LENGTH.len + 1;
    return length < code.len and std.mem.startsWith(u8, code[length..], NOTIFICATION_STRING_LENGTH);
}

/// Confirms that RSI contains the stack object that receives the allocated pointer.
fn notificationObjectArgument(
    code: []const u8,
    address: u64,
    slot: i64,
    stack_addresses: [16]?i64,
) bool {
    var cursor: usize = 0;
    var matches = false;
    var intact: u16 = 0xffff;
    while (cursor < code.len) {
        const tail = code[cursor..];
        const instruction = decoder.decode(tail, address + cursor) catch return false;
        const effects = instruction.effects;
        const stores_object_pointer = if (stackOperand(tail, x86.MOV_REG_TO_RM_OPCODE, Gpr.rax.encoding())) |store|
            store.displacement == slot
        else
            false;
        if (effects.registers_read & Gpr.rax.mask() != 0 and !stores_object_pointer and (!effects.writes_memory or effects.memory_base != Gpr.rax.slot() or effects.source_register == Gpr.rax.slot()))
            return false;
        if (effects.registers_written & Gpr.rsi.mask() != 0) {
            const object = stackAddress(tail, .rsi);
            const source = effects.source_register;
            matches = if (object) |field|
                field.displacement == slot
            else
                effects.move_width == 8 and effects.source_size == 8 and source != 0 and intact & registers.registerBit(source) != 0 and stack_addresses[source - 1] == slot;
        }
        intact &= ~effects.registers_written;
        cursor += instruction.length;
    }
    return matches;
}

/// Recognizes initialization of the paragraph's heap object with its cached inline buffer.
fn initializesParagraphObject(body: []const u8, address: u64, call_offset: usize, object: i64) bool {
    const r14_modrm = Gpr.r14.encoding() & 7;
    var cursor: usize = CALL_SIZE;
    var initialized = false;
    while (cursor < call_offset) {
        const code = body[cursor..call_offset];
        const instruction = decoder.decode(code, address + cursor) catch return false;
        if (instruction.effects.writes_memory) {
            const store = stackOperandWithRex(code, 0x4c, x86.MOV_REG_TO_RM_OPCODE, r14_modrm) orelse return false;
            if (initialized or store.displacement != object) return false;
            initialized = true;
        }
        if (initialized and instruction.effects.registers_written & Gpr.r14.mask() != 0) return false;
        cursor += instruction.length;
    }
    return initialized;
}

/// Finds cleanup for the same object, including a direct jump to the common cleanup block.
fn paragraphDeleteTarget(
    executable: []const u8,
    body: []const u8,
    address: u64,
    assembly: Assembly,
    allocation_end: usize,
) !?u64 {
    const call = assembly.call_offset;
    var cursor = allocation_end;
    while (cursor < call) {
        const instruction = decoder.decode(body[cursor..call], address + cursor) catch return null;
        if (instruction.effects.registers_written & Gpr.r14.mask() != 0) return null;
        cursor += instruction.length;
    }
    const cleanup = call + CALL_SIZE;
    const next = decoder.decode(body[cleanup..], address + cleanup) catch return null;
    const target = if (next.flow == .jump) next.branch_target orelse return null else address + cleanup;
    const code = (try elf.codeAt(executable, target)) orelse return null;
    return sizedDeleteTargetWithInlineBuffer(
        code,
        target,
        assembly.object_displacement,
        Gpr.r14.mask(),
        true,
    );
}

/// Finds the sized-delete import reached after notification rendering.
fn notificationDeleteTarget(
    executable: []const u8,
    body: []const u8,
    address: u64,
    assembly: Assembly,
    allocation: NotificationAllocation,
) !?u64 {
    var live_inline_buffers: u16 = 0;
    for (SYSV_CALLEE_SAVED_GPRS) |register| {
        if (allocation.stack_addresses[register.encoding()] == assembly.object_displacement + 16)
            live_inline_buffers |= register.mask();
    }
    if (live_inline_buffers == 0) return null;
    const consumer_call = assembly.length_offset + FIELD_SIZE;
    var cursor = allocation.call + CALL_SIZE;
    while (cursor < consumer_call) {
        const instruction = decoder.decode(body[cursor..consumer_call], address + cursor) catch return null;
        live_inline_buffers &= ~instruction.effects.registers_written;
        cursor += instruction.length;
    }
    if (live_inline_buffers == 0) return null;
    cursor = consumer_call + CALL_SIZE;
    const cleanup = body[cursor..];
    const step = decoder.decode(cleanup, address + cursor) catch return null;
    const target = if (step.flow == .jump) step.branch_target orelse return null else address + cursor;
    const code = if (step.flow == .jump) (try elf.codeAt(executable, target)) orelse return null else cleanup;
    return sizedDeleteTargetWithInlineBuffer(
        code,
        target,
        assembly.object_displacement,
        live_inline_buffers,
        true,
    );
}

/// Finds a guarded allocation with a stack string in RBP and its inline buffer in RBX.
fn deferredAllocation(body: []const u8, address: u64) ?DeferredAllocation {
    var cursor: usize = CALL_SIZE;
    var object: ?i64 = null;
    var inline_buffer: ?i64 = null;
    var skip_target: ?u64 = null;
    while (cursor < body.len) {
        const tail = body[cursor..];
        const instruction = decoder.decode(tail, address + cursor) catch return null;
        const writes = instruction.effects.registers_written;
        switch (instruction.flow) {
            .call => {
                const object_displacement = object orelse return null;
                if (tail[0] != x86.CALL_REL32_OPCODE or inline_buffer != object_displacement + 16)
                    return null;
                return .{
                    .call_offset = cursor,
                    .skip_target = skip_target orelse return null,
                    .object_displacement = object_displacement,
                };
            },
            .conditional => {
                if (skip_target != null) return null;
                skip_target = instruction.branch_target orelse return null;
                if (skip_target.? <= address + cursor) return null;
            },
            .next => {
                if (writes & (Gpr.rsp.mask() | Gpr.rdi.mask()) != 0) return null;
                if (writes & Gpr.rbp.mask() != 0) {
                    const field = stackOperand(tail, x86.LEA_OPCODE, Gpr.rbp.encoding()) orelse return null;
                    object = field.displacement;
                }
                if (writes & Gpr.rbx.mask() != 0) {
                    const field = stackOperand(tail, x86.LEA_OPCODE, Gpr.rbx.encoding()) orelse return null;
                    inline_buffer = field.displacement;
                }
            },
            else => return null,
        }
        cursor += instruction.length;
    }
    return null;
}

const SSO_IMMEDIATE_HEAD_SIZE = @sizeOf(u64);
const SSO_IMMEDIATE_LENGTH = SSO_IMMEDIATE_HEAD_SIZE + 1;
const SSO_TAIL_BYTE = encoder.movImm64Prefix(.rax).len + SSO_IMMEDIATE_HEAD_SIZE;
const SSO_POINTER_STORE = SSO_TAIL_BYTE + x86.MOV_BYTE_RSP_DISP32_IMM8_PREFIX.len + FIELD_SIZE + 1;
const SSO_HEAD_STORE = SSO_POINTER_STORE + 8;
const SSO_IMMEDIATE_LENGTH_STORE = SSO_HEAD_STORE + 8;
const SSO_IMMEDIATE_LENGTH_OPERAND = SSO_IMMEDIATE_LENGTH_STORE + 8;
const SSO_IMMEDIATE_NUL = SSO_IMMEDIATE_LENGTH_OPERAND + FIELD_SIZE;
const SSO_IMMEDIATE_CALL = SSO_IMMEDIATE_NUL + x86.MOV_BYTE_RSP_DISP32_IMM8_PREFIX.len + FIELD_SIZE + 1;

/// Recovers a nine-byte inline string whose stores all address the same stack object.
fn matchImmediateSso(code: []const u8) ?[SSO_IMMEDIATE_LENGTH]u8 {
    if (code.len < SSO_IMMEDIATE_CALL + CALL_SIZE or !std.mem.startsWith(u8, code, encoder.movImm64Prefix(.rax)) or !std.mem.startsWith(u8, code[SSO_TAIL_BYTE..], x86.MOV_BYTE_RSP_DISP32_IMM8_PREFIX) or !std.mem.startsWith(u8, code[SSO_IMMEDIATE_NUL..], x86.MOV_BYTE_RSP_DISP32_IMM8_PREFIX) or code[SSO_IMMEDIATE_CALL - 1] != 0 or code[SSO_IMMEDIATE_CALL] != x86.CALL_REL32_OPCODE) return null;
    const pointer = stackOperand(code[SSO_POINTER_STORE..], x86.MOV_REG_TO_RM_OPCODE, Gpr.rbx.encoding()) orelse
        return null;
    const head = stackOperand(code[SSO_HEAD_STORE..], x86.MOV_REG_TO_RM_OPCODE, Gpr.rax.encoding()) orelse return null;
    const length = stackOperand(code[SSO_IMMEDIATE_LENGTH_STORE..], x86.MOV_IMM_TO_RM_OPCODE, 0) orelse return null;
    const tail_offset = SSO_TAIL_BYTE + x86.MOV_BYTE_RSP_DISP32_IMM8_PREFIX.len;
    const tail = std.mem.readInt(i32, code[tail_offset..][0..FIELD_SIZE], .little);
    const nul_offset = SSO_IMMEDIATE_NUL + x86.MOV_BYTE_RSP_DISP32_IMM8_PREFIX.len;
    const nul = std.mem.readInt(i32, code[nul_offset..][0..FIELD_SIZE], .little);
    if (pointer.size != 8 or head.size != 8 or length.size != 8 or pointer.displacement < 0 or head.displacement != pointer.displacement + 16 or length.displacement != pointer.displacement + 8 or tail != pointer.displacement + 16 + SSO_IMMEDIATE_HEAD_SIZE or nul != tail + 1 or std.mem.readInt(u32, code[SSO_IMMEDIATE_LENGTH_OPERAND..][0..FIELD_SIZE], .little) != SSO_IMMEDIATE_LENGTH)
        return null;
    var original: [SSO_IMMEDIATE_LENGTH]u8 = undefined;
    const head_bytes = code[encoder.movImm64Prefix(.rax).len..][0..SSO_IMMEDIATE_HEAD_SIZE];
    @memcpy(original[0..SSO_IMMEDIATE_HEAD_SIZE], head_bytes);
    original[SSO_IMMEDIATE_HEAD_SIZE] = code[SSO_POINTER_STORE - 1];
    if (std.mem.indexOfScalar(u8, &original, 0) != null) return null;
    return original;
}

/// Finds verified inline strings consumed by graphicst::addst.
fn collectImmediateSso(
    allocator: std.mem.Allocator,
    executable: []const u8,
    text: executable_layout.Section,
    dictionary: *const Dictionary,
    render_slot: u64,
    delete_slot: u64,
    candidates: *std.ArrayList(Candidate),
) !void {
    const code = executable[text.offset..][0..text.size];
    var cursor: usize = 0;
    while (std.mem.indexOfPos(u8, code, cursor, encoder.movImm64Prefix(.rax))) |start| {
        cursor = start + encoder.movImm64Prefix(.rax).len;
        const body = code[start..];
        const original = matchImmediateSso(body) orelse continue;
        const entry = dictionary.entries.getEntry(.{ .original_string = &original }) orelse continue;
        if (entry.value_ptr.len > original.len) continue;
        const address = text.address + start;
        const call = decoder.decode(body[SSO_IMMEDIATE_CALL..], address + SSO_IMMEDIATE_CALL) catch continue;
        if (!try elf.isImportThunk(executable, call.branch_target orelse continue, render_slot)) continue;
        const pointer = stackOperand(body[SSO_POINTER_STORE..], x86.MOV_REG_TO_RM_OPCODE, Gpr.rbx.encoding()).?;
        const cleanup = SSO_IMMEDIATE_CALL + CALL_SIZE;
        const delete = sizedDeleteTarget(body[cleanup..], address + cleanup, pointer.displacement) orelse continue;
        if (!try elf.isImportThunk(executable, delete, delete_slot)) continue;
        try candidates.append(allocator, .{
            .block = address,
            .address = address,
            .span = SSO_IMMEDIATE_CALL,
            .load_file_offset = text.offset + start,
            .length_file_offset = text.offset + start + SSO_IMMEDIATE_LENGTH_OPERAND,
            .original = entry.key_ptr.original_string,
            .sso_immediate = true,
        });
    }
}

const ShortSso = struct {
    length_operand: usize,
    call_offset: usize,
};

/// Checks whether the instruction writes the original trailing NUL into the inline buffer.
fn shortSsoNul(instruction: decoder.Instruction, displacement: i64) bool {
    const effects = instruction.effects;
    return effects.writes_memory and effects.immediate_source and effects.memory_base == Gpr.rsp.slot() and effects.displacement == displacement and effects.memory_width == 1 and (if (instruction.immediates[0]) |immediate| immediate.value == 0 else false);
}

/// Finds the length and terminator stores of a four-byte inline stack string before its renderer call.
fn shortSsoFields(code: []const u8, address: u64, head: decoder.Instruction, early_nul: bool) ?ShortSso {
    const buffer = head.effects.displacement;
    var nul = early_nul;
    var length_operand: ?usize = null;
    var cursor: usize = head.length;
    while (cursor < 48 and cursor < code.len) {
        const instruction = decoder.decode(code[cursor..], address + cursor) catch return null;
        if (instruction.flow == .call and code[cursor] == x86.CALL_REL32_OPCODE and nul) {
            return .{ .length_operand = length_operand orelse return null, .call_offset = cursor };
        }
        if (instruction.flow != .next) return null;
        const effects = instruction.effects;
        if (shortSsoNul(instruction, buffer + 4)) {
            if (nul) return null;
            nul = true;
        } else if (effects.writes_memory and effects.memory_base == Gpr.rsp.slot()) {
            const immediate = instruction.immediates[0] orelse return null;
            if (length_operand != null or effects.displacement != buffer - 8 or effects.memory_width != 8 or !effects.immediate_source or immediate.bit_size != 32 or immediate.value != 4) return null;
            length_operand = cursor + immediate.byte_offset;
        } else if (effects.registers_accessed & (Gpr.rsp.mask() | Gpr.rsi.mask()) != 0 or ((effects.reads_memory or effects.writes_memory) and instruction.rip_relative_address == null)) return null;
        cursor += instruction.length;
    }
    return null;
}

/// Proves that the renderer receives the stack object and its pointer names the inline buffer,
/// returning the offset of the last instruction before `code.len` when valid.
fn shortSsoSetup(code: []const u8, address: u64, buffer: i64, inline_reg: Gpr) ?usize {
    const object = buffer - 16;
    var pointer = false;
    var argument = false;
    var cursor: usize = 0;
    var last: usize = 0;
    while (cursor < code.len) {
        last = cursor;
        const tail = code[cursor..];
        const instruction = decoder.decode(tail, address + cursor) catch return null;
        const effects = instruction.effects;
        if ((instruction.flow != .next and instruction.flow != .conditional) or effects.registers_written & (Gpr.rsp.mask() | inline_reg.mask()) != 0) return null;
        if (effects.registers_written & Gpr.rsi.mask() != 0) {
            const lea = effects.base_address orelse return null;
            if (effects.destination_register != Gpr.rsi.slot() or effects.move_width != 8 or lea.register != Gpr.rsp.slot() or lea.displacement != object) return null;
            argument = true;
        }
        if (effects.writes_memory and effects.memory_base == Gpr.rsp.slot() and effects.displacement < object + 16 and effects.displacement + effects.memory_width > object) {
            if (effects.displacement != object or effects.memory_width != 8 or effects.source_register != inline_reg.slot()) return null;
            pointer = true;
        } else if (effects.writes_memory and effects.memory_base != Gpr.rsp.slot() and instruction.rip_relative_address == null) return null;
        cursor += instruction.length;
    }
    return if (pointer and argument) last else null;
}

const ShortSsoOrigin = struct { start: usize, end: usize, register: Gpr };

/// Finds the nearest preceding `lea rbx/r13, [rsp+disp]` matching `displacement` within 96 bytes
/// at a decoded instruction boundary in `starts`.
fn findShortSsoOrigin(
    code: []const u8,
    starts: std.DynamicBitSetUnmanaged,
    start: usize,
    displacement: i64,
) ?ShortSsoOrigin {
    const window_start = start -| (96 + 8);
    var best: ?ShortSsoOrigin = null;
    var pos = window_start;
    while (pos < start) : (pos += 1) {
        if (!starts.isSet(pos)) continue;
        const tail = code[pos..start];
        if (stackOperand(tail, x86.LEA_OPCODE, Gpr.rbx.encoding())) |field| {
            const end = pos + field.size;
            if (end <= start and start - end <= 96 and field.displacement == displacement) {
                best = .{ .start = pos, .end = end, .register = .rbx };
            }
        }
        if (stackOperandWithRex(tail, 0x4c, x86.LEA_OPCODE, Gpr.r13.encoding() & 7)) |field| {
            const end = pos + field.size;
            if (end <= start and start - end <= 96 and field.displacement == displacement) {
                best = .{ .start = pos, .end = end, .register = .r13 };
            }
        }
    }
    return best;
}

/// Finds bounded inline text edits followed by a known renderer and matching string cleanup.
fn collectShortSso(
    allocator: std.mem.Allocator,
    executable: []const u8,
    text: executable_layout.Section,
    starts: std.DynamicBitSetUnmanaged,
    dictionary: *const Dictionary,
    render_slots: []const ?u64,
    delete_slot: u64,
    candidates: *std.ArrayList(Candidate),
) !void {
    const code = executable[text.offset..][0..text.size];
    var cursor: usize = 0;
    while (std.mem.indexOfScalarPos(u8, code, cursor, x86.MOV_IMM_TO_RM_OPCODE)) |start| {
        cursor = start + 1;
        if (!starts.isSet(start)) continue;
        const tail = code[start..];
        if (tail.len < 8 or (tail[1] != 0x44 and tail[1] != 0x84) or tail[2] != 0x24) continue;
        const address = text.address + start;
        const head = decoder.decode(tail, address) catch continue;
        const effects = head.effects;
        const immediate = head.immediates[0] orelse continue;
        if (!effects.writes_memory or !effects.immediate_source or effects.memory_base != Gpr.rsp.slot() or effects.displacement < 16 or effects.memory_width != 4 or immediate.bit_size != 32) continue;
        const original = tail[immediate.byte_offset..][0..4];
        if (std.mem.indexOfScalar(u8, original, 0) != null) continue;
        const entry = dictionary.entries.getEntry(.{ .original_string = original }) orelse continue;
        if (entry.value_ptr.len > original.len) continue;
        const setup = findShortSsoOrigin(code, starts, start, effects.displacement) orelse continue;
        const before_rel = shortSsoSetup(
            code[setup.end..start],
            text.address + setup.end,
            effects.displacement,
            setup.register,
        ) orelse continue;
        const before = setup.end + before_rel;
        const early_nul = if (before < start) blk: {
            const prior = decoder.decode(code[before..start], text.address + before) catch break :blk false;
            break :blk shortSsoNul(prior, effects.displacement + 4);
        } else false;
        const fields = shortSsoFields(tail, address, head, early_nul) orelse continue;
        const call = decoder.decode(tail[fields.call_offset..], address + fields.call_offset) catch continue;
        if (!try isConsumer(executable, call.branch_target orelse continue, render_slots)) continue;
        const cleanup = fields.call_offset + call.length;
        const delete = sizedDeleteTargetWithInlineBuffer(
            tail[cleanup..],
            address + cleanup,
            effects.displacement - 16,
            setup.register.mask(),
            true,
        ) orelse continue;
        if (!try elf.isImportThunk(executable, delete, delete_slot)) continue;
        try candidates.append(allocator, .{
            .block = text.address + setup.start,
            .address = address,
            .span = fields.call_offset,
            .load_file_offset = text.offset + start + immediate.byte_offset,
            .length_file_offset = text.offset + start + fields.length_operand,
            .original = entry.key_ptr.original_string,
            .sso_immediate = true,
            .sso_dword_store = address,
        });
    }
}

/// Updates the immediate bytes and length while leaving the verified stack object inline.
pub fn writeImmediateSso(executable: []u8, candidate: Candidate, translation: []const u8) !void {
    const body = executable[candidate.load_file_offset..];
    if (candidate.sso_dword_store != null) {
        if (translation.len > 4 or !std.mem.eql(u8, body[0..4], candidate.original))
            return error.InvalidStringReference;
        @memset(body[0..4], 0);
        @memcpy(body[0..translation.len], translation);
        std.mem.writeInt(u32, executable[candidate.length_file_offset..][0..FIELD_SIZE], @intCast(translation.len), .little);
        return;
    }
    if (translation.len > SSO_IMMEDIATE_LENGTH or matchImmediateSso(body) == null)
        return error.InvalidStringReference;
    var content: [SSO_IMMEDIATE_LENGTH]u8 = @splat(0);
    @memcpy(content[0..translation.len], translation);
    const head = body[encoder.movImm64Prefix(.rax).len..][0..SSO_IMMEDIATE_HEAD_SIZE];
    @memcpy(head, content[0..SSO_IMMEDIATE_HEAD_SIZE]);
    body[SSO_POINTER_STORE - 1] = content[SSO_IMMEDIATE_HEAD_SIZE];
    const length = executable[candidate.length_file_offset..][0..FIELD_SIZE];
    std.mem.writeInt(u32, length, @intCast(translation.len), .little);
}

const STACK_SSO_LOOKBACK = 96;
const MAX_SPLIT_SSO_TAIL_INSTRUCTIONS = 4;
const MAX_SPLIT_SSO_TAIL_BYTES = 24;
const INLINE_VECTOR_LOAD_SIZE = x86.MOVDQU_XMM0_RIP_PREFIX.len + FIELD_SIZE;

const DIALOGUE_PROLOGUE =
    x86.ENDBR64 ++ // endbr64
    "\x55" ++ // push rbp
    "\x48\x89\xe5" ++ // mov rbp, rsp
    "\x41\x57" ++ // push r15
    "\x49\x89\xff" ++ // mov r15, rdi
    "\x41\x56" ++ // push r14
    "\x49\x89\xce" ++ // mov r14, rcx
    "\x41\x55" ++ // push r13
    "\x41\x54" ++ // push r12
    "\x49\x89\xf4"; // mov r12, rsi
const DIALOGUE_READS_STRING =
    "\x4d\x8b\x46\x08" ++ // mov r8, [r14 + 8]
    "\x49\x8b\x36"; // mov rsi, [r14]
const DIALOGUE_PROBE_SIZE = 512;

/// Checks the dialogue consumer's argument save and subsequent string length and pointer loads.
fn isDialogueConsumer(code: []const u8) bool {
    return std.mem.startsWith(u8, code, DIALOGUE_PROLOGUE) and std.mem.indexOf(u8, code[0..@min(code.len, DIALOGUE_PROBE_SIZE)], DIALOGUE_READS_STRING) != null;
}

/// Returns the operand prefix for writing the object's size.
fn inlineLengthPrefix(frame: bool) []const u8 {
    return if (frame) x86.MOV_QWORD_RBP_DISP32_IMM32_PREFIX else x86.MOV_QWORD_RSP_DISP32_IMM32_PREFIX;
}

/// Returns the operand prefix for writing the original terminator.
fn inlineNulPrefix(frame: bool) []const u8 {
    return if (frame) x86.MOV_BYTE_RBP_DISP32_IMM8_PREFIX else x86.MOV_BYTE_RSP_DISP32_IMM8_PREFIX;
}

/// Returns the total size of the original size and terminator stores.
fn inlineSpan(frame: bool) usize {
    return inlineLengthPrefix(frame).len + inlineNulPrefix(frame).len + 3 * FIELD_SIZE + 1;
}

/// Returns the displacement-based address calculation for the frame or stack.
fn inlineAddressPrefix(frame: bool) []const u8 {
    return if (frame) x86.LEA_R11_RBP_DISP32_PREFIX else x86.LEA_R11_RSP_DISP32_PREFIX;
}

/// Returns the pointer comparison for the frame or stack object.
fn inlineComparePrefix(frame: bool) []const u8 {
    return if (frame) x86.CMP_RBP_DISP32_R11_PREFIX else x86.CMP_RSP_DISP32_R11_PREFIX;
}

/// Returns the vector store for the frame or stack buffer.
fn inlineVectorStorePrefix(frame: bool) []const u8 {
    return if (frame) x86.MOVUPS_RBP_DISP32_XMM0_PREFIX else x86.MOVUPS_RSP_DISP32_XMM0_PREFIX;
}

const R11Chunk = struct {
    width: usize,
    load: []const u8,
    rbp_store: []const u8,
    rsp_store: []const u8,
};

const R11_CHUNKS = [_]R11Chunk{
    .{
        .width = 8,
        .load = x86.MOV_R11_RIP_PREFIX, // mov r11, QWORD PTR [rip + disp32]
        .rbp_store = x86.MOV_RBP_DISP32_R11_PREFIX, // mov QWORD PTR [rbp + disp32], r11
        .rsp_store = x86.MOV_RSP_DISP32_R11_PREFIX, // mov QWORD PTR [rsp + disp32], r11
    },
    .{
        .width = 4,
        .load = x86.MOV_R11D_RIP_PREFIX, // mov r11d, DWORD PTR [rip + disp32]
        .rbp_store = x86.MOV_RBP_DISP32_R11D_PREFIX, // mov DWORD PTR [rbp + disp32], r11d
        .rsp_store = x86.MOV_RSP_DISP32_R11D_PREFIX, // mov DWORD PTR [rsp + disp32], r11d
    },
    .{
        .width = 2,
        .load = x86.MOV_R11W_RIP_PREFIX, // mov r11w, WORD PTR [rip + disp32]
        .rbp_store = x86.MOV_RBP_DISP32_R11W_PREFIX, // mov WORD PTR [rbp + disp32], r11w
        .rsp_store = x86.MOV_RSP_DISP32_R11W_PREFIX, // mov WORD PTR [rsp + disp32], r11w
    },
    .{
        .width = 1,
        .load = x86.MOV_R11B_RIP_PREFIX, // mov r11b, BYTE PTR [rip + disp32]
        .rbp_store = x86.MOV_RBP_DISP32_R11B_PREFIX, // mov BYTE PTR [rbp + disp32], r11b
        .rsp_store = x86.MOV_RSP_DISP32_R11B_PREFIX, // mov BYTE PTR [rsp + disp32], r11b
    },
};

const MOV_RDI_RAX = "\x48\x89\xc7"; // mov rdi, rax
const LEA_RSI_RIP_PREFIX = "\x48\x8d\x35"; // lea rsi, [rip + disp32]
const MOV_R11_RAX = "\x49\x89\xc3"; // mov r11, rax

const PRESERVED_PUSH =
    "\x50" ++ // push rax
    "\x51" ++ // push rcx
    "\x56" ++ // push rsi
    "\x57"; // push rdi

const PRESERVED_POP =
    "\x5f" ++ // pop rdi
    "\x5e" ++ // pop rsi
    "\x59" ++ // pop rcx
    "\x58"; // pop rax

const SAVE_CALLER_GPRS =
    "\x50" ++ // push rax
    "\x51" ++ // push rcx
    "\x52" ++ // push rdx
    "\x56" ++ // push rsi
    "\x57" ++ // push rdi
    "\x41\x50" ++ // push r8
    "\x41\x51" ++ // push r9
    "\x41\x52"; // push r10

const RESTORE_CALLER_GPRS =
    "\x41\x5a" ++ // pop r10
    "\x41\x59" ++ // pop r9
    "\x41\x58" ++ // pop r8
    "\x5f" ++ // pop rdi
    "\x5e" ++ // pop rsi
    "\x5a" ++ // pop rdx
    "\x59" ++ // pop rcx
    "\x58"; // pop rax

const SUB_RSP_128 = "\x48\x81\xec\x80\x00\x00\x00"; // sub rsp, 128
const ADD_RSP_128 = "\x48\x81\xc4\x80\x00\x00\x00"; // add rsp, 128
const XMM_ARG_COUNT: usize = 8;
const XMM_STACK_STRIDE: usize = 5; // movups [rsp + disp8], xmmN / movups xmmN, [rsp + disp8]

/// Returns the `r11`-only copy code size for `length + 1` bytes into `[base + buffer]`.
fn generalSsoCopySize(frame: bool, length: usize) usize {
    const count = length + 1;
    if (count == PAYLOAD_SIZE) {
        const chunk = R11_CHUNKS[0];
        const store = if (frame) chunk.rbp_store else chunk.rsp_store;
        return 2 * (chunk.load.len + FIELD_SIZE + store.len + FIELD_SIZE);
    }
    var size: usize = 0;
    for (R11_CHUNKS) |chunk| {
        if (count & chunk.width != 0) {
            const store = if (frame) chunk.rbp_store else chunk.rsp_store;
            size += chunk.load.len + FIELD_SIZE + store.len + FIELD_SIZE;
        }
    }
    return size;
}

/// Returns the fallback offset for a general SSO stub using `r11` only.
fn generalSsoFallback(frame: bool, length_size: usize, length: usize) usize {
    return inlineAddressPrefix(frame).len + inlineComparePrefix(frame).len + 2 * FIELD_SIZE + 2 +
        generalSsoCopySize(frame, length) + length_size + JUMP_SIZE;
}

fn inlineStoreR11Prefix(frame: bool) []const u8 {
    return if (frame) x86.MOV_RBP_DISP32_R11_PREFIX else x86.MOV_RSP_DISP32_R11_PREFIX;
}

/// Returns the fallback offset for a heap-allocating general SSO stub.
fn generalSsoHeapFallback(frame: bool, length_size: usize) usize {
    const save_xmm = SUB_RSP_128.len + XMM_ARG_COUNT * XMM_STACK_STRIDE;
    const restore_xmm = XMM_ARG_COUNT * XMM_STACK_STRIDE + ADD_RSP_128.len;
    const alloc_and_copy = SAVE_CALLER_GPRS.len + save_xmm + 1 + FIELD_SIZE + CALL_SIZE +
        MOV_RDI_RAX.len + LEA_RSI_RIP_PREFIX.len + FIELD_SIZE + 1 + FIELD_SIZE +
        x86.REP_MOVSB.len + MOV_R11_RAX.len + restore_xmm + RESTORE_CALLER_GPRS.len;
    return inlineAddressPrefix(frame).len + inlineComparePrefix(frame).len + 2 * FIELD_SIZE +
        x86.JNZ_REL32_PREFIX.len + FIELD_SIZE +
        alloc_and_copy + inlineStoreR11Prefix(frame).len + FIELD_SIZE +
        inlineLengthPrefix(frame).len + 2 * FIELD_SIZE + length_size + JUMP_SIZE;
}

/// Returns the fallback offset after both checks, the copy and the translated length store.
fn inlineFallback(frame: bool, length_size: usize) usize {
    return 2 * inlineAddressPrefix(frame).len + inlineComparePrefix(frame).len + 3 * FIELD_SIZE +
        encoder.cmpReg(.rsi, .r11).len + 4 + INLINE_VECTOR_LOAD_SIZE + inlineVectorStorePrefix(frame).len +
        FIELD_SIZE + length_size + JUMP_SIZE;
}

const InlineSso = struct {
    object: i32,
    length: usize,
    length_size: usize,
    length_operand_offset: usize,
    span: usize,
    call_offset: usize,
};
const RecoveredSso = struct { block: u64, original: []const u8 };

/// Allows only non-flag-reading data movement, LEA, zeroing XOR, or NOP between NUL and CALL.
fn isSafeSplitSsoTailInstruction(inst: decoder.Instruction, bytes: []const u8) bool {
    var i: usize = 0;
    if (i < bytes.len and bytes[i] == 0x66) i += 1;
    if (i < bytes.len and bytes[i] >= 0x40 and bytes[i] <= 0x4f) i += 1;
    if (i >= bytes.len) return false;
    const op = bytes[i];
    return switch (op) {
        0x63, 0x88, 0x89, 0x8a, 0x8b, 0x8d, 0x90, 0xb0...0xbf, 0xc6, 0xc7 => true,
        0x31, 0x33 => inst.effects.zero_source,
        0x0f => i + 1 < bytes.len and switch (bytes[i + 1]) {
            0x1f, 0xb6, 0xb7, 0xbe, 0xbf => true,
            else => false,
        },
        else => false,
    };
}

/// Locates adjacent stack stores of a short string's length and terminator.
fn inlineSsoFields(
    code: []const u8,
    address: u64,
    frame: bool,
    dialogue: bool,
    general: bool,
) ?InlineSso {
    const base: Gpr = if (frame) .rbp else .rsp;
    const length_inst = decoder.decode(code, address) catch return null;
    const le = length_inst.effects;
    const imm = length_inst.immediates[0] orelse return null;
    if (length_inst.flow != .next or !le.writes_memory or !le.immediate_source or le.memory_base != base.slot() or le.memory_width != 8 or imm.bit_size != 32) return null;
    const field = std.math.cast(i32, le.displacement) orelse return null;
    if (field < std.math.minInt(i32) + 8 or (if (frame) field >= 0 else field < 8) or imm.value == 0 or imm.value >= PAYLOAD_SIZE) return null;
    const length: usize = @intCast(imm.value);
    const object = field - 8;

    if (code.len <= length_inst.length) return null;
    const nul_inst = decoder.decode(code[length_inst.length..], address + length_inst.length) catch return null;
    const ne = nul_inst.effects;
    const nul_imm = nul_inst.immediates[0] orelse return null;
    if (nul_inst.flow != .next or !ne.writes_memory or !ne.immediate_source or ne.memory_base != base.slot() or ne.memory_width != 1 or nul_imm.value != 0 or ne.displacement != @as(i64, object) + PAYLOAD_SIZE + @as(i64, @intCast(length))) return null;

    const span = length_inst.length + nul_inst.length;
    if (span < JUMP_SIZE) return null;
    const arg_mask: u16 = if (general) 0 else if (dialogue) Gpr.rcx.mask() else Gpr.rsi.mask();
    const forbidden = base.mask() | Gpr.rsp.mask() | arg_mask;
    var cursor = span;
    for (0..MAX_SPLIT_SSO_TAIL_INSTRUCTIONS + 1) |_| {
        if (cursor >= code.len) return null;
        const extra = decoder.decode(code[cursor..], address + cursor) catch return null;
        if (extra.flow == .call and (general or (code[cursor] == x86.CALL_REL32_OPCODE and cursor + CALL_SIZE <= code.len))) {
            if (extra.effects.registers_accessed & Gpr.r11.mask() != 0) return null;
            return .{
                .object = object,
                .length = length,
                .length_size = length_inst.length,
                .length_operand_offset = imm.byte_offset,
                .span = span,
                .call_offset = cursor,
            };
        }
        if (extra.flow != .next or !isSafeSplitSsoTailInstruction(extra, code[cursor..][0..extra.length]) or extra.effects.registers_written & forbidden != 0 or extra.effects.registers_accessed & Gpr.r11.mask() != 0 or (!general and extra.vector.accessed & Xmm.xmm0.mask() != 0)) return null;
        if (extra.effects.writes_memory) {
            if (extra.effects.memory_base == base.slot()) {
                if (extra.effects.displacement < @as(i64, object) + 32 and extra.effects.displacement + extra.effects.memory_width > object) return null;
            } else if (extra.rip_relative_address == null) {
                return null;
            }
        }
        cursor += extra.length;
        if (cursor - span > MAX_SPLIT_SSO_TAIL_BYTES) return null;
    }
    return null;
}

/// Confirms the write sequence preserves its buffer base and reaches the length store directly.
fn straightLineToSsoLength(code: []const u8, address: u64, base: Gpr) bool {
    var cursor: usize = 0;
    while (cursor < code.len) {
        const instruction = decoder.decode(code[cursor..], address + cursor) catch return false;
        if (instruction.flow != .next or instruction.effects.registers_written & base.mask() != 0) return false;
        cursor += instruction.length;
    }
    return true;
}

/// Accepts an immediate store that starts the inline string at its first byte.
fn startsInlineSsoStore(code: []const u8, address: u64, base: Gpr, object: i32) bool {
    const width: u8 = if (std.mem.startsWith(u8, code, x86.MOV_BYTE_IMM_TO_RM_PREFIX))
        1
    else if (std.mem.startsWith(u8, code, x86.MOV_WORD_IMM_TO_RM_PREFIX))
        2
    else if (code[0] == x86.MOV_IMM_TO_RM_OPCODE)
        4
    else
        return false;
    const instruction = decoder.decode(code, address) catch return false;
    const effects = instruction.effects;
    return effects.writes_memory and effects.immediate_source and effects.memory_base == base.slot() and effects.memory_width == width and effects.displacement == @as(i64, object) + PAYLOAD_SIZE;
}

/// Indexes decoded instruction starts before looking backward for a split string store.
fn instructionStarts(allocator: std.mem.Allocator, code: []const u8, address: u64) !std.DynamicBitSetUnmanaged {
    var starts = try std.DynamicBitSetUnmanaged.initEmpty(allocator, code.len);
    var cursor: usize = 0;
    while (cursor < code.len) {
        const instruction = decoder.scanAddresses(code[cursor..], address + cursor) catch {
            cursor += 1;
            continue;
        };
        starts.set(cursor);
        cursor += instruction.length;
    }
    return starts;
}

/// Checks whether a straight-line setup stores `source_slot` into the object's data pointer.
fn storesInlinePointer(
    code: []const u8,
    address: u64,
    base: Gpr,
    object: i32,
    source_slot: u8,
    last_store: u64,
) bool {
    var cursor: usize = 0;
    var stored = false;
    while (cursor < code.len) {
        const inst = decoder.decode(code[cursor..], address + cursor) catch return false;
        const effects = inst.effects;
        const inst_addr = address + cursor;
        if (effects.writes_memory and effects.memory_base == base.slot() and effects.displacement < @as(i64, object) + 8 and effects.displacement + effects.memory_width > object) {
            if (effects.displacement == object and effects.memory_width == 8 and effects.source_register == source_slot and inst_addr < last_store) {
                stored = true;
            } else {
                stored = false;
            }
        } else if (stored and effects.registers_written & registers.registerBit(source_slot) != 0) {
            stored = false;
        }
        cursor += inst.length;
    }
    return stored;
}

/// Recovers a dictionary key assembled immediately before the verified short string fields.
fn recoverSplitSso(
    code: []const u8,
    starts: std.DynamicBitSetUnmanaged,
    field: usize,
    address: u64,
    fields: InlineSso,
    frame: bool,
    allow_heap: bool,
    dictionary: *const Dictionary,
    recovered: *std.ArrayList(assembled.Match),
    allocator: std.mem.Allocator,
) !?RecoveredSso {
    const base: Gpr = if (frame) .rbp else .rsp;
    var earliest: ?usize = null;
    var start = field;
    while (start > field -| STACK_SSO_LOOKBACK) {
        start -= 1;
        if (!starts.isSet(start)) continue;
        const setup = code[start..field];
        const block = address - (field - start);
        if (!straightLineToSsoLength(setup, block, base)) break;
        earliest = start;
    }
    const block_start = earliest orelse return null;
    const block = address - (field - block_start);
    recovered.clearRetainingCapacity();
    try assembled.scanCode(
        allocator,
        code[block_start .. field + fields.span],
        block,
        "",
        0,
        dictionary,
        recovered,
    );
    for (recovered.items) |match| {
        if (match.text.len != fields.length or (!allow_heap and match.translation_bytes >= PAYLOAD_SIZE)) continue;
        if (match.terminated and match.base_register_slot == base.slot() and match.displacement == @as(i64, fields.object) + 16) {
            if (!hasSafeMemoryWrites(
                code[block_start..field],
                block,
                base,
                fields.object,
                base.slot(),
                match.first_store,
                match.last_store,
            )) continue;
            return .{ .block = block, .original = match.text };
        }
        if (match.displacement == 0 and match.base_register_slot != 0 and hasSafeMemoryWrites(
            code[block_start..field],
            block,
            base,
            fields.object,
            match.base_register_slot,
            match.first_store,
            match.last_store,
        ) and storesInlinePointer(
            code[block_start..field],
            block,
            base,
            fields.object,
            match.base_register_slot,
            match.last_store,
        ))
            return .{ .block = block, .original = match.text };
    }
    return null;
}

/// Rejects unproved alias writes and post-store text overwrites before the length store.
fn hasSafeMemoryWrites(
    code: []const u8,
    address: u64,
    base: Gpr,
    object: i32,
    text_base_slot: u8,
    first_store: u64,
    last_store: u64,
) bool {
    var cursor: usize = 0;
    while (cursor < code.len) {
        const inst = decoder.decode(code[cursor..], address + cursor) catch return false;
        const inst_addr = address + cursor;
        cursor += inst.length;
        if (inst_addr < first_store) continue;
        const effects = inst.effects;
        if (!effects.writes_memory) continue;
        if (effects.memory_base == base.slot()) {
            const overlaps_text = effects.displacement < @as(i64, object) + 32 and effects.displacement + effects.memory_width > @as(i64, object) + 16;
            if (overlaps_text and (text_base_slot != base.slot() or inst_addr > last_store)) return false;
        } else if (effects.memory_base == text_base_slot) {
            if (inst_addr > last_store) return false;
        } else {
            return false;
        }
    }
    return true;
}

/// Finds split short string constructions passed to a verified renderer or dialogue consumer.
fn splitSsoDeleteTarget(
    executable: []const u8,
    code: []const u8,
    address: u64,
    frame: bool,
    object: i32,
    delete_slot: u64,
) !bool {
    const base_slot = if (frame) Gpr.rbp.slot() else Gpr.rsp.slot();
    var cursor: usize = 0;
    var inline_regs: u16 = 0;
    var rdi_has_obj = false;
    var spilled_slot: ?i64 = null;
    for (0..24) |_| {
        if (cursor >= code.len) return false;
        const tail = code[cursor..];
        const step = decoder.decode(tail, address + cursor) catch return false;
        if (step.flow == .next) {
            const e = step.effects;
            if (e.registers_written & Gpr.rbp.mask() != 0 or e.registers_written & Gpr.rsp.mask() != 0) return false;
            if (e.writes_memory and e.memory_base == base_slot and e.displacement < @as(i64, object) + 32 and e.displacement + e.memory_width > object) return false;
            if (e.destination_register != 0 and (e.registers_written & registers.registerBit(e.destination_register)) != 0) {
                const dst_bit = registers.registerBit(e.destination_register);
                inline_regs &= ~dst_bit;
                if (e.destination_register == Gpr.rdi.slot()) rdi_has_obj = false;
                if (!e.reads_memory and !e.writes_memory and e.source_memory == null) {
                    if (e.base_address) |ba| {
                        if (ba.register == base_slot and ba.displacement == @as(i64, object) + PAYLOAD_SIZE) {
                            inline_regs |= dst_bit;
                        }
                    }
                } else if (e.source_memory) |sm| {
                    if (e.destination_register == Gpr.rdi.slot() and sm.base == base_slot and sm.width == 8 and sm.displacement == object) {
                        rdi_has_obj = true;
                    }
                }
            }
            if (e.writes_memory and e.memory_base == base_slot and e.memory_width == 8 and e.source_register != 0 and (inline_regs & registers.registerBit(e.source_register)) != 0) {
                spilled_slot = e.displacement;
            }
            if (rdi_has_obj and e.registers_written == 0 and !e.writes_memory) {
                const is_cmp_inline = blk: {
                    if ((e.registers_read & Gpr.rdi.mask()) == 0) break :blk false;
                    if ((e.registers_read & inline_regs) != 0) break :blk true;
                    if (spilled_slot) |slot| {
                        if (e.source_memory) |sm| {
                            if (sm.base == base_slot and sm.width == 8 and sm.displacement == slot) break :blk true;
                        }
                    }
                    break :blk false;
                };
                if (is_cmp_inline) {
                    const je_off = cursor + step.length;
                    if (je_off >= code.len) return false;
                    const skip = decoder.decode(code[je_off..], address + je_off) catch return false;
                    if (!std.mem.startsWith(u8, code[je_off..], x86.JE_REL32_PREFIX) and code[je_off] != x86.JE_REL8_OPCODE) return false;
                    const cap_off = je_off + skip.length;
                    const cap_step = decoder.decode(code[cap_off..], address + cap_off) catch return false;
                    if (cap_step.flow != .next or cap_step.effects.destination_register != Gpr.rax.slot()) return false;
                    const sm = cap_step.effects.source_memory orelse return false;
                    if (sm.base != base_slot or sm.width != 8 or sm.displacement != @as(i64, object) + 16) return false;
                    const lea_off = cap_off + cap_step.length;
                    if (lea_off + x86.LEA_RSI_RAX_PLUS_ONE.len + CALL_SIZE > code.len) return false;
                    if (!std.mem.startsWith(u8, code[lea_off..], x86.LEA_RSI_RAX_PLUS_ONE)) return false;
                    const call_off = lea_off + x86.LEA_RSI_RAX_PLUS_ONE.len;
                    if (code[call_off] != x86.CALL_REL32_OPCODE) return false;
                    const skip_target = skip.branch_target orelse return false;
                    if (skip_target < address + call_off + CALL_SIZE) return false;
                    const del_call = decoder.decode(code[call_off..], address + call_off) catch return false;
                    return try elf.isImportThunk(executable, del_call.branch_target orelse return false, delete_slot);
                }
            }
            cursor += step.length;
            continue;
        }
        return false;
    }
    return false;
}

fn transferInlineAliasMask(
    code: []const u8,
    text_address: u64,
    start_addr: u64,
    end_addr: u64,
    base_slot: u8,
    buf_disp: i64,
    initial_mask: u16,
) u16 {
    var mask = initial_mask;
    var pc = start_addr;
    while (pc < end_addr) {
        if (pc < text_address) break;
        const pos: usize = @intCast(pc - text_address);
        if (pos >= code.len) break;
        const step = decoder.decode(code[pos..], pc) catch break;
        const e = step.effects;
        // Modifying the frame/stack base invalidates all earlier `[base_slot + disp]` aliases.
        if ((e.registers_written & registers.registerBit(base_slot)) != 0) {
            mask = 0;
        }
        const copied_inline = e.move_width == 8 and e.source_register != 0 and (mask & registers.registerBit(e.source_register)) != 0;
        mask &= ~e.registers_written;
        if (copied_inline and e.destination_register != 0) {
            mask |= registers.registerBit(e.destination_register);
        }
        if (e.destination_register != 0 and (e.registers_written & registers.registerBit(e.destination_register)) != 0) {
            if (e.base_address) |ba| {
                if (ba.register == base_slot and ba.displacement == buf_disp) {
                    mask |= registers.registerBit(e.destination_register);
                }
            }
        }
        if (step.flow == .call) {
            // Caller-saved registers do not survive across calls.
            mask &= Gpr.maskOf(&.{ .rbx, .rbp, .rsp, .r12, .r13, .r14, .r15 });
        }
        pc += step.length;
    }
    return mask;
}

fn preWindowInlineAliasMask(
    allocator: std.mem.Allocator,
    cfg_cache: *function_cfg.CfgCache,
    executable: []const u8,
    code: []const u8,
    text_address: u64,
    match_block: u64,
    frame: bool,
    object: i32,
) !u16 {
    const cfg = (try cfg_cache.getOrBuild(allocator, executable, match_block)) orelse return 0;
    if (cfg.blocks.len == 0 or cfg.blocks[0].start != cfg.begin or cfg.blocks.len > 512) return 0;
    const target_idx = cfg.blockAt(match_block) orelse return 0;
    const base_slot = if (frame) Gpr.rbp.slot() else Gpr.rsp.slot();
    const buf_disp: i64 = @as(i64, object) + PAYLOAD_SIZE;

    const in_masks = try allocator.alloc(u16, cfg.blocks.len);
    defer allocator.free(in_masks);
    @memset(in_masks, 0);
    const out_masks = try allocator.alloc(u16, cfg.blocks.len);
    defer allocator.free(out_masks);
    @memset(out_masks, 0);
    const visited = try allocator.alloc(bool, cfg.blocks.len);
    defer allocator.free(visited);
    @memset(visited, false);

    var work: std.ArrayList(u32) = .empty;
    defer work.deinit(allocator);
    try work.append(allocator, 0);

    while (work.items.len > 0) {
        const idx = work.pop().?;
        const blk = cfg.blocks[idx];
        const out_m = transferInlineAliasMask(
            code,
            text_address,
            blk.start,
            blk.end,
            base_slot,
            buf_disp,
            in_masks[idx],
        );
        if (visited[idx] and out_m == out_masks[idx]) continue;
        visited[idx] = true;
        out_masks[idx] = out_m;
        for (blk.succs) |succ_opt| {
            const succ = succ_opt orelse continue;
            const merged = in_masks[succ] | out_m;
            if (!visited[succ] or merged != in_masks[succ]) {
                in_masks[succ] = merged;
                try work.append(allocator, succ);
            }
        }
    }
    const target_blk = cfg.blocks[target_idx];
    return transferInlineAliasMask(
        code,
        text_address,
        target_blk.start,
        match_block,
        base_slot,
        buf_disp,
        in_masks[target_idx],
    );
}

fn noLiveInlineBufferAliases(
    code: []const u8,
    address: u64,
    frame: bool,
    object: i32,
    initial_mask: u16,
) bool {
    const base_slot = if (frame) Gpr.rbp.slot() else Gpr.rsp.slot();
    const buf_disp: i64 = @as(i64, object) + PAYLOAD_SIZE;
    var inline_mask: u16 = initial_mask;
    var cursor: usize = 0;
    while (cursor < code.len) {
        const step = decoder.decode(code[cursor..], address + cursor) catch return false;
        if (step.flow != .next) return false;
        const e = step.effects;
        if (e.reads_memory) {
            if (e.memory_base == base_slot and e.displacement + e.memory_width > buf_disp and e.displacement < buf_disp + PAYLOAD_SIZE) return false;
            for ([_]?decoder.MemoryRead{ e.memory_read, e.source_memory }) |maybe_mr| {
                const mr = maybe_mr orelse continue;
                if (mr.base == base_slot and mr.displacement + mr.width > buf_disp and mr.displacement < buf_disp + PAYLOAD_SIZE) return false;
            }
        }
        if (e.reads_memory and (e.registers_read & inline_mask) != 0) return false;
        if (e.writes_memory) {
            if (e.memory_base != 0 and (inline_mask & registers.registerBit(e.memory_base)) != 0) return false;
            if (e.source_register != 0 and (inline_mask & registers.registerBit(e.source_register)) != 0) {
                if (e.memory_base != base_slot or e.displacement != object) return false;
            }
        }
        if (e.base_address) |ba| {
            if ((inline_mask & registers.registerBit(ba.register)) != 0) return false;
        }
        const copied_inline = e.move_width == 8 and e.source_register != 0 and (inline_mask & registers.registerBit(e.source_register)) != 0;
        inline_mask &= ~e.registers_written;
        if (copied_inline and e.destination_register != 0) {
            inline_mask |= registers.registerBit(e.destination_register);
        }
        if (e.destination_register != 0 and (e.registers_written & registers.registerBit(e.destination_register)) != 0) {
            if (e.base_address) |ba| {
                if (ba.register == base_slot and ba.displacement == buf_disp) {
                    inline_mask |= registers.registerBit(e.destination_register);
                }
            }
        }
        cursor += step.length;
    }
    return inline_mask == 0;
}

fn collectSplitSso(
    executable: []const u8,
    text: executable_layout.Section,
    starts: std.DynamicBitSetUnmanaged,
    dictionary: *const Dictionary,
    frame: bool,
    render_slots: []const ?u64,
    dialogue: bool,
    allocator_thunk: ?u64,
    delete_slot: ?u64,
    cfg_cache: *function_cfg.CfgCache,
    recovered: *std.ArrayList(assembled.Match),
    candidates: *std.ArrayList(Candidate),
    allocator: std.mem.Allocator,
) !void {
    const code = executable[text.offset..][0..text.size];
    const existing = candidates.items.len;
    var cursor: usize = 0;
    while (std.mem.indexOfPos(u8, code, cursor, "\x48\xc7")) |field| {
        cursor = field + 1;
        if (!starts.isSet(field)) continue;
        const fields = inlineSsoFields(
            code[field..],
            text.address + field,
            frame,
            dialogue,
            !dialogue,
        ) orelse continue;
        const address = text.address + field;
        const call = decoder.decode(code[field + fields.call_offset ..], address + fields.call_offset) catch continue;
        if (call.flow != .call) continue;
        var general_sso = false;
        if (call.branch_target) |target| {
            if (dialogue) {
                const body = (try elf.codeAt(executable, target)) orelse continue;
                if (!isDialogueConsumer(body)) continue;
            } else if (try isConsumer(executable, target, render_slots)) {
                if (inlineSsoFields(
                    code[field..],
                    text.address + field,
                    frame,
                    false,
                    false,
                ) == null) continue;
            } else {
                general_sso = true;
            }
        } else {
            if (dialogue) continue;
            general_sso = true;
        }
        for (candidates.items[0..existing]) |candidate| {
            if (candidate.sso_immediate and candidate.address + candidate.span == address + fields.call_offset) break;
        } else {
            const allow_heap = if (allocator_thunk != null and delete_slot != null) blk: {
                const cleanup_off = field + fields.call_offset + call.length;
                const cleanup = code[cleanup_off..][0..@min(DIALOGUE_DELETE_WINDOW, code.len - cleanup_off)];
                break :blk try splitSsoDeleteTarget(
                    executable,
                    cleanup,
                    text.address + cleanup_off,
                    frame,
                    fields.object,
                    delete_slot.?,
                );
            } else false;
            const match = (try recoverSplitSso(
                code,
                starts,
                field,
                address,
                fields,
                frame,
                general_sso and allow_heap,
                dictionary,
                recovered,
                allocator,
            )) orelse continue;
            const block_off: usize = @intCast(match.block - text.address);
            const can_promote = if (general_sso and allow_heap) blk: {
                const pre_mask = try preWindowInlineAliasMask(
                    allocator,
                    cfg_cache,
                    executable,
                    code,
                    text.address,
                    match.block,
                    frame,
                    fields.object,
                );
                break :blk noLiveInlineBufferAliases(
                    code[block_off .. field + fields.call_offset],
                    match.block,
                    frame,
                    fields.object,
                    pre_mask,
                );
            } else false;
            try candidates.append(allocator, .{
                .block = match.block,
                .address = address,
                .span = fields.span,
                .load_file_offset = text.offset + field,
                .length_file_offset = text.offset + field + fields.length_operand_offset,
                .original = match.original,
                .growable = can_promote,
                .sso_allocator = null,
                .general_sso_allocator = if (can_promote) allocator_thunk else null,
                .inline_object = fields.object,
                .inline_frame = frame,
                .inline_dialogue = dialogue,
                .general_sso = general_sso,
                .inline_length_size = fields.length_size,
            });
        }
    }
}

const DIALOGUE_FIELD_SIZE = x86.MOV_QWORD_RBP_DISP32_IMM32_PREFIX.len + 2 * FIELD_SIZE;
const DIALOGUE_FIELDS_SIZE = 2 * DIALOGUE_FIELD_SIZE;
const DIALOGUE_CALL_WINDOW = 160;
const DIALOGUE_DELETE_WINDOW = 96;
const DIALOGUE_ALLOCATION_SETUP = 2 * (x86.MOV_RBP_DISP32_RAX_PREFIX.len + FIELD_SIZE);
const DIALOGUE_STUB_HEAD = encoder.movRegToRm(.r11, .rax).len + x86.MOV_RAX_RBP_DISP32_PREFIX.len + FIELD_SIZE;
const DIALOGUE_STUB_TAIL = encoder.movRegToRm(.rax, .r11).len + JUMP_SIZE;

const DialogueHeap = struct { object: i32, allocation: usize };

const HeapNopSpan = struct { file_offset: usize = 0, len: u8 = 0 };
const GeneralHeap = struct {
    alloc_imm_offset: usize,
    alloc_call_offset: usize,
    alloc_call_address: u64,
    alloc_target: u64,
    capacity_operand: usize,
    length_operand: usize,
    nop_count: u8 = 0,
    nop_spans: [12]HeapNopSpan = @splat(.{}),
};

const GENERAL_HEAP_PUSH =
    "\x51" ++ // push rcx
    "\x56" ++ // push rsi
    "\x57"; // push rdi
const GENERAL_HEAP_POP =
    "\x5f" ++ // pop rdi
    "\x5e" ++ // pop rsi
    "\x59"; // pop rcx
const GENERAL_HEAP_STUB_SIZE =
    1 + FIELD_SIZE + // mov edi, imm32
    CALL_SIZE + // call _Znwm@plt
    GENERAL_HEAP_PUSH.len +
    MOV_RDI_RAX.len +
    LEA_RSI_RIP_PREFIX.len + FIELD_SIZE +
    1 + FIELD_SIZE + // mov ecx, imm32
    x86.REP_MOVSB.len +
    GENERAL_HEAP_POP.len +
    JUMP_SIZE;

const DialogueAssembly = struct { copy_end: usize, fields: usize, call: usize };

/// Reads a signed frame displacement from the specified instruction prefix.
fn frameDisplacement(code: []const u8, prefix: []const u8) ?i32 {
    if (code.len < prefix.len + FIELD_SIZE or !std.mem.startsWith(u8, code, prefix)) return null;
    return std.mem.readInt(i32, code[prefix.len..][0..FIELD_SIZE], .little);
}

/// Reads a verified immediate field of a heap string in the frame.
fn dialogueField(code: []const u8, slot: i32, length: usize) bool {
    if (code.len < DIALOGUE_FIELD_SIZE or frameDisplacement(code, x86.MOV_QWORD_RBP_DISP32_IMM32_PREFIX) != slot) return false;
    return std.mem.readInt(u32, code[DIALOGUE_FIELD_SIZE - FIELD_SIZE ..][0..FIELD_SIZE], .little) == length;
}

/// Checks the pointer store, both size fields and passage of the same frame object in RCX.
fn matchDialogueAssembly(code: []const u8, address: u64, object: i32, length: usize) ?DialogueAssembly {
    var cursor: usize = 0;
    var fields: ?usize = null;
    var copy_end: ?usize = null;
    var arg_matches = false;
    var rax_is_allocation = true;
    var pointer_installed = false;
    while (cursor < code.len) {
        const tail = code[cursor..];
        const step = decoder.decode(tail, address + cursor) catch return null;
        if (step.flow == .call and tail[0] == x86.CALL_REL32_OPCODE) {
            if (!arg_matches) return null;
            return .{ .copy_end = copy_end orelse return null, .fields = fields orelse return null, .call = cursor };
        }
        const effects = step.effects;
        if (step.flow != .next or effects.registers_written & Gpr.rbp.mask() != 0) return null;
        if (effects.registers_written & Gpr.rcx.mask() != 0)
            arg_matches = frameDisplacement(tail, x86.LEA_RCX_RBP_DISP32_PREFIX) == object;
        if (effects.registers_written & Gpr.rax.mask() != 0 and rax_is_allocation) {
            rax_is_allocation = false;
            copy_end = cursor;
        }

        if (dialogueField(tail, object + 16, length)) {
            if (!pointer_installed or fields != null or !dialogueField(tail[DIALOGUE_FIELD_SIZE..], object + 8, length)) return null;
            fields = cursor;
            cursor += DIALOGUE_FIELDS_SIZE;
            continue;
        }
        if (fields != null and (effects.registers_accessed & Gpr.r11.mask() != 0 or step.vector.accessed & Xmm.xmm0.mask() != 0)) return null;
        if (effects.writes_memory) {
            if (effects.memory_base == Gpr.rbp.slot()) {
                const start = effects.displacement;
                const end = start + effects.memory_width;
                if (start < object + 32 and end > object) {
                    if (!rax_is_allocation or fields != null or pointer_installed or frameDisplacement(tail, x86.MOV_RBP_DISP32_RAX_PREFIX) != object) return null;
                    pointer_installed = true;
                }
            } else if (effects.memory_base == Gpr.rax.slot()) {
                if (!rax_is_allocation or fields != null or effects.displacement < 0 or effects.displacement + effects.memory_width > length + 1) return null;
            } else if (effects.memory_base != Gpr.rsp.slot()) return null;
        }
        cursor += step.length;
    }
    return null;
}

/// Verifies that cleanup of the same object uses its capacity plus one for sized deletion.
fn dialogueDeleteTarget(code: []const u8, address: u64, object: i32, inline_slot: i32) ?u64 {
    var cursor: usize = 0;
    var same_pointer = false;
    while (cursor < code.len) {
        const tail = code[cursor..];
        const step = decoder.decode(tail, address + cursor) catch return null;
        if (step.flow != .next or step.effects.registers_written & Gpr.rbp.mask() != 0) return null;
        if (step.effects.registers_written & Gpr.rdi.mask() != 0)
            same_pointer = frameDisplacement(tail, x86.MOV_RDI_RBP_DISP32_PREFIX) == object;
        if (step.effects.writes_memory and step.effects.memory_base == Gpr.rbp.slot() and step.effects.displacement < object + 32 and step.effects.displacement + step.effects.memory_width > object) return null;
        cursor += step.length;
        if (!same_pointer or frameDisplacement(tail, x86.CMP_RDI_RBP_DISP32_PREFIX) != inline_slot) continue;
        const skip = decoder.decode(code[cursor..], address + cursor) catch return null;
        if (!std.mem.startsWith(u8, code[cursor..], x86.JE_REL32_PREFIX) and code[cursor] != x86.JE_REL8_OPCODE) return null;
        cursor += skip.length;
        if (frameDisplacement(code[cursor..], x86.MOV_RAX_RBP_DISP32_PREFIX) != object + 16) return null;
        cursor += x86.MOV_RAX_RBP_DISP32_PREFIX.len + FIELD_SIZE;
        if (!std.mem.startsWith(u8, code[cursor..], x86.LEA_RSI_RAX_PLUS_ONE)) return null;
        cursor += x86.LEA_RSI_RAX_PLUS_ONE.len;
        if (cursor >= code.len or code[cursor] != x86.CALL_REL32_OPCODE) return null;
        const destination = skip.branch_target orelse return null;
        if (destination >= address and destination < address + cursor + CALL_SIZE) return null;
        const call = decoder.decode(code[cursor..], address + cursor) catch return null;
        return call.branch_target;
    }
    return null;
}

/// Locates heap strings built in an RBP frame and passed to the verified dialogue consumer.
fn collectDialogueHeap(
    executable: []const u8,
    text: executable_layout.Section,
    dictionary: *const Dictionary,
    imports: struct { allocate: u64, delete: u64, strings: executable_layout.Section },
    recovered: *std.ArrayList(assembled.Match),
    candidates: *std.ArrayList(Candidate),
    allocator: std.mem.Allocator,
) !void {
    const code = executable[text.offset..][0..text.size];
    const lea_size = x86.LEA_RAX_RBP_DISP32_PREFIX.len + FIELD_SIZE;
    const store_size = x86.MOV_RBP_DISP32_RAX_PREFIX.len + FIELD_SIZE;
    const size_load = x86.MOV_EDI_IMM32_PREFIX.len + FIELD_SIZE;
    var cursor: usize = 0;
    while (std.mem.indexOfPos(u8, code, cursor, x86.MOV_EDI_IMM32_PREFIX)) |start| {
        cursor = start + 1;
        if (start < lea_size or code.len - start < size_load + DIALOGUE_ALLOCATION_SETUP + CALL_SIZE) continue;
        const request = std.mem.readInt(u32, code[start + 1 ..][0..FIELD_SIZE], .little);
        if (request <= PAYLOAD_SIZE or request > MAX_ALLOCATION_SIZE) continue;
        const inline_address = frameDisplacement(code[start - lea_size .. start], x86.LEA_RAX_RBP_DISP32_PREFIX) orelse
            continue;
        const inline_slot = frameDisplacement(code[start + size_load ..], x86.MOV_RBP_DISP32_RAX_PREFIX) orelse
            continue;
        const object = frameDisplacement(code[start + size_load + store_size ..], x86.MOV_RBP_DISP32_RAX_PREFIX) orelse
            continue;
        if (object >= -32 or inline_address != object + 16 or inline_slot >= object and inline_slot < object + 32)
            continue;
        const allocate_call = start + size_load + DIALOGUE_ALLOCATION_SETUP;
        if (code[allocate_call] != x86.CALL_REL32_OPCODE) continue;
        const allocate = decoder.decode(code[allocate_call..], text.address + allocate_call) catch continue;
        if (!try elf.isImportThunk(executable, allocate.branch_target orelse continue, imports.allocate)) continue;
        const body_start = allocate_call + CALL_SIZE;
        const body = code[body_start..][0..@min(DIALOGUE_CALL_WINDOW, code.len - body_start)];
        const address = text.address + body_start;
        const shape = matchDialogueAssembly(body, address, object, request - 1) orelse continue;
        const call = decoder.decode(body[shape.call..], address + shape.call) catch continue;
        const consumer = (try elf.codeAt(executable, call.branch_target orelse continue)) orelse continue;
        if (!isDialogueConsumer(consumer)) continue;
        const cleanup_start = body_start + shape.call + CALL_SIZE;
        const cleanup = code[cleanup_start..][0..@min(DIALOGUE_DELETE_WINDOW, code.len - cleanup_start)];
        const delete = dialogueDeleteTarget(cleanup, text.address + cleanup_start, object, inline_slot) orelse continue;
        if (!try elf.isImportThunk(executable, delete, imports.delete)) continue;
        recovered.clearRetainingCapacity();
        try assembled.scanCode(
            allocator,
            body[0..shape.copy_end],
            address,
            executable[imports.strings.offset..][0..imports.strings.size],
            imports.strings.address,
            dictionary,
            recovered,
        );
        for (recovered.items) |match| {
            if (!match.terminated or match.base_register_slot != Gpr.rax.slot() or match.displacement != 0 or match.text.len != request - 1 or match.translation_bytes < PAYLOAD_SIZE) continue;
            try candidates.append(allocator, .{
                .block = text.address + start - lea_size,
                .address = address + shape.fields,
                .span = DIALOGUE_FIELDS_SIZE,
                .load_file_offset = text.offset + body_start + shape.fields,
                .length_file_offset = text.offset + body_start + shape.fields + DIALOGUE_FIELDS_SIZE - FIELD_SIZE,
                .original = match.text,
                .growable = true,
                .dialogue_heap = .{ .object = object, .allocation = text.offset + start + 1 },
            });
        }
    }
}

/// Copies the dialogue translation into the resized buffer and restores RAX before continuing.
fn writeDialogueHeap(
    executable: []u8,
    candidate: Candidate,
    target: u64,
    length: u32,
    stub: executable_layout.Section,
    dialogue: DialogueHeap,
) !void {
    const original = executable[candidate.load_file_offset..][0..DIALOGUE_FIELDS_SIZE];
    const code = executable[stub.offset..][0..stub.size];
    const capacity = @max(length, candidate.original.len);
    std.mem.writeInt(u32, executable[dialogue.allocation..][0..FIELD_SIZE], @intCast(capacity + 1), .little);
    // mov r11, rax; mov rax, [rbp + object]
    @memcpy(code[0..encoder.movRegToRm(.r11, .rax).len], encoder.movRegToRm(.r11, .rax));
    const fields = encoder.movRegToRm(.r11, .rax).len + writeDisplacement(
        code[encoder.movRegToRm(.r11, .rax).len..],
        x86.MOV_RAX_RBP_DISP32_PREFIX,
        dialogue.object,
    );
    @memcpy(code[fields..][0..original.len], original);
    const capacity_operand = fields + DIALOGUE_FIELD_SIZE - FIELD_SIZE;
    std.mem.writeInt(u32, code[capacity_operand..][0..FIELD_SIZE], @intCast(capacity), .little);
    const copy_start = fields + DIALOGUE_FIELDS_SIZE;
    std.mem.writeInt(u32, code[copy_start - FIELD_SIZE ..][0..FIELD_SIZE], length, .little);
    const restore = copy_start + copyStubSize(length);
    try writePayloadCopy(
        code[copy_start..],
        stub.address + copy_start,
        target,
        length,
        stub.address + restore,
    );
    // mov rax, r11; jmp continuation
    @memcpy(code[restore..][0..encoder.movRegToRm(.rax, .r11).len], encoder.movRegToRm(.rax, .r11));
    const jump = restore + encoder.movRegToRm(.rax, .r11).len;
    try writeJump(code[jump..], stub.address + jump, candidate.address + candidate.span);
    try writeJump(original[0..JUMP_SIZE], candidate.address, stub.address);
    @memset(original[JUMP_SIZE..], x86.NOP_OPCODE);
}

const HeapImmField = struct { base: u8, disp: i64, imm_file_offset: usize };

fn findHeapStdStringDelete(
    allocator: std.mem.Allocator,
    cfg_cache: *function_cfg.CfgCache,
    executable: []const u8,
    code: []const u8,
    starts: std.DynamicBitSetUnmanaged,
    text_address: u64,
    after_call_off: usize,
    frame: bool,
    object: i32,
    delete_slot: u64,
) !bool {
    const base_slot = if (frame) Gpr.rbp.slot() else Gpr.rsp.slot();
    const limit = @min(code.len, after_call_off + 256);
    var pos = after_call_off;
    while (pos < limit) {
        if (!starts.isSet(pos)) {
            pos += 1;
            continue;
        }
        const step = decoder.decode(code[pos..], text_address + pos) catch break;
        const e = step.effects;
        if (step.flow == .ret or e.registers_written & (if (frame) Gpr.rbp.mask() else Gpr.rsp.mask()) != 0) break;
        if (e.writes_memory and e.memory_base == base_slot and e.displacement < @as(i64, object) + 24 and e.displacement + e.memory_width > object) break;
        if (e.destination_register == Gpr.rdi.slot()) {
            if (e.source_memory) |sm| {
                if (sm.base == base_slot and sm.width == 8 and sm.displacement == object) {
                    const tail = code[pos..@min(code.len, pos + DIALOGUE_DELETE_WINDOW)];
                    if (try splitSsoDeleteTarget(
                        executable,
                        tail,
                        text_address + pos,
                        frame,
                        object,
                        delete_slot,
                    )) {
                        return true;
                    }
                }
            }
        }
        pos += step.length;
    }
    return findHeapStdStringDeleteViaCfg(
        allocator,
        cfg_cache,
        executable,
        code,
        text_address,
        text_address + after_call_off,
        frame,
        object,
        delete_slot,
    );
}

fn findHeapStdStringDeleteViaCfg(
    allocator: std.mem.Allocator,
    cfg_cache: *function_cfg.CfgCache,
    executable: []const u8,
    code: []const u8,
    text_address: u64,
    start_addr: u64,
    frame: bool,
    object: i32,
    delete_slot: u64,
) !bool {
    const cfg = (try cfg_cache.getOrBuild(allocator, executable, start_addr)) orelse return false;
    const start_idx = cfg.blockAt(start_addr) orelse return false;
    const base_slot = if (frame) Gpr.rbp.slot() else Gpr.rsp.slot();
    const base_mask = if (frame) Gpr.rbp.mask() else Gpr.rsp.mask();

    var work: [256]u32 = undefined;
    var work_len: usize = 1;
    work[0] = start_idx;
    var visited = try allocator.alloc(bool, cfg.blocks.len);
    defer allocator.free(visited);
    @memset(visited, false);
    visited[start_idx] = true;

    var saw_verified = false;
    while (work_len > 0) {
        work_len -= 1;
        const blk_idx = work[work_len];
        const blk = cfg.blocks[blk_idx];
        var pc = if (blk_idx == start_idx and start_addr > blk.start) start_addr else blk.start;
        var verified = false;
        while (pc < blk.end) {
            if (pc < text_address) return false;
            const pos: usize = @intCast(pc - text_address);
            if (pos >= code.len) return false;
            const step = decoder.decode(code[pos..], pc) catch return false;
            const e = step.effects;
            if (step.flow == .ret or (e.registers_written & base_mask) != 0) return false;
            if (e.writes_memory and e.memory_base == base_slot and e.displacement < @as(i64, object) + 24 and e.displacement + e.memory_width > object) return false;
            if (e.destination_register == Gpr.rdi.slot()) {
                if (e.source_memory) |sm| {
                    if (sm.base == base_slot and sm.width == 8 and sm.displacement == object) {
                        const tail = code[pos..@min(code.len, pos + DIALOGUE_DELETE_WINDOW)];
                        if (try splitSsoDeleteTarget(
                            executable,
                            tail,
                            pc,
                            frame,
                            object,
                            delete_slot,
                        )) {
                            verified = true;
                            saw_verified = true;
                            break;
                        }
                    }
                }
            }
            pc += step.length;
        }
        if (verified) continue;
        switch (blk.term_flow) {
            .next, .call => {
                const succ = blk.succs[0] orelse return false;
                if (!visited[succ]) {
                    visited[succ] = true;
                    if (work_len >= work.len) return false;
                    work[work_len] = succ;
                    work_len += 1;
                }
            },
            .jump => {
                const succ = blk.succs[0] orelse return false;
                if (!visited[succ]) {
                    visited[succ] = true;
                    if (work_len >= work.len) return false;
                    work[work_len] = succ;
                    work_len += 1;
                }
            },
            .conditional => {
                for (blk.succs) |succ_opt| {
                    const succ = succ_opt orelse return false;
                    if (!visited[succ]) {
                        visited[succ] = true;
                        if (work_len >= work.len) return false;
                        work[work_len] = succ;
                        work_len += 1;
                    }
                }
            },
            .ret, .stop => return false,
        }
    }
    return saw_verified;
}

/// Locates `_Znwm`-backed `std::string` constructions passed to arbitrary consumers with verified `_ZdlPvm` cleanup.
const GeneralHeapBody = struct {
    consumer_call_off: usize,
    call_end_off: usize,
    frame: bool,
    object: i32,
    length_operand: usize,
    capacity_operand: usize,
    nop_count: u8,
    nop_spans: [12]HeapNopSpan,
};

/// Returns whether a dialogue heap candidate already owns `alloc_imm_offset`.
fn hasDialogueHeapAllocation(candidates: []const Candidate, alloc_imm_offset: usize) bool {
    for (candidates) |c| {
        if (c.dialogue_heap) |dh| {
            if (dh.allocation == alloc_imm_offset) return true;
        }
    }
    return false;
}

/// Finds the allocation import call following a `mov edi, imm32` size setup.
fn findGeneralHeapAllocCall(
    executable: []const u8,
    code: []const u8,
    text: executable_layout.Section,
    start: usize,
    allocate_import: u64,
) !?struct { call_off: usize, target: u64 } {
    var probe = start + 1 + FIELD_SIZE;
    for (0..4) |_| {
        if (probe >= code.len) return null;
        const step = decoder.decode(code[probe..], text.address + probe) catch return null;
        if (step.flow == .call) {
            if (step.length != CALL_SIZE or code[probe] != x86.CALL_REL32_OPCODE) return null;
            const target = step.branch_target orelse return null;
            if (!try elf.isImportThunk(executable, target, allocate_import)) return null;
            return .{ .call_off = probe, .target = target };
        }
        if (step.flow != .next or step.effects.registers_written & Gpr.rdi.mask() != 0) return null;
        probe += step.length;
    }
    return null;
}

/// Computes the next tracked allocation-relative register alias produced by `e`.
fn nextGeneralHeapAlias(e: decoder.Effects, alloc_offsets: [17]?i64) ?struct { reg: u8, off: i64 } {
    if (e.move_width == 8 and e.source_register != 0 and alloc_offsets[e.source_register] != null and e.destination_register != 0) {
        return .{ .reg = e.destination_register, .off = alloc_offsets[e.source_register].? };
    }
    if (e.destination_register == 0 or (e.registers_written & registers.registerBit(e.destination_register)) == 0) {
        return null;
    }
    const ba = e.base_address orelse return null;
    const base_off = alloc_offsets[ba.register] orelse return null;
    return .{ .reg = e.destination_register, .off = base_off + ba.displacement };
}

/// Scans the post-allocation body up to the consumer call and extracts `std::string` operands.
fn scanGeneralHeapBody(
    code: []const u8,
    text: executable_layout.Section,
    body_start: usize,
    request: u32,
) ?GeneralHeapBody {
    const body_limit = @min(code.len, body_start + DIALOGUE_CALL_WINDOW);
    var pos = body_start;
    var alloc_offsets: [17]?i64 = @splat(null);
    alloc_offsets[Gpr.rax.slot()] = 0;
    var ptr_base: u8 = 0;
    var ptr_disp: i64 = 0;
    var ptr_count: usize = 0;
    var imm_fields: [8]HeapImmField = undefined;
    var imm_count: usize = 0;
    var nop_spans: [12]HeapNopSpan = @splat(.{});
    var nop_count: u8 = 0;
    var consumer_call_off: ?usize = null;
    var consumer_call_len: usize = 0;
    var saw_rsp_write = false;

    while (pos < body_limit) {
        const step = decoder.decode(code[pos..], text.address + pos) catch return null;
        if (step.flow == .call) {
            consumer_call_off = pos;
            consumer_call_len = step.length;
            break;
        }
        if (step.flow != .next) return null;
        const e = step.effects;
        if (e.registers_written & Gpr.rsp.mask() != 0) saw_rsp_write = true;
        if (e.writes_memory) {
            if (e.memory_base != 0 and alloc_offsets[e.memory_base] != null) {
                if (e.indexed_write != null) return null;
                const write_off = alloc_offsets[e.memory_base].? + e.displacement;
                if (write_off < 0 or write_off + e.memory_width > request) return null;
                if (nop_count >= nop_spans.len) return null;
                nop_spans[nop_count] = .{ .file_offset = text.offset + pos, .len = step.length };
                nop_count += 1;
            } else if (e.memory_width == 8 and (e.memory_base == Gpr.rbp.slot() or e.memory_base == Gpr.rsp.slot())) {
                if (!e.immediate_source and e.source_register != 0 and alloc_offsets[e.source_register] == 0) {
                    ptr_base = e.memory_base;
                    ptr_disp = e.displacement;
                    ptr_count += 1;
                } else if (e.immediate_source) {
                    if (step.immediates[0]) |imm| {
                        if (imm.bit_size == 32 and imm.value == request - 1 and imm_count < imm_fields.len) {
                            imm_fields[imm_count] = .{
                                .base = e.memory_base,
                                .disp = e.displacement,
                                .imm_file_offset = text.offset + pos + imm.byte_offset,
                            };
                            imm_count += 1;
                        }
                    }
                }
            }
        }
        const next_alias = nextGeneralHeapAlias(e, alloc_offsets);
        for (1..alloc_offsets.len) |slot| {
            if ((e.registers_written & registers.registerBit(@intCast(slot))) != 0) {
                alloc_offsets[slot] = null;
            }
        }
        if (next_alias) |alias| alloc_offsets[alias.reg] = alias.off;
        pos += step.length;
    }

    const call_off = consumer_call_off orelse return null;
    if (ptr_count != 1 or nop_count == 0) return null;
    const frame = ptr_base == Gpr.rbp.slot();
    if (!frame and saw_rsp_write) return null;
    const object = std.math.cast(i32, ptr_disp) orelse return null;
    if ((frame and object >= -32) or (!frame and object < 0)) return null;

    var length_operand: ?usize = null;
    var capacity_operand: ?usize = null;
    for (imm_fields[0..imm_count]) |field| {
        if (field.base != ptr_base) continue;
        if (field.disp == ptr_disp + 8) length_operand = field.imm_file_offset;
        if (field.disp == ptr_disp + 16) capacity_operand = field.imm_file_offset;
    }
    return .{
        .consumer_call_off = call_off,
        .call_end_off = call_off + consumer_call_len,
        .frame = frame,
        .object = object,
        .length_operand = length_operand orelse return null,
        .capacity_operand = capacity_operand orelse return null,
        .nop_count = nop_count,
        .nop_spans = nop_spans,
    };
}

/// Scans `code_slice` for a terminated `rax` string matching `request - 1` bytes.
fn findGeneralHeapMatchedText(
    allocator: std.mem.Allocator,
    code_slice: []const u8,
    base_address: u64,
    literals: []const u8,
    strings_address: u64,
    dictionary: *const Dictionary,
    recovered: *std.ArrayList(assembled.Match),
    request: u32,
) !?[]const u8 {
    recovered.clearRetainingCapacity();
    try assembled.scanCode(
        allocator,
        code_slice,
        base_address,
        literals,
        strings_address,
        dictionary,
        recovered,
    );
    for (recovered.items) |match| {
        if (!match.terminated or match.base_register_slot != Gpr.rax.slot() or match.displacement != 0 or match.text.len != request - 1) continue;
        return match.text;
    }
    return null;
}

/// Collects general `_Znwm`-backed `std::string` heap allocation candidates in `.text`.
fn collectGeneralHeap(
    executable: []const u8,
    text: executable_layout.Section,
    starts: std.DynamicBitSetUnmanaged,
    dictionary: *const Dictionary,
    imports: struct { allocate: u64, delete: u64, strings: executable_layout.Section },
    cfg_cache: *function_cfg.CfgCache,
    recovered: *std.ArrayList(assembled.Match),
    candidates: *std.ArrayList(Candidate),
    allocator: std.mem.Allocator,
) !void {
    const code = executable[text.offset..][0..text.size];
    const literals = executable[imports.strings.offset..][0..imports.strings.size];
    const existing = candidates.items.len;
    var cursor: usize = 0;
    while (std.mem.indexOfPos(u8, code, cursor, x86.MOV_EDI_IMM32_PREFIX)) |start| {
        cursor = start + 1;
        if (!starts.isSet(start) or code.len - start < 1 + FIELD_SIZE + CALL_SIZE) continue;
        const request = std.mem.readInt(u32, code[start + 1 ..][0..FIELD_SIZE], .little);
        if (request <= PAYLOAD_SIZE or request > MAX_ALLOCATION_SIZE) continue;
        const alloc_imm_offset = text.offset + start + 1;
        if (hasDialogueHeapAllocation(candidates.items[0..existing], alloc_imm_offset)) continue;
        const alloc_call = (try findGeneralHeapAllocCall(
            executable,
            code,
            text,
            start,
            imports.allocate,
        )) orelse continue;
        const body_start = alloc_call.call_off + CALL_SIZE;
        const body = scanGeneralHeapBody(code, text, body_start, request) orelse continue;
        const original_text = (try findGeneralHeapMatchedText(
            allocator,
            code[body_start..body.consumer_call_off],
            text.address + body_start,
            literals,
            imports.strings.address,
            dictionary,
            recovered,
            request,
        )) orelse continue;
        const del_ok = try findHeapStdStringDelete(
            allocator,
            cfg_cache,
            executable,
            code,
            starts,
            text.address,
            body.call_end_off,
            body.frame,
            body.object,
            imports.delete,
        );
        if (!del_ok) continue;
        try candidates.append(allocator, .{
            .block = text.address + start,
            .address = text.address + alloc_call.call_off,
            .span = body.call_end_off - alloc_call.call_off,
            .load_file_offset = text.offset + alloc_call.call_off,
            .length_file_offset = body.length_operand,
            .original = original_text,
            .growable = true,
            .general_heap = .{
                .alloc_imm_offset = alloc_imm_offset,
                .alloc_call_offset = text.offset + alloc_call.call_off,
                .alloc_call_address = text.address + alloc_call.call_off,
                .alloc_target = alloc_call.target,
                .capacity_operand = body.capacity_operand,
                .length_operand = body.length_operand,
                .nop_count = body.nop_count,
                .nop_spans = body.nop_spans,
            },
        });
    }
}

/// Writes a `_Znwm`-backed heap stub that copies the translation into `rax` without clobbering other registers.
fn writeGeneralHeap(
    executable: []u8,
    candidate: Candidate,
    target: u64,
    length: u32,
    stub: executable_layout.Section,
    heap: GeneralHeap,
) !void {
    const capacity = @max(length, @as(u32, @intCast(candidate.original.len)));
    std.mem.writeInt(u32, executable[heap.capacity_operand..][0..FIELD_SIZE], capacity, .little);
    std.mem.writeInt(u32, executable[heap.length_operand..][0..FIELD_SIZE], length, .little);
    for (heap.nop_spans[0..heap.nop_count]) |span| {
        @memset(executable[span.file_offset..][0..span.len], x86.NOP_OPCODE);
    }
    const code = executable[stub.offset..][0..GENERAL_HEAP_STUB_SIZE];
    var cursor: usize = 0;
    code[cursor] = x86.MOV_EDI_IMM32_OPCODE;
    std.mem.writeInt(u32, code[cursor + 1 ..][0..FIELD_SIZE], capacity + 1, .little);
    cursor += 1 + FIELD_SIZE;
    try encoder.writeNearCall(code[cursor..][0..CALL_SIZE], stub.address + cursor, heap.alloc_target);
    cursor += CALL_SIZE;
    @memcpy(code[cursor..][0..GENERAL_HEAP_PUSH.len], GENERAL_HEAP_PUSH);
    cursor += GENERAL_HEAP_PUSH.len;
    @memcpy(code[cursor..][0..MOV_RDI_RAX.len], MOV_RDI_RAX);
    cursor += MOV_RDI_RAX.len;
    const lea_end = cursor + LEA_RSI_RIP_PREFIX.len + FIELD_SIZE;
    const rip_disp = std.math.cast(i32, @as(i128, target) - stub.address - lea_end) orelse
        return error.InvalidStringReference;
    cursor += writeDisplacement(code[cursor..], LEA_RSI_RIP_PREFIX, rip_disp);
    code[cursor] = x86.MOV_ECX_IMM32_OPCODE;
    std.mem.writeInt(u32, code[cursor + 1 ..][0..FIELD_SIZE], length + 1, .little);
    cursor += 1 + FIELD_SIZE;
    @memcpy(code[cursor..][0..x86.REP_MOVSB.len], x86.REP_MOVSB);
    cursor += x86.REP_MOVSB.len;
    @memcpy(code[cursor..][0..GENERAL_HEAP_POP.len], GENERAL_HEAP_POP);
    cursor += GENERAL_HEAP_POP.len;
    try writeJump(code[cursor..][0..JUMP_SIZE], stub.address + cursor, heap.alloc_call_address + CALL_SIZE);
    try writeJump(executable[heap.alloc_call_offset..][0..JUMP_SIZE], heap.alloc_call_address, stub.address);
}

/// Finds verified heap-backed constructions containing a dictionary original.
pub fn find(
    allocator: std.mem.Allocator,
    branches: *BranchIndex,
    executable: []const u8,
    strings: executable_layout.Section,
    dictionary: *const Dictionary,
) ![]Candidate {
    return findWithCfgCache(
        allocator,
        branches,
        executable,
        strings,
        dictionary,
        null,
    );
}

/// Scans direct `_Znwm` allocation sites for heap-allocated string construction candidates.
fn collectDirectAllocatedCandidates(
    allocator: std.mem.Allocator,
    executable: []const u8,
    code_section: executable_layout.Section,
    strings: executable_layout.Section,
    dictionary: *const Dictionary,
    new_slot: u64,
    delete_import: ?u64,
    slots: [consumers.len]?u64,
    recovered: *std.ArrayList(assembled.Match),
    candidates: *std.ArrayList(Candidate),
) !void {
    const code = executable[code_section.offset..][0..code_section.size];
    const literals = executable[strings.offset..][0..strings.size];
    var cursor: usize = 0;
    while (true) {
        const start = std.mem.indexOfScalarPos(u8, code, cursor, x86.MOV_EDI_IMM32_OPCODE) orelse break;
        cursor = start + 1;
        const available = code[start..];
        const address = code_section.address + start;
        if (available.len < LOAD_OFFSET + SIMD_LOAD_INSTRUCTION_SIZE) continue;
        const capacity = std.mem.readInt(u32, available[1..][0..FIELD_SIZE], .little);
        if (capacity <= PAYLOAD_SIZE or capacity > MAX_GUARDED_PARAGRAPH_ALLOCATION) continue;
        const direct_call = allocationCallOffset(available);
        const long_paragraph = capacity > MAX_ALLOCATION_SIZE;
        if (long_paragraph and direct_call != null) continue;
        const limit: usize = if (long_paragraph)
            MAX_GUARDED_PARAGRAPH_BODY
        else if (direct_call == null)
            MAX_GUARDED_BODY_SIZE
        else
            MAX_BODY_SIZE;
        const body = available[0..@min(limit, available.len)];
        var deferred = if (direct_call == null) deferredAllocation(body, address) else null;
        const notification = if (direct_call == null and deferred == null)
            notificationAllocation(body, address)
        else
            null;
        const notification_call = notification != null;
        const call_offset = direct_call orelse if (deferred) |site|
            site.call_offset
        else if (notification) |site|
            site.call
        else
            continue;
        const allocation_end = call_offset + CALL_SIZE;
        const initializes_inline = std.mem.startsWith(u8, body[CALL_SIZE..], ALLOCATION[0 .. ALLOCATION.len - 1]);
        const preserved_constants = direct_call != null and initializes_inline and call_offset > LOAD_OFFSET - CALL_SIZE;
        const legacy = preserved_constants or std.mem.startsWith(u8, body[CALL_SIZE..], ALLOCATION);
        const original_length = capacity - 1;
        const allocation = decoder.decode(body[call_offset..], address + call_offset) catch continue;
        const allocation_target = allocation.branch_target orelse continue;
        if (!try elf.isImportThunk(executable, allocation_target, new_slot)) continue;
        if (deferred) |*site| site.target = allocation_target;

        const rep_candidate = if (!legacy or preserved_constants) null else matchRepCopy(
            body,
            address,
            code_section.offset + start,
            original_length,
            literals,
            strings,
        );
        if (rep_candidate) |candidate| {
            const call = decoder.decode(body[candidate.span..], address + candidate.span) catch continue;
            const slot = slots[0] orelse continue;
            if (call.flow != .call or !try elf.isImportThunk(executable, call.branch_target orelse continue, slot))
                continue;
            if (try dictionary.get(.{ .original_string = candidate.original }) != null) {
                try candidates.append(allocator, candidate);
            }
            continue;
        }
        const load_offset = findHeadLoad(body, address, original_length, allocation_end) orelse continue;
        const shape = matchBody(
            body,
            address,
            original_length,
            load_offset,
            notification_call,
        ) orelse continue;
        const paragraph = if (slots[0]) |slot| try elf.isImportThunk(executable, shape.consumer, slot) else false;
        const guarded_paragraph = notification_call and paragraph and initializesParagraphObject(body, address, call_offset, shape.object_displacement);
        if ((shape.paragraph_tail != null or long_paragraph) and !guarded_paragraph) continue;
        if (notification_call and !guarded_paragraph) {
            const target = (try elf.codeAt(executable, shape.consumer)) orelse continue;
            const known_consumer = try isConsumer(executable, shape.consumer, slots[1..]);
            if (!(known_consumer or isNotificationConsumer(target)) or !notificationObjectArgument(
                body[allocation_end..shape.end],
                address + allocation_end,
                shape.object_displacement,
                notification.?.stack_addresses,
            )) continue;
        } else if (!try isConsumer(executable, shape.consumer, &slots)) continue;
        const sets_object = setsObjectArgument(
            body[allocation_end..shape.end],
            address + allocation_end,
            deferred != null,
        );
        if (guarded_paragraph and !sets_object) continue;
        if (!legacy and !notification_call) {
            if (!sets_object) continue;
            if (deferred == null and call_offset != CALL_SIZE) {
                const init = stackOperand(body[CALL_SIZE..], x86.MOV_REG_TO_RM_OPCODE, Gpr.rbx.encoding()).?;
                if (init.displacement != shape.object_displacement) continue;
            }
        }
        const cleanup = shape.length_offset + FIELD_SIZE + CALL_SIZE;
        const delete_target = if (delete_import == null)
            null
        else if (guarded_paragraph)
            try paragraphDeleteTarget(
                executable,
                body,
                address,
                shape,
                allocation_end,
            )
        else if (notification) |site|
            try notificationDeleteTarget(
                executable,
                body,
                address,
                shape,
                site,
            )
        else if (sets_object)
            sizedDeleteTarget(body[cleanup..], address + cleanup, shape.object_displacement)
        else
            null;
        const growable = if (delete_target) |target|
            try elf.isImportThunk(executable, target, delete_import.?)
        else
            false;
        if (deferred) |site| {
            if (!growable or site.object_displacement != shape.object_displacement or site.skip_target < address + cleanup) continue;
        }
        const early_nul = hasExplicitTerminator(
            body[allocation_end..shape.end],
            address + allocation_end,
            original_length,
        );
        const verified_early_nul = paragraph and (guarded_paragraph or (legacy and growable and shape.object_displacement == 0 and setsObjectArgument(body[allocation_end..shape.end], address + allocation_end, true))) and early_nul;
        const late_length_ok = shape.late_length_store != null and shape.paragraph_tail == null and !preserved_constants and early_nul;
        if ((shape.late_length_store != null or shape.paragraph_tail != null or preserved_constants) and !verified_early_nul and !late_length_ok) continue;
        recovered.clearRetainingCapacity();
        var with_constants: [MAX_BODY_SIZE]u8 = undefined;
        const scan_start: usize = if (preserved_constants) 0 else allocation_end;
        const scan_code = if (preserved_constants) code_blk: {
            // Only the explicitly loaded callee-saved constants survive this verified allocator call.
            const constants_start = LOAD_OFFSET - CALL_SIZE;
            @memcpy(with_constants[0..shape.end], body[0..shape.end]);
            @memset(with_constants[0..constants_start], x86.NOP_OPCODE);
            @memset(with_constants[call_offset..allocation_end], x86.NOP_OPCODE);
            break :code_blk with_constants[0..shape.end];
        } else body[allocation_end..shape.end];
        try assembled.scanCodeWithBackfill(
            allocator,
            scan_code,
            address + scan_start,
            literals,
            strings.address,
            dictionary,
            recovered,
            if (verified_early_nul or late_length_ok) Gpr.rax.slot() else null,
        );
        for (recovered.items) |match| {
            if (match.base_register_slot != Gpr.rax.slot() or match.displacement != 0 or match.text.len != original_length or (!match.terminated and !verified_early_nul and !late_length_ok)) continue;
            try candidates.append(allocator, .{
                .block = address,
                .address = address,
                .span = shape.call_offset,
                .load_file_offset = code_section.offset + start + load_offset,
                .length_file_offset = code_section.offset + start + shape.length_offset,
                .original = match.text,
                .capacity_store = shape.capacity_store,
                .late_length_store = if (guarded_paragraph) shape.length_store else shape.late_length_store,
                .paragraph_tail = shape.paragraph_tail,
                .guarded_paragraph = if (guarded_paragraph)
                    std.math.cast(i32, shape.object_displacement) orelse continue
                else
                    null,
                .growable = growable,
                .preserve_rcx = late_length_ok,
                .deferred_allocation = deferred,
            });
        }
    }
}

/// Scans paragraph, menu-label, SSO, dialogue, and general heap construction sites.
fn collectRemainingAllocatedCandidates(
    allocator: std.mem.Allocator,
    branches: *BranchIndex,
    executable: []const u8,
    code_section: executable_layout.Section,
    strings: executable_layout.Section,
    dictionary: *const Dictionary,
    new_slot: ?u64,
    delete_import: ?u64,
    slots: [consumers.len]?u64,
    active_cfg_cache: *function_cfg.CfgCache,
    recovered: *std.ArrayList(assembled.Match),
    candidates: *std.ArrayList(Candidate),
) !void {
    const code = executable[code_section.offset..][0..code_section.size];
    if (slots[0]) |paragraph_slot| {
        if (delete_import) |delete_slot| {
            if (new_slot) |slot| if (try findAllocationThunk(executable, slot)) |allocator_thunk| {
                try collectInlineParagraphs(
                    executable,
                    code_section,
                    dictionary,
                    .{ .allocate = allocator_thunk, .delete = delete_slot, .paragraph = paragraph_slot },
                    recovered,
                    candidates,
                    allocator,
                );
                var cursor: usize = 0;
                while (std.mem.indexOfPos(u8, code, cursor, SSO_COPY_COUNT)) |start| {
                    cursor = start + SSO_COPY_COUNT.len;
                    const candidate = (try matchParagraphSso(
                        executable,
                        code[start..],
                        code_section.address + start,
                        code_section.offset + start,
                        strings,
                        allocator_thunk,
                        paragraph_slot,
                        delete_slot,
                    )) orelse continue;
                    if (try dictionary.get(.{ .original_string = candidate.original }) != null) {
                        try candidates.append(allocator, candidate);
                    }
                }
            };
        }
    }

    if (new_slot) |slot| if (slots[1]) |render_slot|
        try collectMenuLabels(
            allocator,
            executable,
            code_section,
            strings,
            dictionary,
            slot,
            render_slot,
            candidates,
        );

    var owned_starts: ?std.DynamicBitSetUnmanaged = if (branches.text_instruction_starts) |existing|
        if (existing.bit_length == code.len) null else try instructionStarts(allocator, code, code_section.address)
    else
        try instructionStarts(allocator, code, code_section.address);
    defer if (owned_starts) |*s| s.deinit(allocator);
    const starts = owned_starts orelse branches.text_instruction_starts.?;
    if (delete_import) |delete_slot| {
        const top_render = try elf.findImportSlot(
            executable,
            "_ZN9graphicst9top_addstERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE13justificationi",
        );
        const render_slots = [_]?u64{ slots[1], top_render };
        if (slots[1] != null or top_render != null) try collectShortSso(
            allocator,
            executable,
            code_section,
            starts,
            dictionary,
            &render_slots,
            delete_slot,
            candidates,
        );
    }

    if (slots[1]) |render_slot| {
        if (delete_import) |delete_slot| try collectImmediateSso(
            allocator,
            executable,
            code_section,
            dictionary,
            render_slot,
            delete_slot,
            candidates,
        );
    }

    const split_render_slots = [_]?u64{
        slots[1],
        slots[2],
        try elf.findImportSlot(
            executable,
            "_ZN9graphicst9top_addstERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE13justificationi",
        ),
    };
    const allocator_thunk = if (new_slot) |slot| try findAllocationThunk(executable, slot) else null;
    if (split_render_slots[0] != null or split_render_slots[1] != null or split_render_slots[2] != null) {
        try collectSplitSso(
            executable,
            code_section,
            starts,
            dictionary,
            false,
            &split_render_slots,
            false,
            allocator_thunk,
            delete_import,
            active_cfg_cache,
            recovered,
            candidates,
            allocator,
        );
        try collectSplitSso(
            executable,
            code_section,
            starts,
            dictionary,
            true,
            &split_render_slots,
            false,
            allocator_thunk,
            delete_import,
            active_cfg_cache,
            recovered,
            candidates,
            allocator,
        );
    }

    try collectSplitSso(
        executable,
        code_section,
        starts,
        dictionary,
        true,
        &.{},
        true,
        null,
        null,
        active_cfg_cache,
        recovered,
        candidates,
        allocator,
    );

    if (new_slot) |allocate_slot| if (delete_import) |delete_slot| {
        try collectDialogueHeap(
            executable,
            code_section,
            dictionary,
            .{ .allocate = allocate_slot, .delete = delete_slot, .strings = strings },
            recovered,
            candidates,
            allocator,
        );
        try collectGeneralHeap(
            executable,
            code_section,
            starts,
            dictionary,
            .{ .allocate = allocate_slot, .delete = delete_slot, .strings = strings },
            active_cfg_cache,
            recovered,
            candidates,
            allocator,
        );
    };
}

/// Scans an ELF64 executable for heap-allocated string constructions, reusing `cfg_cache` when given.
pub fn findWithCfgCache(
    allocator: std.mem.Allocator,
    branches: *BranchIndex,
    executable: []const u8,
    strings: executable_layout.Section,
    dictionary: *const Dictionary,
    cfg_cache: ?*function_cfg.CfgCache,
) ![]Candidate {
    var owned_cfg_cache: function_cfg.CfgCache = .empty;
    defer owned_cfg_cache.deinit(allocator);
    const active_cfg_cache = cfg_cache orelse &owned_cfg_cache;
    const new_slot = try elf.findImportSlot(executable, "_Znwm");
    const delete_import = try elf.findImportSlot(executable, "_ZdlPvm");
    const code_section = (try elf.namedCodeSection(executable, ".text")) orelse return allocator.alloc(Candidate, 0);
    var slots: [consumers.len]?u64 = undefined;
    for (consumers, &slots) |name, *slot| slot.* = try elf.findImportSlot(executable, name);

    var candidates: std.ArrayList(Candidate) = .empty;
    defer candidates.deinit(allocator);
    var recovered: std.ArrayList(assembled.Match) = .empty;
    defer recovered.deinit(allocator);

    if (new_slot) |slot| {
        try collectDirectAllocatedCandidates(
            allocator,
            executable,
            code_section,
            strings,
            dictionary,
            slot,
            delete_import,
            slots,
            &recovered,
            &candidates,
        );
    }

    try collectRemainingAllocatedCandidates(
        allocator,
        branches,
        executable,
        code_section,
        strings,
        dictionary,
        new_slot,
        delete_import,
        slots,
        active_cfg_cache,
        &recovered,
        &candidates,
    );

    if (candidates.items.len != 0)
        try branches.markInlineBranchEntries(allocator, executable, Candidate, candidates.items);
    return candidates.toOwnedSlice(allocator);
}

/// Checks the consumer against imports with a known std::string ABI.
fn isConsumer(executable: []const u8, target: u64, slots: []const ?u64) !bool {
    for (slots) |maybe_slot| {
        const slot = maybe_slot orelse continue;
        if (try elf.isImportThunk(executable, target, slot)) return true;
    }
    return false;
}

/// Redirects the first load to a NUL-padded replacement and updates only string length.
pub fn write(executable: []u8, candidate: Candidate, target: u64, length: u32) !void {
    if (candidate.sso_allocator != null) {
        const start = candidate.load_file_offset - SSO_LOAD;
        const displacement = encoder.ripLeaDisplacement(candidate.address + SSO_LOAD, target) orelse
            return error.InvalidStringReference;
        std.mem.writeInt(u32, executable[start + SSO_COPY_COUNT.len ..][0..4], length + 1, .little);
        std.mem.writeInt(i32, executable[candidate.load_file_offset +
            encoder.leaRipPrefix(.rsi).len ..][0..4], displacement, .little);
        std.mem.writeInt(u32, executable[candidate.length_file_offset..][0..4], length, .little);
        @memset(executable[start + SSO_NUL .. start + SSO_CALL], x86.NOP_OPCODE);
        return;
    }
    if (candidate.rep_copy) {
        const start = candidate.load_file_offset - REP_SOURCE_LEA_OFFSET;
        const nul_delta: usize = if (candidate.original.len > 127) 3 else 0;
        const displacement = encoder.ripLeaDisplacement(candidate.address +
            REP_SOURCE_LEA_OFFSET, target) orelse return error.InvalidStringReference;
        std.mem.writeInt(u32, executable[start + 1 ..][0..4], length + 1, .little);
        std.mem.writeInt(u32, executable[start + REP_COUNT_LOAD_OFFSET + 1 ..][0..4], length + 1, .little);
        std.mem.writeInt(i32, executable[candidate.load_file_offset +
            encoder.leaRipPrefix(.rsi).len ..][0..4], displacement, .little);
        executable[start + REP_OPCODE_OFFSET] = x86.MOVSB_OPCODE;
        const tail = executable[start + REP_NUL_STORE_OFFSET .. start + PARAGRAPH_ARGUMENT_SETUP_OFFSET + nul_delta];
        @memset(tail, x86.NOP_OPCODE);
        std.mem.writeInt(u32, executable[start + REP_CAPACITY_OFFSET + nul_delta ..][0..4], length, .little);
        std.mem.writeInt(u32, executable[candidate.length_file_offset..][0..4], length, .little);
        return;
    }
    const load_offset = if (candidate.menu) |shape|
        shape.load
    else
        candidate.load_file_offset - (candidate.length_file_offset - (candidate.span - FIELD_SIZE));
    const displacement = std.math.cast(
        i32,
        @as(i128, target) - candidate.address - load_offset - SIMD_LOAD_INSTRUCTION_SIZE,
    ) orelse
        return error.InvalidStringReference;
    const load = executable[candidate.load_file_offset..][0..SIMD_LOAD_INSTRUCTION_SIZE];
    if (!std.mem.startsWith(u8, load, x86.MOVDQA_XMM0_RIP_PREFIX)) return error.InvalidStringReference;
    // MOVDQU has the same length and operands as MOVDQA and supports unaligned payloads.
    load[0] = x86.MOVDQU_XMM0_RIP_PREFIX[0];
    std.mem.writeInt(i32, load[x86.MOVDQA_XMM0_RIP_PREFIX.len..][0..FIELD_SIZE], displacement, .little);
    std.mem.writeInt(u32, executable[candidate.length_file_offset..][0..FIELD_SIZE], length, .little);
}

/// Updates the immediate tail bytes and horizontal centering of a verified menu label.
pub fn writeMenuOperands(executable: []u8, candidate: Candidate, translation: []const u8) void {
    const shape = candidate.menu orelse return;
    const start = candidate.load_file_offset - shape.load;
    executable[start + shape.center_operand] = @intCast(translation.len / 2);
    var text_offset: usize = PAYLOAD_SIZE;
    for (shape.tails) |tail| {
        const dest = executable[start + tail.offset ..][0..tail.width];
        const end = @min(translation.len, text_offset + tail.width);
        if (end > text_offset) @memcpy(dest[0 .. end - text_offset], translation[text_offset..end]);
        @memset(dest[end -| text_offset..], 0);
        text_offset += tail.width;
    }
}

const SSO_STUB_CAPACITY =
    x86.MOV_AT_RSP_RAX ++ // mov QWORD PTR [rsp], rax
    x86.MOV_QWORD_RSP_PLUS_16_IMM32_PREFIX; // mov QWORD PTR [rsp + 0x10], imm32 (operand follows)
const SSO_STUB_COPY = x86.MOV_EDI_IMM32_PREFIX.len + FIELD_SIZE + CALL_SIZE + SSO_STUB_CAPACITY.len +
    FIELD_SIZE + x86.MOV_EDX_IMM32_PREFIX.len + FIELD_SIZE;

/// Reserves room for an inline-to-heap promotion and the bounded payload copy.
pub fn paragraphStubSize(candidate: Candidate, length: usize) usize {
    const copy = if (candidate.inline_paragraph != null) INLINE_PARAGRAPH_COPY else SSO_STUB_COPY;
    return copy + copyStubSize(length);
}

/// Promotes a scalar-assembled stack string while keeping the original setup as a guarded fallback.
fn writeInlineParagraph(
    executable: []u8,
    candidate: Candidate,
    target: u64,
    length: u32,
    stub: executable_layout.Section,
) !void {
    const paragraph = candidate.inline_paragraph.?;
    const allocate = candidate.sso_allocator orelse return error.InvalidStringReference;
    const code = executable[stub.offset..][0..stub.size];
    @memcpy(code[0..INLINE_PARAGRAPH_GUARD.len], INLINE_PARAGRAPH_GUARD);
    const fallback = INLINE_PARAGRAPH_GUARD.len;
    const original = executable[candidate.load_file_offset..][0..CALL_SIZE];
    @memcpy(code[fallback..][0..CALL_SIZE], original);
    try writeJump(code[fallback + CALL_SIZE ..], stub.address + fallback + CALL_SIZE, candidate.address + CALL_SIZE);

    const start = INLINE_PARAGRAPH_ALLOCATION;
    _ = writeDisplacement(code[start..], x86.MOV_EDI_IMM32_PREFIX, @intCast(length + 1));
    const call = start + CALL_SIZE;
    try writeJump(code[call..], stub.address + call, allocate);
    code[call] = x86.CALL_REL32_OPCODE;
    const capacity = call + CALL_SIZE;
    const capacity_size = writeDisplacement(code[capacity..], SSO_STUB_CAPACITY, @intCast(length));
    const flags = capacity + capacity_size;
    const flags_size = writeDisplacement(code[flags..], x86.MOV_EDX_IMM32_PREFIX, @bitCast(paragraph.flags));
    const field = flags + flags_size;
    const field_size = writeDisplacement(code[field..], x86.MOV_QWORD_RSP_PLUS_8_IMM32_PREFIX, @intCast(length));
    const arguments = field + field_size;
    const lea_address = stub.address + arguments + encoder.movRegToRm(.rsi, .rbp).len;
    const displacement = encoder.ripLeaDisplacement(lea_address, paragraph.receiver) orelse
        return error.InvalidStringReference;
    _ = writeDisplacement(code[arguments..], PARAGRAPH_ARGUMENT_SETUP_PREFIX, displacement);
    try writePayloadCopy(
        code[INLINE_PARAGRAPH_COPY..],
        stub.address + INLINE_PARAGRAPH_COPY,
        target,
        length,
        candidate.address + candidate.span,
    );
    try writeJump(original, candidate.address, stub.address);
}

/// Promotes an inline string to owned heap storage before the original render and cleanup.
pub fn writeParagraphStub(
    executable: []u8,
    candidate: Candidate,
    target: u64,
    length: u32,
    stub: executable_layout.Section,
) !void {
    if (candidate.inline_paragraph != null) return writeInlineParagraph(
        executable,
        candidate,
        target,
        length,
        stub,
    );
    const allocate = candidate.sso_allocator orelse return error.InvalidStringReference;
    const start = candidate.load_file_offset - SSO_LOAD;
    const code = executable[stub.offset..][0..stub.size];
    @memcpy(code[0..x86.MOV_EDI_IMM32_PREFIX.len], x86.MOV_EDI_IMM32_PREFIX);
    std.mem.writeInt(u32, code[x86.MOV_EDI_IMM32_PREFIX.len..][0..4], length + 1, .little);
    const call = x86.MOV_EDI_IMM32_PREFIX.len + FIELD_SIZE;
    try writeJump(code[call..][0..CALL_SIZE], stub.address + call, allocate);
    code[call] = x86.CALL_REL32_OPCODE;
    const capacity = call + CALL_SIZE;
    @memcpy(code[capacity..][0..SSO_STUB_CAPACITY.len], SSO_STUB_CAPACITY);
    std.mem.writeInt(u32, code[capacity + SSO_STUB_CAPACITY.len ..][0..4], length, .little);
    const flags = SSO_STUB_COPY - FIELD_SIZE - x86.MOV_EDX_IMM32_PREFIX.len;
    @memcpy(code[flags..][0..x86.MOV_EDX_IMM32_PREFIX.len], x86.MOV_EDX_IMM32_PREFIX);
    const flags_operand = flags + x86.MOV_EDX_IMM32_PREFIX.len;
    @memcpy(code[flags_operand..][0..FIELD_SIZE], executable[start + SSO_FLAGS ..][0..FIELD_SIZE]);
    try writePayloadCopy(
        code[SSO_STUB_COPY..],
        stub.address + SSO_STUB_COPY,
        target,
        length,
        candidate.address +
            SSO_DRAW,
    );
    try writeJump(executable[start..][0..JUMP_SIZE], candidate.address, stub.address);
    @memset(executable[start + JUMP_SIZE .. start + SSO_DRAW], x86.NOP_OPCODE);
    @memset(executable[start + SSO_NUL .. start + SSO_CALL], x86.NOP_OPCODE);
    std.mem.writeInt(u32, executable[candidate.length_file_offset..][0..4], length, .little);
}

/// Branches to the original length store when the consumer is using another object.
fn writeParagraphObjectGuard(code: []u8, address: u64, object: i32, fallback: u64) !void {
    var cursor = writeDisplacement(code, x86.LEA_R11_RSP_DISP32_PREFIX, object);
    @memcpy(code[cursor..][0..encoder.cmpReg(.rsi, .r11).len], encoder.cmpReg(.rsi, .r11)); // cmp rsi, r11
    cursor += encoder.cmpReg(.rsi, .r11).len;
    try encoder.writeNearConditionalJump(
        .not_equal,
        code[cursor..][0..x86.NEAR_CONDITIONAL_JUMP_SIZE],
        address + cursor,
        fallback,
    );
}

/// Copies a longer translation after the original stores and before setting the string length.
pub fn writeStub(
    executable: []u8,
    candidate: Candidate,
    target: u64,
    length: u32,
    stub: executable_layout.Section,
) !void {
    if (candidate.dialogue_heap) |dialogue| {
        return writeDialogueHeap(
            executable,
            candidate,
            target,
            length,
            stub,
            dialogue,
        );
    }
    if (candidate.general_heap) |heap| {
        return writeGeneralHeap(
            executable,
            candidate,
            target,
            length,
            stub,
            heap,
        );
    }
    if (candidate.inline_object) |object| {
        if (candidate.general_sso) {
            return writeGeneralSso(
                executable,
                candidate,
                target,
                length,
                stub,
                object,
            );
        }
        return writeSplitSso(
            executable,
            candidate,
            target,
            length,
            stub,
            object,
        );
    }
    const store = candidate.late_length_store orelse candidate.capacity_store orelse CapacityStore{
        .offset = candidate.span - x86.MOV_QWORD_RSP_PLUS_8_IMM32_PREFIX.len -
            x86.MOV_QWORD_RSP_PLUS_16_IMM32_PREFIX.len - 2 * FIELD_SIZE,
        .size = x86.MOV_QWORD_RSP_PLUS_16_IMM32_PREFIX.len + FIELD_SIZE,
    };
    const capacity_size = store.size;
    const allocation_offset = candidate.length_file_offset + FIELD_SIZE -
        if (candidate.late_length_store) |length_store| length_store.offset + length_store.size else candidate.span;
    const hook = candidate.paragraph_tail orelse store;
    const address = candidate.address + hook.offset;
    const hook_bytes = executable[allocation_offset + hook.offset ..][0..hook.size];
    const capacity = executable[allocation_offset + store.offset ..][0..capacity_size];
    const instruction = stackOperand(capacity, x86.MOV_IMM_TO_RM_OPCODE, 0) orelse
        return error.InvalidStringReference;
    if (instruction.size + FIELD_SIZE != capacity_size) return error.InvalidStringReference;

    const stub_code = executable[stub.offset..][0..stub.size];
    const grow = length > candidate.original.len;
    const allocation_size: usize = if (grow and candidate.deferred_allocation != null) DIRECT_ALLOCATION_END else 0;
    const code = stub_code[allocation_size..];
    const copy_address = stub.address + allocation_size;
    const guard_size: usize = if (candidate.guarded_paragraph != null) PARAGRAPH_OBJECT_GUARD_SIZE else 0;
    const tail_size: usize = if (candidate.paragraph_tail) |tail| tail.size else 0;
    @memcpy(code[0..tail_size], hook_bytes[0..tail_size]);
    const replay_start = tail_size + guard_size;
    const copy_start = replay_start + capacity_size;
    const replay = code[replay_start..copy_start];
    @memcpy(replay, capacity);
    if (candidate.late_length_store != null)
        std.mem.writeInt(u32, replay[capacity_size - FIELD_SIZE ..][0..FIELD_SIZE], length, .little);
    if (length > candidate.original.len) {
        if (!candidate.growable or length >= std.math.maxInt(i32)) return error.InvalidStringReference;
        if (candidate.deferred_allocation) |site| {
            try writeAllocationStub(
                executable,
                candidate.address,
                allocation_offset,
                site,
                stub,
                length,
            );
        } else {
            if (executable[allocation_offset] != x86.MOV_EDI_IMM32_OPCODE) return error.InvalidStringReference;
            const size_operand = executable[allocation_offset + 1 ..][0..FIELD_SIZE];
            std.mem.writeInt(u32, size_operand, length + 1, .little);
        }
        if (candidate.late_length_store != null) {
            const capacity_field = candidate.capacity_store orelse return error.InvalidStringReference;
            const operand = allocation_offset + capacity_field.offset + capacity_field.size - FIELD_SIZE;
            std.mem.writeInt(u32, executable[operand..][0..FIELD_SIZE], length, .little);
        } else {
            std.mem.writeInt(u32, replay[capacity_size - FIELD_SIZE ..][0..FIELD_SIZE], length, .little);
        }
    }
    // The following known consumer takes no vector arguments, so XMM0 is dead here.
    const copy_length: u32 = if (candidate.preserve_rcx) @max(length, PAYLOAD_SIZE - 1) else length;
    const copy_end = copy_start + copyStubSize(copy_length);
    if (candidate.guarded_paragraph) |object| {
        try writeParagraphObjectGuard(code[tail_size..], copy_address + tail_size, object, copy_address + copy_end);
        const fallback_size = if (candidate.paragraph_tail == null) capacity_size else 0;
        @memcpy(code[copy_end..][0..fallback_size], capacity[0..fallback_size]);
        const fallback_jump = copy_end + fallback_size;
        try writeJump(code[fallback_jump..], copy_address + fallback_jump, address + hook.size);
    }
    try writePayloadCopy(
        code[copy_start..copy_end],
        copy_address + copy_start,
        target,
        copy_length,
        address + hook.size,
    );
    try writeJump(hook_bytes[0..JUMP_SIZE], address, copy_address);
    @memset(hook_bytes[JUMP_SIZE..], x86.NOP_OPCODE);
    if (candidate.late_length_store == null)
        std.mem.writeInt(u32, executable[candidate.length_file_offset..][0..FIELD_SIZE], length, .little);
}

/// Emits an instruction prefix and its 32-bit displacement.
fn writeDisplacement(code: []u8, prefix: []const u8, offset: i32) usize {
    @memcpy(code[0..prefix.len], prefix);
    std.mem.writeInt(i32, code[prefix.len..][0..FIELD_SIZE], offset, .little);
    return prefix.len + FIELD_SIZE;
}

/// Writes a general SSO stack-string stub using `r11` only (preserving `xmm0` and argument registers).
fn writeGeneralSso(
    executable: []u8,
    candidate: Candidate,
    target: u64,
    length: u32,
    stub: executable_layout.Section,
    object: i32,
) !void {
    if (length >= PAYLOAD_SIZE) {
        return writeGeneralSsoHeap(
            executable,
            candidate,
            target,
            length,
            stub,
            object,
        );
    }
    if (object > std.math.maxInt(i32) - PAYLOAD_SIZE)
        return error.InvalidStringReference;
    const frame = candidate.inline_frame;
    const span = candidate.span;
    const length_size = if (candidate.inline_length_size != 0)
        candidate.inline_length_size
    else
        inlineLengthPrefix(frame).len + 2 * FIELD_SIZE;
    const fallback = generalSsoFallback(frame, length_size, length);
    const original = executable[candidate.load_file_offset..][0..span];
    const code = executable[stub.offset..][0..stubSize(candidate, length)];
    const buffer = object + PAYLOAD_SIZE;
    const continuation = candidate.address + span;
    // lea r11, [base + buffer]; cmp [base + object], r11; jne fallback
    var cursor = writeDisplacement(code, inlineAddressPrefix(frame), buffer);
    cursor += writeDisplacement(code[cursor..], inlineComparePrefix(frame), object);
    code[cursor] = x86.JNZ_REL8_OPCODE;
    code[cursor + 1] = @intCast(fallback - cursor - 2);
    cursor += 2;
    // Copy `length + 1` bytes using r11 chunks so xmm0 is never clobbered.
    const count = length + 1;
    var copied_offset: usize = 0;
    if (count == PAYLOAD_SIZE) {
        const chunk = R11_CHUNKS[0];
        const store = if (frame) chunk.rbp_store else chunk.rsp_store;
        for (0..2) |_| {
            const load_end = stub.address + cursor + chunk.load.len + FIELD_SIZE;
            const rip_disp = std.math.cast(i32, @as(i128, target) + copied_offset - load_end) orelse
                return error.InvalidStringReference;
            cursor += writeDisplacement(code[cursor..], chunk.load, rip_disp);
            const stack_disp = std.math.cast(i32, @as(i64, buffer) + @as(i64, @intCast(copied_offset))) orelse
                return error.InvalidStringReference;
            cursor += writeDisplacement(code[cursor..], store, stack_disp);
            copied_offset += chunk.width;
        }
    } else {
        for (R11_CHUNKS) |chunk| {
            if (count & chunk.width == 0) continue;
            const load_end = stub.address + cursor + chunk.load.len + FIELD_SIZE;
            const rip_disp = std.math.cast(i32, @as(i128, target) + copied_offset - load_end) orelse
                return error.InvalidStringReference;
            cursor += writeDisplacement(code[cursor..], chunk.load, rip_disp);
            const store = if (frame) chunk.rbp_store else chunk.rsp_store;
            const stack_disp = std.math.cast(i32, @as(i64, buffer) + @as(i64, @intCast(copied_offset))) orelse
                return error.InvalidStringReference;
            cursor += writeDisplacement(code[cursor..], store, stack_disp);
            copied_offset += chunk.width;
        }
    }
    // mov QWORD PTR [base + object + 8], length; jmp continuation
    @memcpy(code[cursor..][0..length_size], original[0..length_size]);
    std.mem.writeInt(u32, code[cursor + length_size - FIELD_SIZE ..][0..FIELD_SIZE], length, .little);
    cursor += length_size;
    try writeJump(code[cursor..][0..JUMP_SIZE], stub.address + cursor, continuation);
    @memcpy(code[fallback..][0..span], original);
    try writeJump(code[fallback + span ..][0..JUMP_SIZE], stub.address + fallback + span, continuation);
    try writeJump(original[0..JUMP_SIZE], candidate.address, stub.address);
    @memset(original[JUMP_SIZE..], x86.NOP_OPCODE);
}

fn writeGeneralSsoHeap(
    executable: []u8,
    candidate: Candidate,
    target: u64,
    length: u32,
    stub: executable_layout.Section,
    object: i32,
) !void {
    const allocator_thunk = candidate.general_sso_allocator orelse return error.InvalidStringReference;
    if (object > std.math.maxInt(i32) - PAYLOAD_SIZE) return error.InvalidStringReference;
    const frame = candidate.inline_frame;
    const span = candidate.span;
    const length_size = if (candidate.inline_length_size != 0)
        candidate.inline_length_size
    else
        inlineLengthPrefix(frame).len + 2 * FIELD_SIZE;
    const fallback = generalSsoHeapFallback(frame, length_size);
    const original = executable[candidate.load_file_offset..][0..span];
    const code = executable[stub.offset..][0..stubSize(candidate, length)];
    const buffer = object + PAYLOAD_SIZE;
    const continuation = candidate.address + span;
    // lea r11, [base + buffer]; cmp [base + object], r11; jne rel32 fallback
    var cursor = writeDisplacement(code, inlineAddressPrefix(frame), buffer);
    cursor += writeDisplacement(code[cursor..], inlineComparePrefix(frame), object);
    const jnz_rel = std.math.cast(i32, @as(i64, @intCast(fallback)) - @as(i64, @intCast(cursor + x86.JNZ_REL32_PREFIX.len + FIELD_SIZE))) orelse
        return error.InvalidStringReference;
    cursor += writeDisplacement(code[cursor..], x86.JNZ_REL32_PREFIX, jnz_rel);
    // Save 8 caller-saved GPRs (64 bytes, keeps rsp 16-byte aligned) and xmm0..xmm7 (128 bytes).
    @memcpy(code[cursor..][0..SAVE_CALLER_GPRS.len], SAVE_CALLER_GPRS);
    cursor += SAVE_CALLER_GPRS.len;
    @memcpy(code[cursor..][0..SUB_RSP_128.len], SUB_RSP_128);
    cursor += SUB_RSP_128.len;
    for (0..XMM_ARG_COUNT) |xmm_idx| {
        const modrm: u8 = 0x44 | (@as(u8, @intCast(xmm_idx)) << 3);
        const disp: u8 = @intCast(xmm_idx * 16);
        @memcpy(code[cursor..][0..XMM_STACK_STRIDE], &[_]u8{ 0x0f, 0x11, modrm, 0x24, disp });
        cursor += XMM_STACK_STRIDE;
    }
    // mov edi, length + 1; call _Znwm@plt
    code[cursor] = x86.MOV_EDI_IMM32_OPCODE;
    std.mem.writeInt(u32, code[cursor + 1 ..][0..FIELD_SIZE], length + 1, .little);
    cursor += 1 + FIELD_SIZE;
    try encoder.writeNearCall(code[cursor..][0..CALL_SIZE], stub.address + cursor, allocator_thunk);
    cursor += CALL_SIZE;
    // mov rdi, rax; lea rsi, [rip + target]; mov ecx, length + 1; rep movsb; mov r11, rax
    @memcpy(code[cursor..][0..MOV_RDI_RAX.len], MOV_RDI_RAX);
    cursor += MOV_RDI_RAX.len;
    const lea_end = cursor + LEA_RSI_RIP_PREFIX.len + FIELD_SIZE;
    const rip_disp = std.math.cast(i32, @as(i128, target) - stub.address - lea_end) orelse
        return error.InvalidStringReference;
    cursor += writeDisplacement(code[cursor..], LEA_RSI_RIP_PREFIX, rip_disp);
    code[cursor] = x86.MOV_ECX_IMM32_OPCODE;
    std.mem.writeInt(u32, code[cursor + 1 ..][0..FIELD_SIZE], length + 1, .little);
    cursor += 1 + FIELD_SIZE;
    @memcpy(code[cursor..][0..x86.REP_MOVSB.len], x86.REP_MOVSB);
    cursor += x86.REP_MOVSB.len;
    @memcpy(code[cursor..][0..MOV_R11_RAX.len], MOV_R11_RAX);
    cursor += MOV_R11_RAX.len;
    // Restore xmm0..xmm7 and caller-saved GPRs.
    for (0..XMM_ARG_COUNT) |xmm_idx| {
        const modrm: u8 = 0x44 | (@as(u8, @intCast(xmm_idx)) << 3);
        const disp: u8 = @intCast(xmm_idx * 16);
        @memcpy(code[cursor..][0..XMM_STACK_STRIDE], &[_]u8{ 0x0f, 0x10, modrm, 0x24, disp });
        cursor += XMM_STACK_STRIDE;
    }
    @memcpy(code[cursor..][0..ADD_RSP_128.len], ADD_RSP_128);
    cursor += ADD_RSP_128.len;
    @memcpy(code[cursor..][0..RESTORE_CALLER_GPRS.len], RESTORE_CALLER_GPRS);
    cursor += RESTORE_CALLER_GPRS.len;
    // mov [base + object], r11; mov qword ptr [base + buffer], length; mov qword ptr [base + object + 8], length
    cursor += writeDisplacement(code[cursor..], inlineStoreR11Prefix(frame), object);
    const cap_prefix = inlineLengthPrefix(frame);
    cursor += writeDisplacement(code[cursor..], cap_prefix, buffer);
    std.mem.writeInt(u32, code[cursor..][0..FIELD_SIZE], length, .little);
    cursor += FIELD_SIZE;
    @memcpy(code[cursor..][0..length_size], original[0..length_size]);
    std.mem.writeInt(u32, code[cursor + length_size - FIELD_SIZE ..][0..FIELD_SIZE], length, .little);
    cursor += length_size;
    try writeJump(code[cursor..][0..JUMP_SIZE], stub.address + cursor, continuation);
    @memcpy(code[fallback..][0..span], original);
    try writeJump(code[fallback + span ..][0..JUMP_SIZE], stub.address + fallback + span, continuation);
    try writeJump(original[0..JUMP_SIZE], candidate.address, stub.address);
    @memset(original[JUMP_SIZE..], x86.NOP_OPCODE);
}

/// Replays the original fields if the renderer's argument or inline pointer differs.
fn writeSplitSso(
    executable: []u8,
    candidate: Candidate,
    target: u64,
    length: u32,
    stub: executable_layout.Section,
    object: i32,
) !void {
    if (length >= PAYLOAD_SIZE or object > std.math.maxInt(i32) - PAYLOAD_SIZE)
        return error.InvalidStringReference;
    const frame = candidate.inline_frame;
    const span = candidate.span;
    const length_size = if (candidate.inline_length_size != 0)
        candidate.inline_length_size
    else
        inlineLengthPrefix(frame).len + 2 * FIELD_SIZE;
    const fallback = inlineFallback(frame, length_size);
    const original = executable[candidate.load_file_offset..][0..span];
    const code = executable[stub.offset..][0..stubSize(candidate, length)];
    const buffer = object + PAYLOAD_SIZE;
    const continuation = candidate.address + span;
    // lea r11, [base + buffer]; cmp [base + object], r11; jne fallback
    var cursor = writeDisplacement(code, inlineAddressPrefix(frame), buffer);
    cursor += writeDisplacement(code[cursor..], inlineComparePrefix(frame), object);
    code[cursor] = x86.JNZ_REL8_OPCODE;
    code[cursor + 1] = @intCast(fallback - cursor - 2);
    cursor += 2;
    // lea r11, [base + object]; cmp argument, r11; jne fallback
    const compare_argument = if (candidate.inline_dialogue) encoder.cmpReg(.rcx, .r11) else encoder.cmpReg(.rsi, .r11);
    cursor += writeDisplacement(code[cursor..], inlineAddressPrefix(frame), object);
    @memcpy(code[cursor..][0..compare_argument.len], compare_argument);
    cursor += compare_argument.len;
    code[cursor] = x86.JNZ_REL8_OPCODE;
    code[cursor + 1] = @intCast(fallback - cursor - 2);
    cursor += 2;
    // movdqu xmm0, [rip + translation]; movups [base + buffer], xmm0
    const displacement = std.math.cast(i32, @as(i128, target) - stub.address - cursor - INLINE_VECTOR_LOAD_SIZE) orelse
        return error.InvalidStringReference;
    cursor += writeDisplacement(code[cursor..], x86.MOVDQU_XMM0_RIP_PREFIX, displacement);
    cursor += writeDisplacement(code[cursor..], inlineVectorStorePrefix(frame), buffer);
    // mov QWORD PTR [base + object + 8], length; jmp continuation
    @memcpy(code[cursor..][0..length_size], original[0..length_size]);
    std.mem.writeInt(u32, code[cursor + length_size - FIELD_SIZE ..][0..FIELD_SIZE], length, .little);
    cursor += length_size;
    try writeJump(code[cursor..][0..JUMP_SIZE], stub.address + cursor, continuation);
    @memcpy(code[fallback..][0..span], original);
    const fallback_exit = fallback + span;
    try writeJump(code[fallback_exit..], stub.address + fallback_exit, continuation);
    try writeJump(original[0..JUMP_SIZE], candidate.address, stub.address);
    @memset(original[JUMP_SIZE..], x86.NOP_OPCODE);
}

/// Overrides the allocation size on the selected path and tail-jumps to the original allocator.
fn writeAllocationStub(
    executable: []u8,
    address: u64,
    offset: usize,
    site: DeferredAllocation,
    stub: executable_layout.Section,
    length: u32,
) !void {
    const call = executable[offset + site.call_offset ..][0..CALL_SIZE];
    if (call[0] != x86.CALL_REL32_OPCODE) return error.InvalidStringReference;
    const code = executable[stub.offset..][0..DIRECT_ALLOCATION_END];
    code[0] = x86.MOV_EDI_IMM32_OPCODE;
    std.mem.writeInt(u32, code[1..][0..FIELD_SIZE], length + 1, .little);
    try writeJump(code[CALL_SIZE..], stub.address + CALL_SIZE, site.target);
    try encoder.writeNearCall(call[0..CALL_SIZE], address + site.call_offset, stub.address);
}

/// Copies through RAX using volatile RCX or XMM0 and jumps to the continuation.
pub fn writePayloadCopy(
    code: []u8,
    address: u64,
    target: u64,
    length: u32,
    continuation: u64,
) !void {
    const count: usize = @as(usize, length) + 1;
    if (count < PAYLOAD_SIZE) return writeScalarCopy(
        code,
        address,
        target,
        count,
        continuation,
    );
    var cursor: usize = 0;
    var copied: usize = 0;
    while (copied < count) : (copied += PAYLOAD_SIZE) {
        // Overlap the last chunk so every store stays within the original buffer.
        const start = @min(copied, count - PAYLOAD_SIZE);
        const load = code[cursor..][0 .. x86.MOVDQU_XMM0_RIP_PREFIX.len + FIELD_SIZE];
        @memcpy(load[0..x86.MOVDQU_XMM0_RIP_PREFIX.len], x86.MOVDQU_XMM0_RIP_PREFIX);
        const relative = std.math.cast(i32, @as(i128, target) + start - address - cursor - load.len) orelse
            return error.InvalidStringReference;
        std.mem.writeInt(i32, load[x86.MOVDQU_XMM0_RIP_PREFIX.len..][0..FIELD_SIZE], relative, .little);
        cursor += load.len;
        @memcpy(code[cursor..][0..x86.MOVUPS_RAX_DISP32_XMM0_PREFIX.len], x86.MOVUPS_RAX_DISP32_XMM0_PREFIX);
        const destination_operand = cursor + x86.MOVUPS_RAX_DISP32_XMM0_PREFIX.len;
        std.mem.writeInt(u32, code[destination_operand..][0..FIELD_SIZE], @intCast(start), .little);
        cursor += x86.MOVUPS_RAX_DISP32_XMM0_PREFIX.len + FIELD_SIZE;
    }
    try writeJump(code[cursor..][0..JUMP_SIZE], address + cursor, continuation);
}

/// Copies exactly the selected bytes in descending scalar widths without changing flags.
fn writeScalarCopy(
    code: []u8,
    address: u64,
    target: u64,
    count: usize,
    continuation: u64,
) !void {
    var cursor: usize = 0;
    var offset: usize = 0;
    for (SCALAR_CHUNKS) |chunk| {
        if (count & chunk.width == 0) continue;
        const end = cursor + chunk.load.len + FIELD_SIZE;
        const relative = std.math.cast(i32, @as(i128, target) + offset - address - end) orelse
            return error.InvalidStringReference;
        @memcpy(code[cursor..][0..chunk.load.len], chunk.load);
        std.mem.writeInt(i32, code[end - FIELD_SIZE ..][0..FIELD_SIZE], relative, .little);
        @memcpy(code[end..][0..chunk.store.len], chunk.store);
        cursor = end + chunk.store.len;
        code[cursor] = @intCast(offset);
        cursor += 1;
        offset += chunk.width;
    }
    try writeJump(code[cursor..][0..JUMP_SIZE], address + cursor, continuation);
}

pub const PRESERVED_PUSH_LEN: usize = PRESERVED_PUSH.len;
pub const PRESERVED_COPY_SIZE: usize = PRESERVED_PUSH_LEN + MOV_RDI_RAX.len +
    LEA_RSI_RIP_PREFIX.len + FIELD_SIZE + 1 + FIELD_SIZE + x86.REP_MOVSB.len +
    PRESERVED_POP.len + JUMP_SIZE;

/// Emits the register-saving prologue for a preserved payload copy.
pub fn writePreservedPush(code: []u8) void {
    @memcpy(code[0..PRESERVED_PUSH_LEN], PRESERVED_PUSH);
}

/// Copies through RDI without clobbering RAX, RCX, RSI, RDI, XMM0, or flags, then jumps to continuation.
pub fn writePreservedPayloadCopy(
    code: []u8,
    address: u64,
    target: u64,
    length: u32,
    continuation: u64,
) !void {
    const count: u32 = length + 1;
    var cursor: usize = 0;
    @memcpy(code[cursor..][0..MOV_RDI_RAX.len], MOV_RDI_RAX);
    cursor += MOV_RDI_RAX.len;
    const lea_end = cursor + LEA_RSI_RIP_PREFIX.len + FIELD_SIZE;
    const relative = std.math.cast(i32, @as(i128, target) - address - lea_end) orelse
        return error.InvalidStringReference;
    cursor += writeDisplacement(code[cursor..], LEA_RSI_RIP_PREFIX, relative);
    code[cursor] = x86.MOV_ECX_IMM32_OPCODE;
    std.mem.writeInt(u32, code[cursor + 1 ..][0..FIELD_SIZE], count, .little);
    cursor += 1 + FIELD_SIZE;
    @memcpy(code[cursor..][0..x86.REP_MOVSB.len], x86.REP_MOVSB);
    cursor += x86.REP_MOVSB.len;
    @memcpy(code[cursor..][0..PRESERVED_POP.len], PRESERVED_POP);
    cursor += PRESERVED_POP.len;
    try writeJump(code[cursor..][0..JUMP_SIZE], address + cursor, continuation);
}

/// Writes a direct near jump without changing registers or flags.
pub fn writeJump(code: []u8, address: u64, target: u64) !void {
    return encoder.writeNearJump(code[0..JUMP_SIZE], address, target);
}

test "elf_allocated_copy: verifies dialogue cleanup uses capacity from the same frame" {
    const pointer = x86.MOV_RDI_RBP_DISP32_PREFIX ++ "\xb0\xfd\xff\xff";
    const compare = x86.CMP_RDI_RBP_DISP32_PREFIX ++ "\xb0\xf8\xff\xff";
    const skip = "\x74\x10";
    const capacity = x86.MOV_RAX_RBP_DISP32_PREFIX ++ "\xc0\xfd\xff\xff";
    const call = x86.CALL_REL32_PREFIX ++ "\x00\x00\x00\x00";
    const cleanup = pointer ++ compare ++ skip ++ capacity ++ x86.LEA_RSI_RAX_PLUS_ONE ++ call ++ x86.NOP_1_BYTE;
    const target: ?u64 = 0x1000 + cleanup.len - 1;
    try std.testing.expectEqual(target, dialogueDeleteTarget(cleanup, 0x1000, -0x250, -0x750));
    try std.testing.expectEqual(@as(?u64, null), dialogueDeleteTarget(cleanup, 0x1000, -0x250, -0x758));
    try std.testing.expectEqual(@as(?u64, null), dialogueDeleteTarget(cleanup, 0x1000, -0x258, -0x750));
}

test "elf_allocated_copy: guards the split inline copy and retains the original fallback" {
    const length = x86.MOV_QWORD_RSP_DISP32_IMM32_PREFIX ++ "\xa8\x00\x00\x00\x0b\x00\x00\x00";
    const nul = x86.MOV_BYTE_RSP_DISP32_IMM8_PREFIX ++ "\xbb\x00\x00\x00\x00";
    const call = x86.CALL_REL32_PREFIX ++ "\x00\x00\x00\x00";
    const original = length ++ nul ++ call;
    const fields = inlineSsoFields(
        original,
        0x1000,
        false,
        false,
        false,
    ).?;
    try std.testing.expectEqual(@as(i32, 0xa0), fields.object);
    try std.testing.expectEqual(@as(usize, 11), fields.length);

    const candidate: Candidate = .{
        .block = 0x1000,
        .address = 0x1000,
        .span = inlineSpan(false),
        .load_file_offset = 0,
        .length_file_offset = inlineLengthPrefix(false).len + FIELD_SIZE,
        .original = " Until dawn",
        .inline_object = fields.object,
    };
    var bytes: [192]u8 = @splat(0);
    @memcpy(bytes[0..original.len], original);
    const stub: executable_layout.Section = .{ .offset = 64, .address = 0x2000, .size = stubSize(candidate, 12) };
    try writeSplitSso(
        &bytes,
        candidate,
        0x3000,
        12,
        stub,
        fields.object,
    );
    const code = bytes[stub.offset..][0..stub.size];
    const branch_offset = inlineAddressPrefix(false).len + inlineComparePrefix(false).len + 2 * FIELD_SIZE;
    const branch = try decoder.decode(code[branch_offset..], stub.address + branch_offset);
    const fallback = inlineFallback(false, inlineLengthPrefix(false).len + 2 * FIELD_SIZE);
    try std.testing.expectEqual(@as(?u64, stub.address + fallback), branch.branch_target);
    try std.testing.expectEqualSlices(
        u8,
        original[0..inlineSpan(false)],
        code[fallback..][0..inlineSpan(false)],
    );
    try std.testing.expectEqualSlices(u8, call, bytes[inlineSpan(false)..][0..CALL_SIZE]);
}

test "elf_allocated_copy: notifications receive the stack string in RSI" {
    const receiver = "\x48\x8d\x74\x24\x70";
    try std.testing.expect(notificationObjectArgument(receiver, 0x1000, 0x70, @splat(null)));
    try std.testing.expect(!notificationObjectArgument(receiver, 0x1000, 0x78, @splat(null)));
    try std.testing.expect(!notificationObjectArgument(receiver ++ encoder.movRegToRm(.rsi, .rbp), 0x1000, 0x70, @splat(null)));
    const saved = "\x4c\x8d\x6c\x24\x70";
    const move_saved = "\x4c\x89\xee";
    const call = x86.CALL_REL32_PREFIX ++ "\x00\x00\x00\x00";
    const site = notificationAllocation("\xbf\x15\x00\x00\x00" ++ saved ++ call, 0x1000).?;
    try std.testing.expect(notificationObjectArgument(move_saved, 0x1000, 0x70, site.stack_addresses));
    const clobber_saved = "\x45\x31\xed";
    try std.testing.expect(!notificationObjectArgument(
        clobber_saved ++ move_saved,
        0x1000,
        0x70,
        site.stack_addresses,
    ));
    const escape = encoder.movRegToRm(.rdi, .rax);
    try std.testing.expect(!notificationObjectArgument(receiver ++ escape, 0x1000, 0x70, @splat(null)));
}

test "elf_allocated_copy: guarded allocation ties the object to its inline buffer" {
    const allocation_size = "\xbf\x15\x00\x00\x00";
    const inline_buffer = "\x48\x8d\x5c\x24\x30";
    const object = "\x48\x8d\x6c\x24\x20";
    const conditional_skip = "\x7e\x10";
    const allocation_call = x86.CALL_REL32_PREFIX ++ "\x00\x00\x00\x00";
    const body = allocation_size ++ inline_buffer ++ object ++ conditional_skip ++ allocation_call;
    const address = 0x1000;
    const site = deferredAllocation(body, address).?;
    try std.testing.expectEqual(body.len - CALL_SIZE, site.call_offset);
    try std.testing.expectEqual(@as(i64, 0x20), site.object_displacement);
    try std.testing.expectEqual(address + site.call_offset + 0x10, site.skip_target);

    var wrong_buffer = body.*;
    wrong_buffer[allocation_size.len + inline_buffer.len - 1] += 1;
    try std.testing.expect(deferredAllocation(&wrong_buffer, address) == null);
    const write_size = "\x31\xff";
    const overwritten = allocation_size ++ inline_buffer ++ object ++ write_size ++ conditional_skip ++ allocation_call;
    try std.testing.expect(deferredAllocation(overwritten, address) == null);
    try std.testing.expect(setsObjectArgument(encoder.movRegToRm(.rsi, .rbp), address, true));
    try std.testing.expect(!setsObjectArgument(encoder.movRegToRm(.rsi, .rbp) ++ "\x31\xf6", address, true));
}

test "elf_allocated_copy: verifies object bookkeeping after the vector and tail stores" {
    const prefix = "\xbf\x13\x00\x00\x00" ++ ALLOCATION ++ "\x00\x00\x00\x00" ++
        x86.MOVDQA_XMM0_RIP_PREFIX ++ "\x00\x00\x00\x00";
    const tail_stores = "\x66\xc7\x40\x10d.\xc6\x40\x12\x00";
    const fields = x86.MOV_AT_RSP_RAX ++ x86.MOV_QWORD_RSP_PLUS_16_IMM32_PREFIX ++ "\x12\x00\x00\x00" ++
        x86.MOV_QWORD_RSP_PLUS_8_IMM32_PREFIX ++ "\x12\x00\x00\x00\xe8\x00\x00\x00\x00";
    const body = prefix ++ tail_stores ++ x86.MOVUPS_AT_RAX_XMM0 ++ fields;
    const shape = matchBody(
        body,
        0,
        18,
        LOAD_OFFSET,
        false,
    ).?;
    try std.testing.expectEqual(prefix.len + tail_stores.len + x86.MOVUPS_AT_RAX_XMM0.len, shape.end);
    try std.testing.expectEqual(body.len - CALL_SIZE - FIELD_SIZE, shape.length_offset);
    try std.testing.expect(matchBody(
        body,
        0,
        19,
        LOAD_OFFSET,
        false,
    ) == null);
    const split = prefix ++ tail_stores ++ x86.MOV_AT_RSP_RAX ++ x86.MOVUPS_AT_RAX_XMM0 ++
        fields[x86.MOV_AT_RSP_RAX.len..];
    const split_shape = matchBody(
        split,
        0,
        18,
        LOAD_OFFSET,
        false,
    ).?;
    try std.testing.expectEqual(@as(i64, 0), split_shape.object_displacement);
    try std.testing.expectEqual(split.len - CALL_SIZE - FIELD_SIZE, split_shape.length_offset);
    const repeated = prefix ++ x86.MOV_AT_RSP_RAX ++ x86.MOV_AT_RSP_RAX ++
        tail_stores ++ x86.MOVUPS_AT_RAX_XMM0 ++ fields[x86.MOV_AT_RSP_RAX.len..];
    try std.testing.expect(matchBody(
        repeated,
        0,
        18,
        LOAD_OFFSET,
        false,
    ) == null);
    // Reject a second use of the vector whose bytes are going to change.
    try std.testing.expect(matchBody(
        prefix ++ tail_stores ++ "\x0f\x11\x40\x10" ++
            x86.MOVUPS_AT_RAX_XMM0 ++ fields,
        0,
        18,
        LOAD_OFFSET,
        false,
    ) == null);
}

test "elf_allocated_copy: changes vector source and size while retaining heap capacity" {
    const original = x86.MOVDQA_XMM0_RIP_PREFIX ++ "\x00\x00\x00\x00" ++ x86.MOV_QWORD_RSP_PLUS_16_IMM32_PREFIX ++
        "\x12\x00\x00\x00" ++
        x86.MOV_QWORD_RSP_PLUS_8_IMM32_PREFIX ++ "\x12\x00\x00\x00";
    var bytes = original.*;
    const patch: Candidate = .{
        .block = 0x1000,
        .address = 0x1000,
        .span = bytes.len,
        .load_file_offset = 0,
        .length_file_offset = bytes.len - FIELD_SIZE,
        .original = "You are terrified.",
    };
    const target = 0x2345;
    try write(&bytes, patch, target, 11);
    const instruction = try decoder.decode(&bytes, patch.address);
    try std.testing.expectEqual(@as(?u64, target), instruction.rip_relative_address);
    try std.testing.expectEqual(x86.MOVDQU_XMM0_RIP_PREFIX[0], bytes[0]);
    try std.testing.expectEqualSlices(
        u8,
        original[SIMD_LOAD_INSTRUCTION_SIZE .. bytes.len - FIELD_SIZE],
        bytes[SIMD_LOAD_INSTRUCTION_SIZE .. bytes.len - FIELD_SIZE],
    );
    try std.testing.expectEqual(
        @as(u32, 11),
        std.mem.readInt(u32, bytes[bytes.len - FIELD_SIZE ..][0..FIELD_SIZE], .little),
    );
}

test "elf_allocated_copy: stub preserves capacity and bounds its final overlapping store" {
    const original = x86.MOV_QWORD_RSP_PLUS_16_IMM32_PREFIX ++ "\x12\x00\x00\x00" ++
        x86.MOV_QWORD_RSP_PLUS_8_IMM32_PREFIX ++ "\x12\x00\x00\x00";
    const length = 17;
    const code_size = comptime copyStubSize(length) + x86.MOV_QWORD_RSP_PLUS_16_IMM32_PREFIX.len + FIELD_SIZE;
    var bytes: [original.len + code_size]u8 = undefined;
    @memcpy(bytes[0..original.len], original);
    const candidate: Candidate = .{
        .block = 0x1000,
        .address = 0x1000,
        .span = original.len,
        .load_file_offset = 0,
        .length_file_offset = original.len - FIELD_SIZE,
        .original = "You are terrified.",
    };
    const stub: executable_layout.Section = .{ .offset = original.len, .address = 0x2000, .size = code_size };
    const target = 0x3000;
    try writeStub(
        &bytes,
        candidate,
        target,
        length,
        stub,
    );

    const entry = try decoder.decode(&bytes, candidate.address);
    try std.testing.expectEqual(@as(?u64, stub.address), entry.branch_target);
    try std.testing.expectEqual(
        @as(u32, length),
        std.mem.readInt(u32, bytes[candidate.length_file_offset..][0..FIELD_SIZE], .little),
    );
    const code = bytes[stub.offset..];
    const capacity_size = x86.MOV_QWORD_RSP_PLUS_16_IMM32_PREFIX.len + FIELD_SIZE;
    try std.testing.expectEqualSlices(u8, original[0..capacity_size], code[0..capacity_size]);
    for ([_]u64{ 0, 2 }, 0..) |displacement, index| {
        const cursor = capacity_size + index * CHUNK_CODE_SIZE;
        const load = try decoder.decode(code[cursor..], stub.address + cursor);
        try std.testing.expectEqual(@as(?u64, target + displacement), load.rip_relative_address);
        const store = try decoder.decode(code[cursor + load.length ..], stub.address + cursor + load.length);
        try std.testing.expectEqual(@as(i64, @intCast(displacement)), store.effects.displacement);
        try std.testing.expectEqual(@as(u16, PAYLOAD_SIZE), store.effects.memory_width);
    }
    const return_offset = code.len - JUMP_SIZE;
    const back = try decoder.decode(code[return_offset..], stub.address + return_offset);
    try std.testing.expectEqual(@as(?u64, candidate.address + capacity_size), back.branch_target);
}

test "elf_allocated_copy: rep copy grows allocation and copies the terminator" {
    var body = ("\xbf\x1d\x00\x00\x00\x48\x89\x1c\x24\xe8\x00\x00\x00\x00" ++
        "\xb9\x07\x00\x00\x00\xba\x18\x00\x00\x00\x48\x8d\x35\xe1\x0f\x00\x00" ++
        "\x48\x89\xc7\x48\x89\x04\x24\xf3\xa5\xc6\x40\x1c\x00" ++
        "\x48\x89\xee\x48\x8d\x3d\x00\x00\x00\x00" ++
        "\x48\xc7\x44\x24\x10\x1c\x00\x00\x00\x48\xc7\x44\x24\x08\x1c\x00\x00\x00\xe8\x00\x00\x00\x00").*;
    const original = "Cancel this scheduled order.";
    const strings: executable_layout.Section = .{ .offset = 0, .address = 0x2000, .size = original.len + 1 };
    const candidate = matchRepCopy(
        &body,
        0x1000,
        0,
        original.len,
        original ++ "\x00",
        strings,
    ).?;
    body[15] = 6;
    try std.testing.expect(matchRepCopy(
        &body,
        0x1000,
        0,
        original.len,
        original ++ "\x00",
        strings,
    ) == null);
    body[39] = x86.MOVSB_OPCODE;
    body[15] = original.len / 4;
    try std.testing.expect(matchRepCopy(
        &body,
        0x1000,
        0,
        original.len,
        original ++ "\x00",
        strings,
    ) == null);
    body[15] = original.len;
    try std.testing.expect(matchRepCopy(
        &body,
        0x1000,
        0,
        original.len,
        original ++ "\x00",
        strings,
    ) != null);
    try write(&body, candidate, 0x3000, 45);
    try std.testing.expectEqual(@as(u32, 46), std.mem.readInt(u32, body[1..5], .little));
    try std.testing.expectEqual(@as(u32, 46), std.mem.readInt(u32, body[15..19], .little));
    try std.testing.expectEqualSlices(u8, "\xf3\xa4\x90\x90\x90\x90", body[38..44]);
    try std.testing.expectEqual(@as(u32, 45), std.mem.readInt(u32, body[59..63], .little));
    try std.testing.expectEqual(@as(u32, 45), std.mem.readInt(u32, body[68..72], .little));
}

test "elf_allocated_copy: matchRepCopy accepts disp32 NUL stores for strings over 127 bytes" {
    var body = ("\xbf\x81\x00\x00\x00\x48\x89\x1c\x24\xe8\x00\x00\x00\x00" ++
        "\xb9\x80\x00\x00\x00\xba\x18\x00\x00\x00\x48\x8d\x35\xe1\x0f\x00\x00" ++
        "\x48\x89\xc7\x48\x89\x04\x24\xf3\xa4\xc6\x80\x80\x00\x00\x00\x00" ++
        "\x48\x89\xee\x48\x8d\x3d\x00\x00\x00\x00" ++
        "\x48\xc7\x44\x24\x10\x80\x00\x00\x00\x48\xc7\x44\x24\x08\x80\x00\x00\x00\xe8\x00\x00\x00\x00").*;
    const original: [128]u8 = @splat('A');
    const literals = original ++ .{0};
    const strings: executable_layout.Section = .{ .offset = 0, .address = 0x2000, .size = original.len + 1 };
    const candidate = matchRepCopy(
        &body,
        0x1000,
        0,
        original.len,
        &literals,
        strings,
    ).?;
    try std.testing.expect(candidate.rep_copy);
    try write(&body, candidate, 0x3000, 200);
    try std.testing.expectEqual(@as(u32, 201), std.mem.readInt(u32, body[1..5], .little));
    try std.testing.expectEqual(@as(u32, 201), std.mem.readInt(u32, body[15..19], .little));
    try std.testing.expectEqual(@as(u32, 200), std.mem.readInt(u32, body[62..66], .little));
    try std.testing.expectEqual(@as(u32, 200), std.mem.readInt(u32, body[71..75], .little));
}

test "elf_allocated_copy: finds the vector load after an early terminator store" {
    const prefix: [LOAD_OFFSET]u8 = @splat(0);
    const load = x86.MOVDQA_XMM0_RIP_PREFIX ++ "\x00\x00\x00\x00";
    const early_nul = "\xc6\x40\x18\x00";
    try std.testing.expectEqual(@as(?usize, LOAD_OFFSET + early_nul.len), findHeadLoad(&(prefix ++
        early_nul.* ++ load.*), 0, 24, LOAD_OFFSET));
    const head_overwrite = prefix ++ "\xc6\x40\x08\x00".* ++ load.*;
    try std.testing.expectEqual(@as(?usize, null), findHeadLoad(&head_overwrite, 0, 24, LOAD_OFFSET));
}

test "elf_allocated_copy: menu tails preserve instruction widths and terminate shorter payloads" {
    var bytes: [prompt_shape.span]u8 = @splat(0xff);
    const candidate: Candidate = .{
        .block = 0,
        .address = 0,
        .span = prompt_shape.span,
        .load_file_offset = prompt_shape.load,
        .length_file_offset = prompt_shape.length,
        .original = "Select a game type to begin!",
        .menu = prompt_shape,
    };
    writeMenuOperands(&bytes, candidate, "0123456789abcdefTAIL");
    try std.testing.expectEqual(@as(u8, 10), bytes[prompt_shape.center_operand]);
    const first = prompt_shape.tails[0];
    const second = prompt_shape.tails[1];
    try std.testing.expectEqualSlices(u8, "TAIL\x00\x00\x00\x00", bytes[first.offset..][0..first.width]);
    try std.testing.expectEqualSlices(u8, "\x00\x00\x00\x00", bytes[second.offset..][0..second.width]);
    try std.testing.expectEqual(@as(u8, 0xff), bytes[first.offset - 1]);
    try std.testing.expectEqual(@as(u8, 0xff), bytes[second.offset + second.width]);
}

test "elf_allocated_copy: a longer paragraph copy installs heap fields and resumes rendering" {
    var bytes: [512]u8 = @splat(0);
    const candidate: Candidate = .{
        .block = 0x1000,
        .address = 0x1000,
        .span = SSO_CALL,
        .load_file_offset = SSO_LOAD,
        .length_file_offset = SSO_LENGTH,
        .original = "Travel.",
        .sso_allocator = 0x2000,
    };
    const length = 24;
    const stub: executable_layout.Section = .{
        .address = 0x3000,
        .offset = 128,
        .size = paragraphStubSize(candidate, length),
    };
    std.mem.writeInt(u32, bytes[SSO_FLAGS..][0..4], 24, .little);
    try writeParagraphStub(
        &bytes,
        candidate,
        0x4000,
        length,
        stub,
    );
    const entry = try decoder.decode(&bytes, candidate.address);
    try std.testing.expectEqual(@as(?u64, stub.address), entry.branch_target);
    const body = bytes[stub.offset..][0..stub.size];
    const call = try decoder.decode(body[5..], stub.address + 5);
    try std.testing.expectEqual(@as(?u64, 0x2000), call.branch_target);
    try std.testing.expectEqual(@as(u32, length + 1), std.mem.readInt(u32, body[1..5], .little));
    try std.testing.expectEqual(@as(u32, length), std.mem.readInt(u32, bytes[SSO_LENGTH..][0..4], .little));
    const jump = try decoder.decode(body[body.len - JUMP_SIZE ..], stub.address + body.len - JUMP_SIZE);
    try std.testing.expectEqual(@as(?u64, candidate.address + SSO_DRAW), jump.branch_target);
}

test "elf_allocated_copy: grows a direct allocation and replays a displaced capacity store" {
    const body = "\xbf\x17\x00\x00\x00\xe8\x00\x00\x00\x00" ++
        "\x4c\x89\xe6" ++ x86.MOVDQA_XMM0_RIP_PREFIX ++ "\x00\x00\x00\x00" ++
        "\xc7\x40\x10ts..\xc6\x40\x16\x00" ++ x86.MOVUPS_AT_RAX_XMM0 ++
        "\x48\x89\x84\x24\xf0\x00\x00\x00" ++
        "\x48\xc7\x84\x24\x00\x01\x00\x00\x16\x00\x00\x00" ++
        "\x48\xc7\x84\x24\xf8\x00\x00\x00\x16\x00\x00\x00" ++
        x86.CALL_REL32_PREFIX ++ "\x00\x00\x00\x00";
    const address = 0x1000;
    const load = findHeadLoad(body, address, 22, DIRECT_ALLOCATION_END).?;
    const shape = matchBody(
        body,
        address,
        22,
        load,
        false,
    ).?;
    try std.testing.expect(setsObjectArgument(
        body[DIRECT_ALLOCATION_END..shape.end],
        address + DIRECT_ALLOCATION_END,
        false,
    ));
    try std.testing.expectEqual(@as(usize, 12), shape.capacity_store.size);
    var invalid = body.*;
    invalid[shape.capacity_store.offset + 4] = 8;
    try std.testing.expect(matchBody(
        &invalid,
        address,
        22,
        load,
        false,
    ) == null);

    const candidate: Candidate = .{
        .block = address,
        .address = address,
        .span = shape.length_offset + FIELD_SIZE,
        .load_file_offset = load,
        .length_file_offset = shape.length_offset,
        .original = "  Offloading units... ",
        .capacity_store = shape.capacity_store,
        .growable = true,
    };
    const translated_length = 26;
    const code_size = stubSize(candidate, translated_length);
    var bytes: [body.len + 64]u8 = undefined;
    @memcpy(bytes[0..body.len], body);
    const stub: executable_layout.Section = .{ .offset = body.len, .address = 0x2000, .size = code_size };
    try writeStub(
        &bytes,
        candidate,
        0x3000,
        translated_length,
        stub,
    );
    const store = shape.capacity_store;
    const capacity_operand = store.size - FIELD_SIZE;
    try std.testing.expectEqualSlices(
        u8,
        body[store.offset..][0..capacity_operand],
        bytes[stub.offset..][0..capacity_operand],
    );
    try std.testing.expectEqual(@as(u32, translated_length + 1), std.mem.readInt(u32, bytes[1..5], .little));
    try std.testing.expectEqual(
        @as(u32, translated_length),
        std.mem.readInt(u32, bytes[stub.offset + capacity_operand ..][0..FIELD_SIZE], .little),
    );
    const exit = code_size - JUMP_SIZE;
    const jump = try decoder.decode(bytes[stub.offset + exit ..], stub.address + exit);
    try std.testing.expectEqual(@as(?u64, address + store.offset + store.size), jump.branch_target);
    try std.testing.expectEqual(
        @as(u32, translated_length),
        std.mem.readInt(u32, bytes[shape.length_offset..][0..FIELD_SIZE], .little),
    );
}

test "elf_allocated_copy: sized delete must use the capacity of the same object" {
    const code =
        "\x48\x8b\x7c\x24\x50" ++ // mov rdi, [rsp+0x50]
        "\x48\x39\xdf" ++ // cmp rdi, rbx
        "\x74\x0e" ++ // je rel8 +0xe
        "\x48\x8b\x44\x24\x60" ++ // mov rax, [rsp+0x60]
        x86.LEA_RSI_RAX_PLUS_ONE ++ // lea rsi, [rax+1]
        x86.CALL_REL32_PREFIX ++ "\x00\x00\x00\x00"; // call rel32 +0
    try std.testing.expectEqual(@as(?u64, 0x1000 + code.len), sizedDeleteTarget(code, 0x1000, 0x50));
    var wrong_capacity = code.*;
    wrong_capacity[14] = 0x58;
    try std.testing.expect(sizedDeleteTarget(&wrong_capacity, 0x1000, 0x50) == null);
}

test "elf_allocated_copy: notification delete accepts a proved R12 inline buffer and padding" {
    const code =
        "\x48\x8b\x7c\x24\x50" ++ // mov rdi, [rsp+0x50]
        "\x4c\x39\xe7" ++ // cmp rdi, r12
        "\x74\x0f" ++ // je rel8 +0xf
        "\x48\x8b\x44\x24\x60" ++ // mov rax, [rsp+0x60]
        x86.LEA_RSI_RAX_PLUS_ONE ++ // lea rsi, [rax+1]
        x86.CALL_REL32_PREFIX ++ "\x00\x00\x00\x00" ++ // call rel32 +0
        x86.NOP_1_BYTE; // nop
    const target: ?u64 = 0x1000 + code.len - 1;
    try std.testing.expectEqual(target, sizedDeleteTargetWithInlineBuffer(
        code,
        0x1000,
        0x50,
        Gpr.r12.mask(),
        true,
    ));
    try std.testing.expect(sizedDeleteTargetWithInlineBuffer(
        code,
        0x1000,
        0x50,
        Gpr.rbx.mask(),
        true,
    ) == null);
    try std.testing.expect(sizedDeleteTargetWithInlineBuffer(
        code,
        0x1000,
        0x50,
        Gpr.r12.mask(),
        false,
    ) == null);
}

test "elf_allocated_copy: allocation call follows a displaced stack initialization" {
    const code =
        "\xbf\x12\x00\x00\x00" ++ // mov    edi,0x12
        "H\x89\x5c$`" ++ // mov    QWORD PTR [rsp+0x60],rbx
        "\xe8\x00\x00\x00\x00"; // call   0xf
    try std.testing.expectEqual(@as(?usize, 10), allocationCallOffset(code));
    var invalid = code.*;
    invalid[8] = 0x20;
    try std.testing.expect(allocationCallOffset(&invalid) == null);
}

test "elf_allocated_copy: rewrites a verified inline string without changing its stack fields" {
    const original = encoder.movImm64Prefix(.rax) ++ " Go ahea" ++
        "\xc6\x84\x24\xb8\x00\x00\x00d" ++
        "\x48\x89\x9c\x24\xa0\x00\x00\x00\x48\x89\x84\x24\xb0\x00\x00\x00" ++
        "\x48\xc7\x84\x24\xa8\x00\x00\x00\x09\x00\x00\x00" ++
        "\xc6\x84\x24\xb9\x00\x00\x00\x00\xe8\x00\x00\x00\x00";
    const key = matchImmediateSso(original).?;
    try std.testing.expectEqualStrings(" Go ahead", &key);
    const candidate: Candidate = .{
        .block = 0,
        .address = 0,
        .span = SSO_IMMEDIATE_CALL,
        .load_file_offset = 0,
        .length_file_offset = SSO_IMMEDIATE_LENGTH_OPERAND,
        .original = &key,
        .sso_immediate = true,
    };
    var code = original.*;
    try writeImmediateSso(&code, candidate, "Proceed");
    try std.testing.expectEqualSlices(u8, "Proceed\x00", code[2..10]);
    try std.testing.expectEqual(@as(u8, 0), code[SSO_POINTER_STORE - 1]);
    try std.testing.expectEqual(@as(u32, 7), std.mem.readInt(u32, code[SSO_IMMEDIATE_LENGTH_OPERAND..][0..4], .little));
    try std.testing.expectEqualSlices(
        u8,
        original[SSO_POINTER_STORE..SSO_IMMEDIATE_LENGTH_OPERAND],
        code[SSO_POINTER_STORE..SSO_IMMEDIATE_LENGTH_OPERAND],
    );
    code = original.*;
    code[SSO_IMMEDIATE_NUL + x86.MOV_BYTE_RSP_DISP32_IMM8_PREFIX.len] ^= 1;
    try std.testing.expect(matchImmediateSso(&code) == null);
}

test "elf_allocated_copy: scalar payload copies cover exactly the text and NUL" {
    const stub_address = 0x1000;
    const payload_address = 0x2000;
    const continuation = 0x3000;
    for (0..PAYLOAD_SIZE - 1) |length| {
        var bytes: [64]u8 = undefined;
        const size = copyStubSize(length);
        try writePayloadCopy(
            bytes[0..size],
            stub_address,
            payload_address,
            @intCast(length),
            continuation,
        );
        var cursor: usize = 0;
        var offset: usize = 0;
        while (cursor < size - JUMP_SIZE) {
            const load = try decoder.decode(bytes[cursor..size], stub_address + cursor);
            try std.testing.expectEqual(@as(?u64, payload_address + offset), load.rip_relative_address);
            cursor += load.length;
            const store = try decoder.decode(bytes[cursor..size], stub_address + cursor);
            try std.testing.expectEqual(@as(i64, @intCast(offset)), store.effects.displacement);
            try std.testing.expectEqual(@as(u16, load.effects.move_width), store.effects.memory_width);
            offset += store.effects.memory_width;
            cursor += store.length;
        }
        try std.testing.expectEqual(length + 1, offset);
        const back = try decoder.decode(bytes[cursor..size], stub_address + cursor);
        try std.testing.expectEqual(@as(?u64, continuation), back.branch_target);
    }
}

test "elf_allocated_copy: keeps immediate paragraph setup on guard failure" {
    const original =
        x86.MOV_EDX_IMM32_PREFIX ++ "\x18\x00\x00\x00" ++ // mov edx, 0x18
        encoder.movRegToRm(.rsi, .rbp) ++ // mov rsi, rbp
        encoder.movImm64Prefix(.rax) ++ "Go upwar" ++ // movabs rax, 'Go upwar'
        SSO_POINTER_INIT ++ // mov [rsp], rbx
        encoder.leaRipPrefix(.rdi) ++ "\x00\x10\x00\x00" ++ // lea rdi, [rip+0x1000]
        "\x48\x89\x44\x24\x10" ++ // mov [rsp+0x10], rax
        "\x66\xc7\x44\x24\x18d." ++ // mov word ptr [rsp+0x18], 'd.'
        x86.MOV_QWORD_RSP_PLUS_8_IMM32_PREFIX ++ "\x0a\x00\x00\x00" ++ // mov qword ptr [rsp+8], 10
        x86.MOV_BYTE_RSP_DISP8_IMM8_PREFIX ++ "\x1a\x00"; // mov byte ptr [rsp+0x1a], 0
    const base = 0x1000;
    const stub_address = 0x3000;
    const length = 28;
    const match = inlineParagraphSetup(original, base).?;
    try std.testing.expectEqual(@as(usize, original.len), match.end);
    try std.testing.expectEqual(@as(usize, 10), match.length);
    const candidate: Candidate = .{
        .block = base,
        .address = base,
        .span = match.end,
        .load_file_offset = 0,
        .length_file_offset = 0,
        .original = "Go upward.",
        .sso_allocator = 0x1800,
        .inline_paragraph = .{ .receiver = match.receiver, .flags = 0x18 },
    };
    var image: [320]u8 = @splat(0);
    @memcpy(image[0..original.len], original);
    try writeParagraphStub(
        &image,
        candidate,
        0x2000,
        length,
        .{ .address = stub_address, .offset = 128, .size = paragraphStubSize(candidate, length) },
    );
    try std.testing.expectEqualSlices(u8, original[CALL_SIZE..], image[CALL_SIZE..original.len]);
    const code = image[128..];
    const fallback = INLINE_PARAGRAPH_GUARD.len;
    const guard = try decoder.decode(code[3..], stub_address + 3);
    try std.testing.expectEqual(@as(?u64, stub_address + fallback), guard.branch_target);
    try std.testing.expectEqualSlices(u8, original[0..CALL_SIZE], code[fallback..][0..CALL_SIZE]);
    const exit = try decoder.decode(code[fallback + CALL_SIZE ..], stub_address + fallback + CALL_SIZE);
    try std.testing.expectEqual(@as(?u64, base + CALL_SIZE), exit.branch_target);
    const size = try decoder.decode(code[INLINE_PARAGRAPH_ALLOCATION..], stub_address + INLINE_PARAGRAPH_ALLOCATION);
    try std.testing.expectEqual(@as(u64, length + 1), size.immediates[0].?.value);
}

test "elf_allocated_copy: recovers split inline text beginning with a dword store" {
    const allocator = std.testing.allocator;
    const csv = @import("../../dictionary/load_csv_dictionary.zig");
    var dictionary = try csv.loadFromBytes(allocator, " Wait,Pause", .context_free);
    defer dictionary.deinit();
    const code =
        "\xc7\x84\x24\xb0\x00\x00\x00 Wai" ++ // mov dword ptr [rsp+0xb0], 0x69615720
        "\x48\x89\x9c\x24\xa0\x00\x00\x00" ++ // mov [rsp+0xa0], rbx
        "\xc6\x84\x24\xb4\x00\x00\x00t" ++ // mov byte ptr [rsp+0xb4], 't'
        "\x48\xc7\x84\x24\xa8\x00\x00\x00\x05\x00\x00\x00" ++ // mov qword ptr [rsp+0xa8], 5
        "\xc6\x84\x24\xb5\x00\x00\x00\x00"; // mov byte ptr [rsp+0xb5], 0
    var recovered: std.ArrayList(assembled.Match) = .empty;
    defer recovered.deinit(allocator);
    const field = code.len - inlineSpan(false);
    var starts = try instructionStarts(allocator, code, 0x1000);
    defer starts.deinit(allocator);
    const match = (try recoverSplitSso(
        code,
        starts,
        field,
        0x1000 + field,
        .{
            .object = 0xa0,
            .length = 5,
            .length_size = 12,
            .length_operand_offset = 8,
            .span = inlineSpan(false),
            .call_offset = inlineSpan(false),
        },
        false,
        false,
        &dictionary,
        &recovered,
        allocator,
    )) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqual(@as(u64, 0x1000), match.block);
    try std.testing.expectEqualStrings(" Wait", match.original);
}

test "elf_allocated_copy: anchors small scalar stores at the inline buffer start" {
    const byte = "\xc6\x84\x24\xb0\x00\x00\x00A"; // mov byte ptr [rsp+0xb0], 'A'
    const word = "\x66\xc7\x84\x24\xb0\x00\x00\x00AB"; // mov word ptr [rsp+0xb0], 'AB'
    try std.testing.expect(startsInlineSsoStore(byte, 0, .rsp, 0xa0));
    try std.testing.expect(startsInlineSsoStore(word, 0, .rsp, 0xa0));
    try std.testing.expect(!startsInlineSsoStore(word, 0, .rsp, 0xa1));
    try std.testing.expect(!startsInlineSsoStore(word, 0, .rbp, 0xa0));
}

test "elf_allocated_copy: locates the length store after the last paragraph vector store" {
    const capacity = x86.MOV_QWORD_RSP_PLUS_16_IMM32_PREFIX ++ "\x22\x00\x00\x00";
    const tail = "\x0f\x11\x40\x10"; // movups [rax+0x10], xmm0
    const length = x86.MOV_QWORD_RSP_PLUS_8_IMM32_PREFIX ++ "\x22\x00\x00\x00";
    const body = capacity ++ tail ++ length ++ "\xe8\x00\x00\x00\x00"; // call next
    const shape = matchObject(
        body,
        0x1000,
        0,
        34,
        0,
    ).?;
    try std.testing.expectEqual(capacity.len + tail.len, shape.end);
    try std.testing.expectEqual(CapacityStore{ .offset = shape.end, .size = length.len }, shape.late_length_store.?);

    const nul = x86.MOV_BYTE_AT_RAX_DISP8_IMM8_PREFIX ++ "\x22\x00"; // mov byte ptr [rax+0x22], 0
    try std.testing.expect(hasExplicitTerminator(nul ++ tail, 0x1000, 34));
    const overlapping = "\x0f\x11\x40\x20"; // movups [rax+0x20], xmm0
    try std.testing.expect(!hasExplicitTerminator(nul ++ overlapping, 0x1000, 34));
}

test "elf_allocated_copy: allocator setup accepts only preserved scalar tail constants" {
    const size = "\xbf\x23\x00\x00\x00"; // mov edi, 35
    const pointer = ALLOCATION[0 .. ALLOCATION.len - 1]; // mov [rsp], rbx
    const tail = encoder.movImm32Prefix(.r15) ++ "u.\x00\x00"; // mov r15d, 0x2e75
    const call = "\xe8\x00\x00\x00\x00"; // call next
    const expected = size.len + pointer.len + tail.len;
    try std.testing.expectEqual(@as(?usize, expected), allocationCallOffset(size ++ pointer ++ tail ++ call));
    const r12_tail = encoder.movImm32Prefix(.r12) ++ "n.\x00\x00"; // mov r12d, 0x2e6e
    try std.testing.expectEqual(@as(?usize, expected), allocationCallOffset(size ++ pointer ++ r12_tail ++ call));
    const volatile_tail = "\x41\xb9u.\x00\x00"; // mov r9d, 0x2e75
    try std.testing.expect(allocationCallOffset(size ++ pointer ++ volatile_tail ++ call) == null);
}

test "elf_allocated_copy: guarded paragraphs branch to the original length store for another object" {
    var code: [PARAGRAPH_OBJECT_GUARD_SIZE]u8 = undefined;
    const address = 0x1000;
    const fallback = 0x1100;
    try writeParagraphObjectGuard(&code, address, 0xd0, fallback);
    const load = try decoder.decode(&code, address);
    try std.testing.expectEqual(@as(i64, 0xd0), load.effects.base_address.?.displacement);
    const branch_offset = @as(usize, load.length) + encoder.cmpReg(.rsi, .r11).len;
    const branch = try decoder.decode(code[branch_offset..], address + branch_offset);
    try std.testing.expectEqual(@as(?u64, fallback), branch.branch_target);
}

test "elf_allocated_copy: uses the final vector store when paragraph length is written early" {
    const capacity = x86.MOV_QWORD_RSP_PLUS_16_IMM32_PREFIX ++ "\xb1\x00\x00\x00";
    const length = x86.MOV_QWORD_RSP_PLUS_8_IMM32_PREFIX ++ "\xb1\x00\x00\x00";
    const tail = x86.MOVUPS_RAX_DISP32_XMM0_PREFIX ++ "\xa0\x00\x00\x00"; // movups [rax+0xa0], xmm0
    const body = capacity ++ length ++ tail ++ "\xe8\x00\x00\x00\x00"; // call next
    const shape = matchObject(
        body,
        0x1000,
        0,
        177,
        0,
    ).?;
    try std.testing.expectEqual(capacity.len + length.len + tail.len, shape.call_offset);
    const expected = CapacityStore{ .offset = capacity.len + length.len, .size = tail.len };
    try std.testing.expectEqual(expected, shape.paragraph_tail.?);
}

test "elf_allocated_copy: short inline render updates the length and terminates the translation" {
    const setup =
        "\x48\x8d\x74\x24\x30" ++ // lea rsi, [rsp + 0x30]
        "\x48\x89\x5c\x24\x30"; // mov [rsp + 0x30], rbx
    const early_nul = "\xc6\x44\x24\x44\x00"; // mov byte [rsp + 0x44], 0
    const stores =
        "\xc7\x44\x24\x40Okay" ++ // mov dword [rsp + 0x40], 0x79616b4f
        "\x48\xc7\x44\x24\x38\x04\x00\x00\x00"; // mov qword [rsp + 0x38], 4
    const call = "\xe8\x00\x00\x00\x00"; // call rel32
    try std.testing.expect(shortSsoSetup(setup, 0, 0x40, .rbx) != null);
    try std.testing.expect(shortSsoSetup(setup, 0, 0x40, .r13) == null);
    try std.testing.expect(shortSsoSetup(setup, 0, 0x41, .rbx) == null);

    const embedded_lea =
        "\x48\xb8\x90\x90\x90\x48\x8d\x5c\x24\x40" ++ // movabs rax, 0x40245c8d48909090
        setup ++
        stores;
    var embedded_starts = try instructionStarts(std.testing.allocator, embedded_lea, 0x1000);
    defer embedded_starts.deinit(std.testing.allocator);
    try std.testing.expect(findShortSsoOrigin(embedded_lea, embedded_starts, 10 + setup.len, 0x40) == null);

    var code = (stores ++ early_nul ++ call).*;
    const head = try decoder.decode(&code, 0);
    const fields = shortSsoFields(&code, 0, head, false).?;
    try std.testing.expectEqual(stores.len + early_nul.len, fields.call_offset);
    try std.testing.expect(shortSsoFields(stores ++ call, 0, head, false) == null);
    try std.testing.expect(shortSsoFields(stores ++ call, 0, head, true) != null);
    const buffer_read = "\x0f\xb6\x0b"; // movzx ecx, byte ptr [rbx]
    try std.testing.expect(shortSsoFields(stores ++ buffer_read ++ early_nul ++ call, 0, head, false) == null);
    const candidate: Candidate = .{
        .block = 0,
        .address = 0,
        .span = fields.call_offset + call.len,
        .load_file_offset = head.immediates[0].?.byte_offset,
        .length_file_offset = fields.length_operand,
        .original = "Okay",
        .sso_immediate = true,
        .sso_dword_store = 0,
    };
    try std.testing.expectError(error.InvalidStringReference, writeImmediateSso(&code, candidate, "Longer"));
    try writeImmediateSso(&code, candidate, " OK");
    try std.testing.expectEqualSlices(u8, " OK\x00", code[candidate.load_file_offset..][0..4]);
    try std.testing.expectEqualSlices(u8, "\x03\x00\x00\x00", code[fields.length_operand..][0..4]);
    try std.testing.expectEqualSlices(u8, early_nul ++ call, code[stores.len..]);
}

test "elf_allocated_copy: does not index stores embedded in an immediate" {
    const code =
        "\x48\xb8\xc7\x44\x24\x40Wait" ++ // movabs rax, 0x74696157402444c7
        "\xc6\x44\x24\x44\x00"; // mov byte ptr [rsp+0x44], 0
    const allocator = std.testing.allocator;
    var starts = try instructionStarts(allocator, code, 0);
    defer starts.deinit(allocator);
    try std.testing.expect(startsInlineSsoStore(code[2..], 2, .rsp, 0x30));
    try std.testing.expect(!starts.isSet(2));
    try std.testing.expect(starts.isSet(10));
}

test "elf_allocated_copy: recovers frame-relative split inline text with disp8 fields" {
    const allocator = std.testing.allocator;
    const csv = @import("../../dictionary/load_csv_dictionary.zig");
    var dictionary = try csv.loadFromBytes(allocator, "Bone Doctor,Kostoprav", .context_free);
    defer dictionary.deinit();

    const code =
        "\x48\x89\x5d\xa0" ++ // mov [rbp-0x60], rbx
        "\x48\xb8" ++ "Bone Doc" ++ // movabs rax, "Bone Doc"
        "\x48\x89\x03" ++ // mov [rbx], rax
        "\x66\xc7\x43\x08to" ++ // mov word [rbx+0x8], 'ot'
        "\xc6\x43\x0ar" ++ // mov byte [rbx+0xa], 'r'
        "\x48\xc7\x45\xa8\x0b\x00\x00\x00" ++ // mov qword [rbp-0x58], 11
        "\xc6\x45\xbb\x00" ++ // mov byte [rbp-0x45], 0
        "\xe8\x00\x00\x00\x00"; // call rel32

    const field = code.len - 17;
    const fields = inlineSsoFields(
        code[field..],
        0x1000 + field,
        true,
        false,
        false,
    ).?;
    try std.testing.expectEqual(@as(i32, -0x60), fields.object);
    try std.testing.expectEqual(@as(usize, 11), fields.length);
    try std.testing.expectEqual(@as(usize, 8), fields.length_size);
    try std.testing.expectEqual(@as(usize, 12), fields.span);

    var starts = try instructionStarts(allocator, code, 0x1000);
    defer starts.deinit(allocator);
    var recovered: std.ArrayList(assembled.Match) = .empty;
    defer recovered.deinit(allocator);
    const match = (try recoverSplitSso(
        code,
        starts,
        field,
        0x1000 + field,
        fields,
        true,
        false,
        &dictionary,
        &recovered,
        allocator,
    )) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("Bone Doctor", match.original);

    const candidate: Candidate = .{
        .block = match.block,
        .address = 0x1000 + field,
        .span = fields.span,
        .load_file_offset = field,
        .length_file_offset = field + fields.length_operand_offset,
        .original = match.original,
        .inline_object = fields.object,
        .inline_frame = true,
        .inline_dialogue = false,
        .inline_length_size = fields.length_size,
    };
    var bytes: [256]u8 = @splat(0);
    @memcpy(bytes[0..code.len], code);
    const stub: executable_layout.Section = .{ .offset = 64, .address = 0x2000, .size = stubSize(candidate, 9) };
    try writeSplitSso(
        &bytes,
        candidate,
        0x3000,
        9,
        stub,
        fields.object,
    );
    try std.testing.expectEqual(x86.JMP_REL32_OPCODE, bytes[field]);
    try std.testing.expect(std.mem.indexOf(u8, bytes[stub.offset..][0..stub.size], encoder.cmpReg(.rsi, .r11)) != null);

    // An indexed write after the text stores must invalidate the historical match.
    const invalidated =
        "\x48\x89\x5d\xa0" ++ // mov [rbp-0x60], rbx
        "\x48\xb8" ++ "Bone Doc" ++ // movabs rax, "Bone Doc"
        "\x48\x89\x03" ++ // mov [rbx], rax
        "\x66\xc7\x43\x08to" ++ // mov word [rbx+0x8], 'ot'
        "\xc6\x43\x0ar" ++ // mov byte [rbx+0xa], 'r'
        "\x31\xc0" ++ // xor eax, eax
        "\xc6\x04\x03X" ++ // mov byte [rbx+rax], 'X'
        "\x48\xc7\x45\xa8\x0b\x00\x00\x00" ++ // mov qword [rbp-0x58], 11
        "\xc6\x45\xbb\x00" ++ // mov byte [rbp-0x45], 0
        "\xe8\x00\x00\x00\x00"; // call rel32
    const inv_field = invalidated.len - 17;
    var inv_starts = try instructionStarts(allocator, invalidated, 0x1000);
    defer inv_starts.deinit(allocator);
    try std.testing.expect(try recoverSplitSso(
        invalidated,
        inv_starts,
        inv_field,
        0x1000 + inv_field,
        fields,
        true,
        false,
        &dictionary,
        &recovered,
        allocator,
    ) == null);

    // An alias write between text stores must also be rejected.
    const aliased =
        "\x48\x89\x5d\xa0" ++ // mov [rbp-0x60], rbx
        "\x48\xb8" ++ "Bone Doc" ++ // movabs rax, "Bone Doc"
        "\x48\x89\x03" ++ // mov [rbx], rax
        "\xc6\x46\x08X" ++ // mov byte [rsi+0x8], 'X'
        "\x66\xc7\x43\x08to" ++ // mov word [rbx+0x8], 'ot'
        "\xc6\x43\x0ar" ++ // mov byte [rbx+0xa], 'r'
        "\x48\xc7\x45\xa8\x0b\x00\x00\x00" ++ // mov qword [rbp-0x58], 11
        "\xc6\x45\xbb\x00" ++ // mov byte [rbp-0x45], 0
        "\xe8\x00\x00\x00\x00"; // call rel32
    const alias_field = aliased.len - 17;
    var alias_starts = try instructionStarts(allocator, aliased, 0x1000);
    defer alias_starts.deinit(allocator);
    try std.testing.expect(try recoverSplitSso(
        aliased,
        alias_starts,
        alias_field,
        0x1000 + alias_field,
        fields,
        true,
        false,
        &dictionary,
        &recovered,
        allocator,
    ) == null);

    // Field-only bookkeeping after directly recovered inline text remains accepted.
    const direct_bookkeeping =
        "\x48\xb8" ++ "Bone Doc" ++ // movabs rax, "Bone Doc"
        "\x48\x89\x45\xb0" ++ // mov [rbp-0x50], rax
        "\x66\xc7\x45\xb8to" ++ // mov word [rbp-0x48], 'ot'
        "\xc6\x45\xbar" ++ // mov byte [rbp-0x46], 'r'
        "\x48\x89\x5d\xa0" ++ // mov [rbp-0x60], rbx
        "\x48\xc7\x45\xa8\x0b\x00\x00\x00" ++ // mov qword [rbp-0x58], 11
        "\xc6\x45\xbb\x00" ++ // mov byte [rbp-0x45], 0
        "\xe8\x00\x00\x00\x00"; // call rel32
    const direct_field = direct_bookkeeping.len - 17;
    var direct_starts = try instructionStarts(allocator, direct_bookkeeping, 0x1000);
    defer direct_starts.deinit(allocator);
    const direct_match = (try recoverSplitSso(
        direct_bookkeeping,
        direct_starts,
        direct_field,
        0x1000 + direct_field,
        fields,
        true,
        false,
        &dictionary,
        &recovered,
        allocator,
    )) orelse return error.TestUnexpectedResult;
    try std.testing.expectEqualStrings("Bone Doctor", direct_match.original);
}

test "elf_allocated_copy: notificationObjectArgument allows storing allocated pointer in object" {
    const store_ptr = "\x48\x89\x44\x24\x70"; // mov [rsp+0x70], rax
    const receiver = "\x48\x8d\x74\x24\x70"; // lea rsi, [rsp+0x70]
    try std.testing.expect(notificationObjectArgument(store_ptr ++ receiver, 0x1000, 0x70, @splat(null)));
    try std.testing.expect(!notificationObjectArgument(store_ptr ++ receiver, 0x1000, 0x78, @splat(null)));
}

test "elf_allocated_copy: inlineSsoFields rejects scratch register and alias writes before call" {
    const length = "\x48\xc7\x45\xa8\x0b\x00\x00\x00"; // mov qword [rbp-0x58], 11
    const nul = "\xc6\x45\xbb\x00"; // mov byte [rbp-0x45], 0
    const call = "\xe8\x00\x00\x00\x00"; // call rel32
    const safe_rip = "\xc7\x05\x00\x00\x00\x00\x01\x00\x00\x00"; // mov dword [rip+0], 1
    try std.testing.expect(inlineSsoFields(
        length ++ nul ++ safe_rip ++ call,
        0x1000,
        true,
        false,
        false,
    ) != null);

    const read_r11 = "\x41\x89\x03"; // mov dword [r11], eax
    try std.testing.expect(inlineSsoFields(
        length ++ nul ++ read_r11 ++ call,
        0x1000,
        true,
        false,
        false,
    ) == null);

    const read_xmm0 = "\x66\x0f\xd6\x05\x00\x00\x00\x00"; // movq qword [rip+0], xmm0
    try std.testing.expect(inlineSsoFields(
        length ++ nul ++ read_xmm0 ++ call,
        0x1000,
        true,
        false,
        false,
    ) == null);

    const alias_write = "\xc6\x46\x10X"; // mov byte [rsi+16], 'X'
    try std.testing.expect(inlineSsoFields(
        length ++ nul ++ alias_write ++ call,
        0x1000,
        true,
        false,
        false,
    ) == null);

    const cmovne_rdi_r12 = "\x49\x0f\x45\xfc"; // cmovne rdi, r12
    try std.testing.expect(inlineSsoFields(
        length ++ nul ++ cmovne_rdi_r12 ++ call,
        0x1000,
        true,
        false,
        false,
    ) == null);

    const four_nops = "\x90\x90\x90\x90";
    try std.testing.expect(inlineSsoFields(
        length ++ nul ++ four_nops ++ call,
        0x1000,
        true,
        false,
        false,
    ) != null);
    try std.testing.expect(inlineSsoFields(
        length ++ nul ++ four_nops ++ "\x90" ++ call,
        0x1000,
        true,
        false,
        false,
    ) == null);
}

test "elf_allocated_copy: preserve_rcx uses vector copy for short late-length translations" {
    const alloc = "\xbf\x15\x00\x00\x00"; // mov edi, 21
    const cap = x86.MOV_QWORD_RSP_PLUS_16_IMM32_PREFIX ++ "\x14\x00\x00\x00";
    const len = x86.MOV_QWORD_RSP_PLUS_8_IMM32_PREFIX ++ "\x14\x00\x00\x00";
    const call = "\xe8\x00\x00\x00\x00";
    const cap_off = alloc.len;
    const len_off = cap_off + cap.len;
    const candidate: Candidate = .{
        .block = 0x1000,
        .address = 0x1000,
        .span = len_off + len.len,
        .load_file_offset = alloc.len,
        .length_file_offset = len_off + x86.MOV_QWORD_RSP_PLUS_8_IMM32_PREFIX.len,
        .original = "01234567890123456789",
        .capacity_store = .{ .offset = cap_off, .size = cap.len },
        .late_length_store = .{ .offset = len_off, .size = len.len },
        .preserve_rcx = true,
    };
    var bytes: [256]u8 = @splat(0);
    @memcpy(bytes[0 .. alloc.len + cap.len + len.len + call.len], alloc ++ cap ++ len ++ call);
    const stub: executable_layout.Section = .{ .offset = 64, .address = 0x2000, .size = stubSize(candidate, 3) };
    try writeStub(
        &bytes,
        candidate,
        0x3000,
        3,
        stub,
    );
    const stub_code = bytes[stub.offset..][0..stub.size];
    try std.testing.expect(std.mem.indexOf(u8, stub_code, x86.MOVDQU_XMM0_RIP_PREFIX) != null);
    try std.testing.expect(std.mem.indexOf(u8, stub_code, x86.MOV_ECX_RIP_PREFIX) == null);
}

test "elf_allocated_copy: storesInlinePointer rejects post-store pointer overwrite or rebinding" {
    const ptr = "\x48\x89\x5d\xa0"; // mov [rbp-0x60], rbx
    const nop = "\x90";
    try std.testing.expect(storesInlinePointer(
        ptr ++ nop,
        0x1000,
        .rbp,
        -0x60,
        Gpr.rbx.slot(),
        0x1004,
    ));

    const overwrite_ptr = "\x48\x89\x7d\xa0"; // mov [rbp-0x60], rdi
    try std.testing.expect(!storesInlinePointer(
        ptr ++ nop ++ overwrite_ptr,
        0x1000,
        .rbp,
        -0x60,
        Gpr.rbx.slot(),
        0x1004,
    ));

    const rebind_rbx = "\x48\x8d\x5d\xb0"; // lea rbx, [rbp-0x50]
    try std.testing.expect(!storesInlinePointer(
        ptr ++ nop ++ rebind_rbx,
        0x1000,
        .rbp,
        -0x60,
        Gpr.rbx.slot(),
        0x1004,
    ));
}

test "elf_allocated_copy: general_sso emits r11-only copy stub without clobbering xmm0" {
    const length = "\x48\xc7\x45\x88\x0c\x00\x00\x00"; // mov qword [rbp-0x78], 12
    const nul = "\xc6\x45\x9c\x00"; // mov byte [rbp-0x64], 0
    const call = "\xe8\x00\x00\x00\x00"; // call rel32
    const candidate: Candidate = .{
        .block = 0x1000,
        .address = 0x1000,
        .span = length.len + nul.len,
        .load_file_offset = 0,
        .length_file_offset = 4,
        .original = "bar graphics",
        .inline_object = -0x80,
        .inline_frame = true,
        .general_sso = true,
        .inline_length_size = length.len,
    };
    var bytes: [256]u8 = @splat(0);
    @memcpy(bytes[0 .. length.len + nul.len + call.len], length ++ nul ++ call);
    const stub: executable_layout.Section = .{ .offset = 64, .address = 0x2000, .size = stubSize(candidate, 15) };
    try writeStub(
        &bytes,
        candidate,
        0x3000,
        15,
        stub,
    );
    const stub_code = bytes[stub.offset..][0..stub.size];
    try std.testing.expect(std.mem.indexOf(u8, stub_code, x86.MOVDQU_XMM0_RIP_PREFIX) == null);
    try std.testing.expect(std.mem.indexOf(u8, stub_code, x86.MOV_R11_RIP_PREFIX) != null);
    try std.testing.expectEqual(@as(usize, 2), std.mem.count(u8, stub_code, x86.MOV_R11_RIP_PREFIX));
    try std.testing.expectEqual(@as(usize, 2), std.mem.count(u8, stub_code, x86.MOV_RBP_DISP32_R11_PREFIX));
}

test "elf_allocated_copy: general_sso allocates on heap for translations over 15 bytes" {
    const length = "\x48\xc7\x45\x88\x0c\x00\x00\x00"; // mov qword [rbp-0x78], 12
    const nul = "\xc6\x45\x9c\x00"; // mov byte [rbp-0x64], 0
    const call = "\xe8\x00\x00\x00\x00"; // call rel32
    const candidate: Candidate = .{
        .block = 0x1000,
        .address = 0x1000,
        .span = length.len + nul.len,
        .load_file_offset = 0,
        .length_file_offset = 4,
        .original = "bar graphics",
        .growable = true,
        .general_sso_allocator = 0x1800,
        .inline_object = -0x80,
        .inline_frame = true,
        .general_sso = true,
        .inline_length_size = length.len,
    };
    var bytes: [512]u8 = @splat(0);
    @memcpy(bytes[0 .. length.len + nul.len + call.len], length ++ nul ++ call);
    const stub: executable_layout.Section = .{ .offset = 64, .address = 0x2000, .size = stubSize(candidate, 24) };
    try writeStub(
        &bytes,
        candidate,
        0x3000,
        24,
        stub,
    );
    const stub_code = bytes[stub.offset..][0..stub.size];
    // Original site must jump to stub.
    const head = try decoder.decode(bytes[0..JUMP_SIZE], 0x1000);
    try std.testing.expectEqual(stub.address, head.branch_target.?);
    // Stub must decode cleanly and include rep movsb + call to allocator.
    try std.testing.expect(std.mem.indexOf(u8, stub_code, x86.REP_MOVSB) != null);
    var cursor: usize = 0;
    var saw_alloc_call = false;
    const fallback = generalSsoHeapFallback(true, length.len);
    while (cursor < fallback) {
        const step = try decoder.decode(stub_code[cursor..fallback], stub.address + cursor);
        if (step.flow == .call and step.branch_target == 0x1800) saw_alloc_call = true;
        cursor += step.length;
    }
    try std.testing.expectEqual(fallback, cursor);
    try std.testing.expect(saw_alloc_call);
}

test "elf_allocated_copy: collectGeneralHeap and writeGeneralHeap patch arbitrary _Znwm std::string" {
    const elf_fixture = @import("elf_fixture.zig");
    const allocator = std.testing.allocator;
    const alloc_slot: u64 = 0x3000;
    const del_slot: u64 = 0x3008;
    const alloc_thunk_addr: u64 = 0x1000;
    const del_thunk_addr: u64 = 0x1008;
    var thunks: [16]u8 = @splat(0);
    @memcpy(thunks[0..2], x86.JMP_INDIRECT_RIP_PREFIX);
    std.mem.writeInt(i32, thunks[2..6], @intCast(@as(i64, @intCast(alloc_slot)) - @as(i64, @intCast(alloc_thunk_addr + 6))), .little);
    @memcpy(thunks[8..10], x86.JMP_INDIRECT_RIP_PREFIX);
    std.mem.writeInt(i32, thunks[10..14], @intCast(@as(i64, @intCast(del_slot)) - @as(i64, @intCast(del_thunk_addr + 6))), .little);

    var bytes: [2048]u8 = @splat(0);
    try elf_fixture.buildReferenceImage(&bytes, 0);
    @memset(bytes[544..1056], x86.NOP_OPCODE);
    @memcpy(bytes[544..][0..thunks.len], &thunks);
    const sh_off = @sizeOf(std.elf.Elf64.Ehdr) + 3 * @sizeOf(std.elf.Elf64.Shdr);
    var sh = try executable_layout.read(std.elf.Elf64.Shdr, &bytes, sh_off);
    sh.size = 512;
    executable_layout.writeFixture(std.elf.Elf64.Shdr, &bytes, sh_off, sh);

    // Code at 0x1020 (file offset 544 + 32 = 576):
    // mov edi, 19 (5)
    // call alloc_thunk (5)
    // movabs rcx, "rough ge" (10)
    // mov [rax], rcx (3)
    // movabs rcx, "m graphi" (10)
    // mov [rax+8], rcx (4)
    // mov word [rax+16], "cs" (6)
    // mov byte [rax+18], 0 (4)
    // mov [rbp-0x80], rax (4)
    // mov qword [rbp-0x70], 18 (8)
    // mov qword [rbp-0x78], 18 (8)
    // call 0x1100 (5) -> consumer
    // nop (1)
    // mov rdi, [rbp-0x80] (4)
    // lea rax, [rbp-0x70] (4)
    // cmp rdi, rax (3)
    // je +15 (2)
    // mov rax, [rbp-0x70] (4)
    // lea rsi, [rax+1] (4)
    // call del_thunk (5)
    // ret (1)
    const code_addr: u64 = 0x1020;
    const code_off: usize = 544 + 32;
    const alloc_disp: i32 = @intCast(@as(i64, @intCast(alloc_thunk_addr)) - @as(i64, @intCast(code_addr + 10)));
    var alloc_disp_b: [4]u8 = undefined;
    std.mem.writeInt(i32, &alloc_disp_b, alloc_disp, .little);
    const del_call_addr: u64 = code_addr + 5 + 5 + 10 + 3 + 10 + 4 + 6 + 4 + 4 + 8 + 8 + 5 + 1 + 4 + 4 + 3 + 2 + 4 + 4;
    const del_disp: i32 = @intCast(@as(i64, @intCast(del_thunk_addr)) - @as(i64, @intCast(del_call_addr + 5)));
    var del_disp_b: [4]u8 = undefined;
    std.mem.writeInt(i32, &del_disp_b, del_disp, .little);
    const fn_code =
        x86.MOV_EDI_IMM32_PREFIX ++ "\x13\x00\x00\x00" ++
        "\xe8" ++ alloc_disp_b ++
        "\x48\xb9" ++ "rough ge" ++
        "\x48\x89\x08" ++
        "\x48\xb9" ++ "m graphi" ++
        "\x48\x89\x48\x08" ++
        "\x66\xc7\x40\x10cs" ++
        "\xc6\x40\x12\x00" ++
        "\x48\x89\x45\x80" ++
        "\x48\xc7\x45\x90\x12\x00\x00\x00" ++
        "\x48\xc7\x45\x88\x12\x00\x00\x00" ++
        "\xe8\x40\x00\x00\x00" ++
        "\x90" ++
        "\x48\x8b\x7d\x80" ++
        "\x48\x8d\x45\x90" ++
        "\x48\x39\xc7" ++
        "\x74\x0d" ++
        "\x48\x8b\x45\x90" ++
        "\x48\x8d\x70\x01" ++
        "\xe8" ++ del_disp_b ++
        "\xc3";
    @memcpy(bytes[code_off..][0..fn_code.len], fn_code);

    const csv = @import("../../dictionary/load_csv_dictionary.zig");
    var dict = try csv.loadFromBytes(allocator, "rough gem graphics,грубая графика самоцветов", .context_free);
    defer dict.deinit();
    const text_sec = (try elf.namedCodeSection(&bytes, ".text")).?;
    const str_sec: executable_layout.Section = .{ .offset = 0, .address = 0x2000, .size = 0 };
    var starts = try instructionStarts(allocator, bytes[text_sec.offset..][0..text_sec.size], text_sec.address);
    defer starts.deinit(allocator);
    var recovered: std.ArrayList(assembled.Match) = .empty;
    defer recovered.deinit(allocator);
    var candidates: std.ArrayList(Candidate) = .empty;
    defer candidates.deinit(allocator);
    var cfg_cache: function_cfg.CfgCache = .empty;
    defer cfg_cache.deinit(allocator);

    try collectGeneralHeap(
        &bytes,
        text_sec,
        starts,
        &dict,
        .{ .allocate = alloc_slot, .delete = del_slot, .strings = str_sec },
        &cfg_cache,
        &recovered,
        &candidates,
        allocator,
    );
    try std.testing.expectEqual(@as(usize, 1), candidates.items.len);
    const cand = candidates.items[0];
    try std.testing.expectEqualStrings("rough gem graphics", cand.original);
    try std.testing.expect(cand.general_heap != null);

    const stub: executable_layout.Section = .{ .offset = 800, .address = 0x1120, .size = stubSize(cand, 48) };
    try writeStub(
        &bytes,
        cand,
        0x2080,
        48,
        stub,
    );
    try std.testing.expectEqual(@as(u32, 19), std.mem.readInt(u32, bytes[cand.general_heap.?.alloc_imm_offset..][0..4], .little));
    try std.testing.expectEqual(@as(u32, 49), std.mem.readInt(u32, bytes[stub.offset + 1 ..][0..4], .little));
    try std.testing.expectEqual(@as(u32, 48), std.mem.readInt(u32, bytes[cand.general_heap.?.capacity_operand..][0..4], .little));
    try std.testing.expectEqual(@as(u32, 48), std.mem.readInt(u32, bytes[cand.general_heap.?.length_operand..][0..4], .little));
    const jump_to_stub = try decoder.decode(bytes[cand.general_heap.?.alloc_call_offset..][0..JUMP_SIZE], cand.general_heap.?.alloc_call_address);
    try std.testing.expectEqual(stub.address, jump_to_stub.branch_target.?);
}

test "elf_allocated_copy: collectSplitSso accepts indirect call consumers as general_sso" {
    const elf_fixture = @import("elf_fixture.zig");
    const allocator = std.testing.allocator;
    var bytes: [2048]u8 = @splat(0);
    try elf_fixture.buildReferenceImage(&bytes, 0);
    @memset(bytes[544..1056], x86.NOP_OPCODE);
    const sh_off = @sizeOf(std.elf.Elf64.Ehdr) + 3 * @sizeOf(std.elf.Elf64.Shdr);
    var sh = try executable_layout.read(std.elf.Elf64.Shdr, &bytes, sh_off);
    sh.size = 512;
    executable_layout.writeFixture(std.elf.Elf64.Shdr, &bytes, sh_off, sh);

    // movabs rax, " Militar" (10) + mov byte [rsp+0x28], 'y' (5) + mov rdi, rbp (3) +
    // mov [rsp+0x20], rax (5) + mov qword [rsp+0x18], 9 (9) + mov byte [rsp+0x29], 0 (5) + call rdx (2)
    const fn_code =
        "\x48\x8d\x4c\x24\x20" ++ // lea rcx, [rsp+0x20]
        "\x48\x89\x4c\x24\x10" ++ // mov [rsp+0x10], rcx
        "\x48\xb8" ++ " Militar" ++
        "\xc6\x44\x24\x28y" ++
        "\x48\x89\xef" ++
        "\x48\x89\x44\x24\x20" ++
        "\x48\xc7\x44\x24\x18\x09\x00\x00\x00" ++
        "\xc6\x44\x24\x29\x00" ++
        "\xff\xd2";
    @memcpy(bytes[544..][0..fn_code.len], fn_code);

    const csv = @import("../../dictionary/load_csv_dictionary.zig");
    var dict = try csv.loadFromBytes(allocator, " Military,Voennye", .context_free);
    defer dict.deinit();
    const text_sec = (try elf.namedCodeSection(&bytes, ".text")).?;
    var starts = try instructionStarts(allocator, bytes[text_sec.offset..][0..text_sec.size], text_sec.address);
    defer starts.deinit(allocator);
    var recovered: std.ArrayList(assembled.Match) = .empty;
    defer recovered.deinit(allocator);
    var candidates: std.ArrayList(Candidate) = .empty;
    defer candidates.deinit(allocator);
    var cfg_cache: function_cfg.CfgCache = .empty;
    defer cfg_cache.deinit(allocator);

    try collectSplitSso(
        &bytes,
        text_sec,
        starts,
        &dict,
        false,
        &.{},
        false,
        null,
        null,
        &cfg_cache,
        &recovered,
        &candidates,
        allocator,
    );
    try std.testing.expectEqual(@as(usize, 1), candidates.items.len);
    try std.testing.expect(candidates.items[0].general_sso);
    try std.testing.expectEqualStrings(" Military", candidates.items[0].original);

    // Indirect call through r11 must be rejected because writeGeneralSso clobbers r11.
    var r11_code = (fn_code[0 .. fn_code.len - 2] ++ "\x41\xff\xd3").*;
    @memcpy(bytes[544..][0..r11_code.len], &r11_code);
    starts.deinit(allocator);
    starts = try instructionStarts(allocator, bytes[text_sec.offset..][0..text_sec.size], text_sec.address);
    candidates.clearRetainingCapacity();
    try collectSplitSso(
        &bytes,
        text_sec,
        starts,
        &dict,
        false,
        &.{},
        false,
        null,
        null,
        &cfg_cache,
        &recovered,
        &candidates,
        allocator,
    );
    try std.testing.expectEqual(@as(usize, 0), candidates.items.len);

    // A live inline-buffer alias (rcx still holding &[rsp+0x20] at call) must disallow heap promotion.
    try std.testing.expect(!noLiveInlineBufferAliases(
        &r11_code,
        text_sec.address,
        false,
        0x10,
        0,
    ));
    const overwritten_rcx =
        "\x48\x8d\x4c\x24\x20" ++ // lea rcx, [rsp+0x20]
        "\x48\x89\x4c\x24\x10" ++ // mov [rsp+0x10], rcx
        "\x31\xc9"; // xor ecx, ecx
    try std.testing.expect(noLiveInlineBufferAliases(
        overwritten_rcx,
        text_sec.address,
        false,
        0x10,
        0,
    ));

    // A memory read through an inline-buffer alias before it is overwritten must disallow promotion.
    const read_before_overwrite =
        "\x48\x8d\x4c\x24\x20" ++ // lea rcx, [rsp+0x20]
        "\x8b\x11" ++ // mov edx, [rcx]
        "\x31\xc9"; // xor ecx, ecx
    try std.testing.expect(!noLiveInlineBufferAliases(
        read_before_overwrite,
        text_sec.address,
        false,
        0x10,
        0,
    ));

    // A direct stack/frame read overlapping the inline buffer must disallow promotion.
    const direct_buffer_read = "\x8b\x54\x24\x20"; // mov edx, [rsp+0x20]
    try std.testing.expect(!noLiveInlineBufferAliases(
        direct_buffer_read,
        text_sec.address,
        false,
        0x10,
        0,
    ));
    // A pre-window alias passed in via CFG must disallow promotion if forwarded in the tail.
    try std.testing.expect(!noLiveInlineBufferAliases(
        "\x4c\x89\xe2\x45\x31\xe4",
        text_sec.address,
        false,
        0x10,
        Gpr.r12.mask(),
    ));
}
