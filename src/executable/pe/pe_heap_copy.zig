//! Relocates verified Win64 heap strings assembled from constant fragments.

const std = @import("std");
const branches = @import("../common/branch_index.zig");
const layout = @import("../common/executable_layout.zig");
const padding = @import("../common/padding_patch.zig");
const decoder = @import("../x86/x86_decoder.zig");
const encoder = @import("../x86/x86_encoder.zig");
const registers = @import("../x86/x86_registers.zig");
const Gpr = registers.Gpr;
const Xmm = registers.Xmm;
const Dictionary = @import("../../dictionary/Dictionary.zig");
const x86 = @import("../x86/x86_constants.zig");
const pe = @import("pe.zig");
const inline_copy = @import("pe_inline_copy.zig");

const CALL_SIZE = 5;
const WRITE_LENGTH_SIZE = x86.MOV_QWORD_RBP_DISP32_IMM32_PREFIX.len + 2 * @sizeOf(u32);
const MAX_LENGTH = 512;
const COPY_TAIL =
    "\x45\x8a\x5c\x0a\xff" ++ // mov r11b, BYTE PTR [r10+rcx-1]
    "\x44\x88\x5c\x08\xff" ++ // mov BYTE PTR [rax+rcx-1], r11b
    "\xe2\xf4" ++ // loop rel8 -12
    encoder.movRmToReg(.rcx, .rax); // mov rcx, rax
const JMP_REL32_SIZE = x86.NEAR_JUMP_SIZE;
const STUB_SIZE = x86.RIP_LEA_SIZE + x86.MOV_ECX_IMM32_PREFIX.len + @sizeOf(u32) +
    COPY_TAIL.len + JMP_REL32_SIZE;

const LoadShape = struct {
    opcode_prefix: []const u8,
    byte_width: usize,
    vector_register: ?Xmm = null,
    scalar_register: Gpr = .rax,
};

const loads = [_]LoadShape{
    .{ .opcode_prefix = encoder.movXmmRipPrefix(.xmm0, false), .byte_width = 16, .vector_register = .xmm0 },
    .{ .opcode_prefix = encoder.movXmmRipPrefix(.xmm1, false), .byte_width = 16, .vector_register = .xmm1 },
    .{ .opcode_prefix = "\x0f\x28\x05", .byte_width = 16, .vector_register = .xmm0 },
    .{ .opcode_prefix = "\x0f\x28\x0d", .byte_width = 16, .vector_register = .xmm1 },
    .{ .opcode_prefix = x86.MOV_ECX_RIP_PREFIX, .byte_width = 4, .scalar_register = .rcx },
    .{ .opcode_prefix = encoder.movzxRipPrefix(.rcx, 2), .byte_width = 2, .scalar_register = .rcx },
    .{ .opcode_prefix = encoder.movXmmRipPrefix(.xmm0, true), .byte_width = 16, .vector_register = .xmm0 },
    .{ .opcode_prefix = encoder.movXmmRipPrefix(.xmm1, true), .byte_width = 16, .vector_register = .xmm1 },
    .{ .opcode_prefix = x86.MOVSD_XMM0_RIP_PREFIX, .byte_width = 8, .vector_register = .xmm0 },
    .{ .opcode_prefix = x86.MOV_EAX_RIP_PREFIX, .byte_width = 4 },
    .{ .opcode_prefix = encoder.movzxRipPrefix(.rax, 2), .byte_width = 2 },
    .{ .opcode_prefix = encoder.movzxRipPrefix(.rax, 1), .byte_width = 1 },
    .{ .opcode_prefix = encoder.movzxRipPrefix(.rcx, 1), .byte_width = 1, .scalar_register = .rcx },
    .{ .opcode_prefix = x86.MOV_EDX_RIP_PREFIX, .byte_width = 4, .scalar_register = .rdx },
    .{ .opcode_prefix = encoder.movzxRipPrefix(.rdx, 2), .byte_width = 2, .scalar_register = .rdx },
    .{ .opcode_prefix = encoder.movzxRipPrefix(.rdx, 1), .byte_width = 1, .scalar_register = .rdx },
};

/// Recognized PE heap-allocated `std::string` construction candidate.
pub const Candidate = struct {
    block: u64,
    address: u64,
    span: usize,
    file_offset: usize,
    allocation: ?usize,
    size: usize,
    capacity: usize,
    original_capacity: u32,
    original: []const u8,
    render_slot: ?i32 = null,
    packed_fields: bool = false,
    can_grow: bool = true,
    inline_render: ?InlineRender = null,
    inline_copy: bool = false,
    blocked: bool = false,
};

const InlineRender = struct {
    address: u64,
    file_offset: usize,
    span: usize,
    can_grow: bool,
};

const Consumer = enum { append_string, render_packed, render_immediate };

const Object = struct {
    pointer_base: u8,
    slot: i64,
    length: u32,
    capacity: u32,
    size_operand: usize,
    capacity_operand: usize,
    copy: usize,
    fields: usize = 0,
    consumer: Consumer,
    pointer_stored_after: bool = false,
};

/// Verifies that the allocator request and MSVC string fields describe the same heap buffer.
fn readObject(
    executable: []const u8,
    code: []const u8,
    address: u64,
    strings: layout.Section,
    allocation: u32,
    call_offset: usize,
) !?Object {
    const saved = call_offset + CALL_SIZE;
    if (code.len <= saved) return null;
    const consumer: Consumer = if (std.mem.startsWith(u8, code[saved..], encoder.movRmToReg(.rdx, .rax)))
        .render_packed
    else if (std.mem.startsWith(u8, code[saved..], encoder.movRmToReg(.rcx, .rax)))
        .append_string
    else
        .render_immediate;
    const pointer_offset = saved + switch (consumer) {
        .render_packed => encoder.movRmToReg(.rdx, .rax).len,
        .append_string => encoder.movRmToReg(.rcx, .rax).len,
        .render_immediate => 0,
    };
    if (pointer_offset >= code.len) return null;
    if (allocation < 32 or allocation > MAX_LENGTH or allocation % 16 != 0) return null;
    const call = decoder.decode(code[call_offset..], address + call_offset) catch return null;
    if (call.flow != .call or call.length != CALL_SIZE or
        !try pe.isHeapStringAllocator(executable, call.branch_target orelse return null)) return null;

    const pointer = decoder.decode(code[pointer_offset..], address + pointer_offset) catch return null;
    const immediate_ptr = (pointer.effects.memory_base == Gpr.rbp.slot() or
        pointer.effects.memory_base == Gpr.rsp.slot()) and
        pointer.effects.memory_width == 8 and
        pointer.effects.source_register == Gpr.rax.slot();
    if (!immediate_ptr and consumer != .render_immediate) return null;
    var pointer_base: u8 = if (immediate_ptr) pointer.effects.memory_base else Gpr.rbp.slot();
    var slot: i64 = if (immediate_ptr) pointer.effects.displacement else 0;
    var cursor = pointer_offset + if (immediate_ptr) pointer.length else @as(usize, 0);
    if (consumer == .render_packed and pointer_base == Gpr.rbp.slot() and
        std.mem.startsWith(u8, code[cursor..], x86.MOVDQA_XMM0_RIP_PREFIX))
    {
        return readRenderObject(
            executable,
            code[cursor..],
            address + cursor,
            strings,
            .{
                .pointer_base = pointer_base,
                .slot = slot,
                .length = 0,
                .capacity = allocation - 1,
                .size_operand = 0,
                .capacity_operand = 0,
                .copy = cursor,
                .fields = cursor,
                .consumer = consumer,
            },
        );
    }
    const fields = cursor;
    if (immediate_ptr and pointer_base == Gpr.rbp.slot() and
        std.mem.startsWith(u8, code[cursor..], x86.MOVDQA_XMM0_RIP_PREFIX))
    {
        return readRenderObject(
            executable,
            code[cursor..],
            address + cursor,
            strings,
            .{
                .pointer_base = pointer_base,
                .slot = slot,
                .length = 0,
                .capacity = allocation - 1,
                .size_operand = 0,
                .capacity_operand = 0,
                .copy = cursor,
                .fields = cursor,
                .consumer = consumer,
            },
        );
    }
    var length: u32 = 0;
    var size_operand: usize = 0;
    var capacity_operand: usize = 0;
    var field_base: ?u8 = null;
    var size_displacement: i64 = 0;
    var capacity_displacement: i64 = 0;
    for (0..2) |_| {
        if (cursor >= code.len) return null;
        const store = decoder.decode(code[cursor..], address + cursor) catch return null;
        const immediate = store.immediates[0] orelse return null;
        const base = store.effects.memory_base;
        if (!store.effects.immediate_source or immediate.bit_size != 32 or
            (store.effects.memory_width != 8 and store.effects.memory_width != 4) or
            (base != Gpr.rbp.slot() and base != Gpr.rsp.slot())) return null;
        if (field_base) |expected| {
            if (base != expected) return null;
        } else {
            field_base = base;
        }
        if (immediate_ptr and base == pointer_base) {
            if (store.effects.displacement == slot + 16 and size_operand == 0 and
                immediate.value >= 16 and immediate.value < allocation)
            {
                length = @intCast(immediate.value);
                size_operand = cursor + immediate.byte_offset;
            } else if (store.effects.displacement == slot + 24 and capacity_operand == 0 and
                store.effects.memory_width == 8 and immediate.value == allocation - 1)
            {
                capacity_operand = cursor + immediate.byte_offset;
            } else return null;
        } else {
            if (size_operand == 0 and immediate.value >= 16 and immediate.value < allocation) {
                length = @intCast(immediate.value);
                size_operand = cursor + immediate.byte_offset;
                size_displacement = store.effects.displacement;
            } else if (capacity_operand == 0 and store.effects.memory_width == 8 and
                immediate.value == allocation - 1)
            {
                capacity_operand = cursor + immediate.byte_offset;
                capacity_displacement = store.effects.displacement;
            } else return null;
        }
        cursor += store.length;
    }
    if (size_operand == 0 or capacity_operand == 0) return null;
    if (!immediate_ptr) {
        if ((field_base.? != Gpr.rbp.slot() and field_base.? != Gpr.rsp.slot()) or
            capacity_displacement != size_displacement + 8) return null;
        pointer_base = field_base.?;
        slot = size_displacement - 16;
    } else if (field_base.? != pointer_base) {
        const frame_offset = (try pe.framePointerOffset(executable, address)) orelse return null;
        const pointer_rsp = if (pointer_base == Gpr.rsp.slot()) slot else slot + frame_offset;
        const size_rsp = if (field_base.? == Gpr.rsp.slot()) size_displacement else size_displacement + frame_offset;
        const capacity_rsp = if (field_base.? == Gpr.rsp.slot())
            capacity_displacement
        else
            capacity_displacement + frame_offset;
        if (size_rsp != pointer_rsp + 16 or capacity_rsp != pointer_rsp + 24) return null;
    }
    return .{
        .pointer_base = pointer_base,
        .slot = slot,
        .length = length,
        .capacity = allocation - 1,
        .size_operand = size_operand,
        .capacity_operand = capacity_operand,
        .copy = cursor,
        .fields = fields,
        .consumer = consumer,
        .pointer_stored_after = !immediate_ptr,
    };
}

/// Reads the original packed length and capacity, leaving the shared constant intact.
fn readRenderObject(
    executable: []const u8,
    code: []const u8,
    address: u64,
    strings: layout.Section,
    fields: Object,
) ?Object {
    if (!std.mem.startsWith(u8, code, x86.MOVDQA_XMM0_RIP_PREFIX)) return null;
    const load = decoder.decode(code, address) catch return null;
    const target = load.rip_relative_address orelse return null;
    if (target < strings.address or target - strings.address > strings.size or
        strings.size - (target - strings.address) < 16) return null;
    const source = strings.offset + @as(usize, @intCast(target - strings.address));
    const length = std.mem.readInt(u64, executable[source..][0..8], .little);
    const capacity = std.mem.readInt(u64, executable[source + 8 ..][0..8], .little);
    if (capacity != fields.capacity or length < 16 or length > capacity) return null;
    const tail = code[load.length..];
    if (!std.mem.startsWith(u8, tail, x86.MOVDQU_STORE_PREFIX)) return null;
    const store = decoder.decode(tail, address + load.length) catch return null;
    if (store.effects.memory_base != fields.pointer_base or store.effects.memory_width != 16 or
        store.effects.displacement != fields.slot + 16 or store.vector.store_register != Xmm.xmm0.slot()) return null;
    var result = fields;
    result.copy += load.length + store.length;
    result.length = @intCast(length);
    return result;
}

/// Confirms the next call appends to the same local string object.
fn reachesAppend(executable: []const u8, code: []const u8, address: u64, slot: i64) !bool {
    const object = pe.R8D_LOAD_SIZE + x86.RIP_LEA_SIZE;
    if (code.len <= object or !std.mem.startsWith(u8, code, pe.R8D_LOAD_PREFIX) or
        !std.mem.startsWith(u8, code[pe.R8D_LOAD_SIZE..], encoder.leaRipPrefix(.rdx))) return false;
    const lea = decoder.decode(code[object..], address + object) catch return false;
    if (!std.mem.startsWith(u8, code[object..], x86.LEA_QWORD_PREFIX) or
        lea.effects.registers_written != Gpr.rcx.mask() or lea.effects.registers_read != Gpr.rbp.mask()) return false;
    const modrm = code[object + 2];
    const displacement: i64 = switch (modrm) {
        0x4d => @as(i8, @bitCast(code[object + 3])),
        0x8d => if (lea.length == 7) std.mem.readInt(i32, code[object + 3 ..][0..4], .little) else return false,
        else => return false,
    };
    if (displacement != slot) return false;
    const call = decoder.decode(code[object + lea.length ..], address + object + lea.length) catch return false;
    if (call.flow != .call) return false;
    return padding.isPeLengthConsumer((try pe.codeAt(executable, call.branch_target orelse
        return false)) orelse return false);
}

/// Verifies an inlined MSVC std::string capacity-based deallocation after a consumer call.
fn verifiesInlineTidy(code: []const u8, address: u64, pointer_base: u8, slot: i64) bool {
    var cursor: usize = 0;
    const cap_load = decoder.decode(code[cursor..], address + cursor) catch return false;
    const cap_mem = cap_load.effects.source_memory orelse return false;
    if (cap_load.flow != .next or
        cap_mem.base != pointer_base or
        cap_mem.width != 8 or
        cap_mem.displacement != slot + 24 or
        cap_load.effects.destination_register != Gpr.rdx.slot()) return false;
    cursor += cap_load.length;
    if (cursor >= code.len) return false;

    const cmp_cap = decoder.decode(code[cursor..], address + cursor) catch return false;
    const cmp_imm = cmp_cap.immediates[0] orelse return false;
    if (cmp_cap.flow != .next or
        cmp_cap.effects.registers_read & Gpr.rdx.mask() == 0 or
        cmp_imm.value != 15) return false;
    cursor += cmp_cap.length;
    if (cursor >= code.len) return false;

    const skip = decoder.decode(code[cursor..], address + cursor) catch return false;
    const done = skip.branch_target orelse return false;
    if (skip.flow != .conditional or done <= address + cursor) return false;
    cursor += skip.length;

    var saw_ptr_load = false;
    var saw_size_update = false;
    var saw_lt_0x1000 = false;
    for (0..8) |_| {
        if (cursor >= code.len or address + cursor >= done) return false;
        const step = decoder.decode(code[cursor..], address + cursor) catch return false;
        if (step.flow == .call) return saw_ptr_load and saw_size_update;
        if (step.flow == .conditional) {
            const target = step.branch_target orelse return false;
            if (saw_lt_0x1000 and code[cursor] == 0x72 and target > address + cursor and target < done) {
                cursor = @intCast(target - address);
                saw_lt_0x1000 = false;
                continue;
            }
            return false;
        }
        saw_lt_0x1000 = step.length == 7 and
            std.mem.startsWith(u8, code[cursor..], "\x48\x81\xfa\x00\x10\x00\x00");
        if (step.effects.registers_written & Gpr.rdx.mask() != 0) {
            if (step.effects.registers_read & Gpr.rdx.mask() == 0) return false;
            saw_size_update = true;
        }
        if (step.flow == .next and !saw_ptr_load and step.effects.destination_register == Gpr.rcx.slot()) {
            if (step.effects.source_memory) |ptr_mem| {
                if (ptr_mem.base == pointer_base and
                    ptr_mem.width == 8 and
                    ptr_mem.displacement == slot)
                {
                    saw_ptr_load = true;
                }
            }
        } else if (saw_ptr_load and step.effects.registers_written & Gpr.rcx.mask() != 0) {
            return false;
        }
        cursor += step.length;
    }
    return false;
}

/// Returns whether `code` is `xor r32, r32` or `mov r32, 0` zeroing `reg_slot`.
fn isZeroingRegInstruction(code: []const u8, reg_slot: u8) ?usize {
    if (reg_slot == 0) return null;
    const enc = reg_slot - 1;
    const low = enc & 7;
    if (enc >= 8) {
        if (code.len >= 3 and code[0] == 0x45 and (code[1] == 0x31 or code[1] == 0x33) and
            code[2] == (@as(u8, 0xc0) | (low << 3) | low))
        {
            return 3;
        }
        if (code.len >= 6 and code[0] == 0x41 and code[1] == (@as(u8, 0xb8) + low) and
            std.mem.readInt(u32, code[2..6], .little) == 0)
        {
            return 6;
        }
        return null;
    }
    const cursor: usize = if (code.len >= 2 and code[0] == 0x40) 1 else 0;
    if (code.len >= cursor + 2 and (code[cursor] == 0x31 or code[cursor] == 0x33) and
        code[cursor + 1] == (@as(u8, 0xc0) | (low << 3) | low))
    {
        return cursor + 2;
    }
    if (code.len >= cursor + 5 and code[cursor] == (@as(u8, 0xb8) + low) and
        std.mem.readInt(u32, code[cursor + 1 ..][0..4], .little) == 0)
    {
        return cursor + 5;
    }
    return null;
}

/// Verifies `reg_slot` is zeroed at a decoded function instruction boundary before `copy_offset`.
fn isZeroedRegisterBefore(
    allocator: std.mem.Allocator,
    index: *branches.BranchIndex,
    executable: []const u8,
    text_offset: usize,
    copy_offset: usize,
    copy_address: u64,
    reg_slot: u8,
) !bool {
    if (reg_slot == 0) return false;
    const reg_mask = registers.registerBit(reg_slot);
    if (reg_mask & (Gpr.rax.mask() | Gpr.rcx.mask()) != 0) return false;
    const func_entry = (try pe.functionStart(executable, copy_address)) orelse return false;
    if (copy_address < func_entry) return false;
    const func_dist = std.math.cast(usize, copy_address - func_entry) orelse return false;
    if (copy_offset < text_offset + func_dist) return false;

    var cursor = copy_offset - func_dist;
    var zero_start_off: ?usize = null;
    while (cursor < copy_offset) {
        const addr = copy_address - (copy_offset - cursor);
        const step = decoder.decode(executable[cursor..copy_offset], addr) catch return false;
        const call_ok = step.flow == .call and (reg_mask & pe.CALLEE_SAVED_MASK) != 0;
        if (!call_ok and step.flow != .next) {
            zero_start_off = null;
        } else if (isZeroingRegInstruction(executable[cursor..copy_offset], reg_slot)) |len| {
            if (len == step.length) {
                zero_start_off = cursor;
            } else if (step.effects.registers_written & reg_mask != 0) {
                zero_start_off = null;
            }
        } else if (step.effects.registers_written & reg_mask != 0) {
            zero_start_off = null;
        }
        cursor += step.length;
    }
    if (cursor != copy_offset) return false;
    const zero_start = zero_start_off orelse return false;
    const zero_bypass_addr = copy_address - (copy_offset - zero_start) + 1;
    return !try index.hasOutsideEntry(allocator, executable, zero_bypass_addr, copy_address + 1);
}

/// Returns the XMM register mask if `code` is `xorps xmmN, xmmN` or `pxor xmmN, xmmN` (zeroing without reading).
fn xmmSelfZeroMask(code: []const u8) u32 {
    if (code.len >= 3 and code[0] == 0x0f and code[1] == 0x57 and (code[2] & 0xc0) == 0xc0) {
        const dst = (code[2] >> 3) & 7;
        const src = code[2] & 7;
        if (dst == src) return @as(u32, 1) << @intCast(dst);
    }
    if (code.len >= 4 and code[0] == 0x66 and code[1] == 0x0f and code[2] == 0xef and (code[3] & 0xc0) == 0xc0) {
        const dst = (code[3] >> 3) & 7;
        const src = code[3] & 7;
        if (dst == src) return @as(u32, 1) << @intCast(dst);
    }
    return 0;
}

/// Conservatively reports whether `target_address` may read any register in `pending_gprs` or `pending_xmms`.
fn calleeReadsPending(
    executable: []const u8,
    target_address: u64,
    initial_gprs: u16,
    initial_xmms: u32,
) !bool {
    const text = (try pe.namedCodeSection(executable, ".text")) orelse return true;
    if (target_address < text.address or target_address >= text.address + text.size) return true;
    const rel = std.math.cast(usize, target_address - text.address) orelse return true;
    const start_code = executable[text.offset + rel .. text.offset + text.size];
    if (initial_gprs == 0 and (initial_xmms & ~@as(u32, 0x3f)) == 0 and inline_copy.isTextConsumer(start_code)) {
        return false;
    }

    const State = struct {
        address: u64,
        gprs: u16,
        xmms: u32,
    };
    const bounds = try pe.runtimeFunctionBounds(executable, target_address);
    var worklist: [16]State = undefined;
    var work_len: usize = 1;
    worklist[0] = .{
        .address = target_address,
        .gprs = initial_gprs,
        .xmms = initial_xmms,
    };
    var steps: usize = 0;
    while (work_len > 0) {
        work_len -= 1;
        var state = worklist[work_len];
        while (true) {
            if (state.gprs == 0 and state.xmms == 0) break;
            if (steps >= 64) return true;
            steps += 1;
            if (state.address < text.address or state.address >= text.address + text.size) return true;
            if (bounds) |b| {
                if (state.address < b.begin or state.address >= b.end) return true;
            }
            const offset = std.math.cast(usize, state.address - text.address) orelse return true;
            const code = executable[text.offset + offset .. text.offset + text.size];
            const step = decoder.decode(code, state.address) catch return true;
            if (step.effects.registers_read & state.gprs != 0) return true;
            const self_zero_xmm = xmmSelfZeroMask(code);
            if ((step.vector.read & ~self_zero_xmm) & state.xmms != 0) return true;
            state.gprs &= ~step.effects.registers_fully_written;
            state.xmms &= ~(step.vector.fully_written | self_zero_xmm);
            switch (step.flow) {
                .next => state.address += step.length,
                .ret => {
                    if (state.gprs != 0 or state.xmms != 0) return true;
                    break;
                },
                .jump => {
                    state.address = step.branch_target orelse return true;
                },
                .conditional => {
                    const target = step.branch_target orelse return true;
                    if (work_len >= worklist.len) return true;
                    worklist[work_len] = .{
                        .address = target,
                        .gprs = state.gprs,
                        .xmms = state.xmms,
                    };
                    work_len += 1;
                    state.address += step.length;
                },
                .call, .stop => {
                    if (state.gprs != 0 or state.xmms != 0) return true;
                    break;
                },
            }
        }
    }
    return false;
}

/// Confirms the tail passes the local string to a widget consumer and frees it with std::string's destructor.
pub fn reachesWidgetWithCleanup(
    executable: []const u8,
    tail: []const u8,
    address: u64,
    pointer_base: u8,
    slot: i64,
    clobbered_gprs: u16,
    clobbered_xmms: u32,
    overwritten_gprs: ?*u16,
) !bool {
    var pending_gprs = clobbered_gprs;
    var pending_xmms = clobbered_xmms;
    var read_before_write_gprs: u16 = 0;
    var written_before_read_gprs: u16 = 0;
    var cursor: usize = 0;
    var arg_mask: u16 = 0;
    var saw_rcx = false;
    var widget_target: ?u64 = null;
    for (0..6) |_| {
        if (cursor >= tail.len) return false;
        const step = decoder.decode(tail[cursor..], address + cursor) catch return false;
        if (saw_rcx and step.flow == .call) {
            if (step.branch_target == null) return false;
            widget_target = step.branch_target;
            cursor += step.length;
            break;
        }
        if (step.flow != .next or step.effects.writes_memory) return false;
        if (step.effects.registers_read & pending_gprs != 0) return false;
        const self_zero_xmm = xmmSelfZeroMask(tail[cursor..]);
        if ((step.vector.read & ~self_zero_xmm) & pending_xmms != 0) return false;
        pending_gprs &= ~step.effects.registers_fully_written;
        pending_xmms &= ~(step.vector.fully_written | self_zero_xmm);
        read_before_write_gprs |= step.effects.registers_read & ~written_before_read_gprs;
        written_before_read_gprs |= step.effects.registers_fully_written & ~read_before_write_gprs;
        if (arg_mask == 0) {
            if (step.effects.base_address) |arg_base| {
                if ((step.effects.destination_register == Gpr.rdx.slot() or
                    step.effects.destination_register == Gpr.r8.slot() or
                    step.effects.destination_register == Gpr.r9.slot()) and
                    arg_base.register == pointer_base and
                    arg_base.displacement == slot)
                {
                    arg_mask = registers.registerBit(step.effects.destination_register);
                    cursor += step.length;
                    continue;
                }
            }
            if (step.effects.registers_written & Gpr.maskOf(&.{ .rdx, .rbp, .rsp }) != 0 or
                step.effects.registers_read & Gpr.maskOf(&.{ .rcx, .r10, .r11 }) != 0) return false;
            cursor += step.length;
            continue;
        }
        if (!saw_rcx and step.effects.destination_register == Gpr.rcx.slot() and
            step.effects.registers_written & arg_mask == 0 and
            step.effects.registers_read & Gpr.maskOf(&.{ .rcx, .r10, .r11 }) == 0)
        {
            saw_rcx = true;
            cursor += step.length;
            continue;
        }
        if (step.effects.registers_written & (arg_mask | Gpr.maskOf(&.{ .rbp, .rsp }) | (if (saw_rcx) Gpr.rcx.mask() else 0)) != 0 or
            step.effects.registers_read & Gpr.maskOf(&.{ .rcx, .r10, .r11 }) != 0) return false;
        cursor += step.length;
    } else return false;

    const unresolved_gprs = pending_gprs & ~Gpr.maskOf(&.{ .r10, .r11, .rax });
    if (unresolved_gprs != 0 or pending_xmms != 0) {
        const target = widget_target orelse return false;
        if (try calleeReadsPending(executable, target, unresolved_gprs, pending_xmms)) return false;
    }
    if (cursor < tail.len and tail[cursor] == x86.NOP_OPCODE) cursor += 1;
    if (cursor >= tail.len) return false;

    if (verifiesInlineTidy(tail[cursor..], address + cursor, pointer_base, slot)) {
        if (overwritten_gprs) |out| out.* = written_before_read_gprs;
        return true;
    }

    const cleanup_lea = decoder.decode(tail[cursor..], address + cursor) catch return false;
    const cleanup_base = cleanup_lea.effects.base_address orelse return false;
    if (cleanup_lea.effects.destination_register != Gpr.rcx.slot() or
        cleanup_base.register != pointer_base or
        cleanup_base.displacement != slot) return false;
    cursor += cleanup_lea.length;
    if (cursor >= tail.len) return false;

    const destructor_call = decoder.decode(tail[cursor..], address + cursor) catch return false;
    if (destructor_call.flow != .call) return false;
    if (!try inline_copy.isStringDestructor(executable, destructor_call.branch_target orelse return false)) {
        return false;
    }
    if (overwritten_gprs) |out| out.* = written_before_read_gprs;
    return true;
}

/// Resolves a single unconditional jump to an in-section join block when present.
pub fn followJoinJump(
    executable: []const u8,
    tail: []const u8,
    address: u64,
) !struct { code: []const u8, address: u64 } {
    if (tail.len == 0) return .{ .code = tail, .address = address };
    const step = decoder.decode(tail, address) catch return .{ .code = tail, .address = address };
    if (step.flow != .jump) return .{ .code = tail, .address = address };
    const target = step.branch_target orelse return .{ .code = tail, .address = address };
    const text = (try pe.namedCodeSection(executable, ".text")) orelse return .{ .code = tail, .address = address };
    if (target < text.address or target >= text.address + text.size) return .{ .code = tail, .address = address };
    const rel = std.math.cast(usize, target - text.address) orelse return .{ .code = tail, .address = address };
    return .{ .code = executable[text.offset + rel .. text.offset + text.size], .address = target };
}

/// Collects a complete chain of consecutive constant loads and writes.
fn match(
    allocator: std.mem.Allocator,
    index: *branches.BranchIndex,
    executable: []const u8,
    code: []const u8,
    address: u64,
    file_offset: usize,
    text_offset: usize,
    strings: layout.Section,
    dictionary: ?*const Dictionary,
    allocation: u32,
    call_offset: usize,
    hoisted_alloc: bool,
) !?Candidate {
    const object = (try readObject(
        executable,
        code,
        address,
        strings,
        allocation,
        call_offset,
    )) orelse return null;
    var cursor = object.copy;
    var count: usize = 0;
    var text: [MAX_LENGTH]u8 = undefined;
    var vectors: usize = 0;
    var buffer_in_rax = true;
    var clobbered_gprs: u16 = 0;
    var clobbered_xmms: u32 = 0;
    while (count < object.length) {
        if (cursor >= code.len) return null;
        var matched = false;
        inline for (loads) |shape| {
            if (!matched and std.mem.startsWith(u8, code[cursor..], shape.opcode_prefix)) {
                const load = decoder.decode(code[cursor..], address + cursor) catch return null;
                const target = load.rip_relative_address orelse return null;
                const width = shape.byte_width;
                if (target < strings.address or target - strings.address > strings.size or
                    width > strings.size - (target - strings.address) or width > object.length - count) return null;
                if (load.effects.registers_written & Gpr.rax.mask() != 0) buffer_in_rax = false;
                cursor += load.length;
                if (cursor >= code.len) return null;
                const store = decoder.decode(code[cursor..], address + cursor) catch return null;
                if (store.effects.memory_width != width or store.effects.displacement != count) return null;
                if (shape.vector_register) |register| {
                    if (store.effects.memory_base != Gpr.rax.slot() or !buffer_in_rax) return null;
                    clobbered_xmms |= register.mask();
                    if (width == 16) {
                        if (store.vector.store_register != register.slot()) return null;
                        vectors += 1;
                    } else if (!std.mem.startsWith(u8, code[cursor..], x86.MOVSD_STORE_PREFIX) or
                        code[cursor + 3] & 0x38 != 0) return null;
                } else {
                    const source_register = shape.scalar_register;
                    const base: Gpr = switch (object.consumer) {
                        .append_string => if (source_register == .rax) .rcx else return null,
                        .render_packed => if (source_register == .rcx and buffer_in_rax) .rax else .rdx,
                        .render_immediate => if (buffer_in_rax) .rax else return null,
                    };
                    if (store.effects.memory_base != base.slot() or
                        store.effects.source_register != source_register.slot()) return null;
                    if (source_register != .rax or !buffer_in_rax) {
                        clobbered_gprs |= source_register.mask();
                    }
                }
                const source: usize = strings.offset + @as(usize, @intCast(target - strings.address));
                @memcpy(text[count..][0..width], executable[source..][0..width]);
                count += width;
                cursor += store.length;
                matched = true;
            }
        }
        if (!matched) return null;
    }
    if (vectors < 1 or cursor >= code.len) return null;
    const zero = decoder.decode(code[cursor..], address + cursor) catch return null;
    if (zero.effects.memory_width != 1 or zero.effects.displacement != count) return null;
    cursor += zero.length;
    const copy_end = cursor;
    if (object.pointer_stored_after) {
        if (cursor >= code.len) return null;
        const ptr_store = decoder.decode(code[cursor..], address + cursor) catch return null;
        if (ptr_store.flow != .next or
            ptr_store.effects.memory_base != object.pointer_base or
            ptr_store.effects.displacement != object.slot or
            ptr_store.effects.memory_width != 8 or
            ptr_store.effects.source_register != Gpr.rax.slot()) return null;
        cursor += ptr_store.length;
    }
    var widget_cleanup = false;
    var render_consumer = false;
    if (object.consumer != .append_string) {
        const base = if (object.consumer == .render_packed) Gpr.rdx else Gpr.rax;
        if (zero.effects.memory_base != base.slot()) return null;
        const imm_zero = zero.effects.immediate_source and
            zero.immediates[0] != null and
            zero.immediates[0].?.value == 0;
        const reg_zero = !zero.effects.immediate_source and
            try isZeroedRegisterBefore(
                allocator,
                index,
                executable,
                text_offset,
                file_offset + object.copy,
                address + object.copy,
                zero.effects.source_register,
            );
        if (!imm_zero and !reg_zero) return null;
        if (object.pointer_base == Gpr.rbp.slot() and
            try inline_copy.verifyConsumer(executable, code[cursor..], address + cursor, object.slot))
        {
            render_consumer = true;
        } else if (blk: {
            const joined = try followJoinJump(executable, code[cursor..], address + cursor);
            break :blk try reachesWidgetWithCleanup(
                executable,
                joined.code,
                joined.address,
                object.pointer_base,
                object.slot,
                clobbered_gprs,
                clobbered_xmms,
                null,
            );
        }) {
            widget_cleanup = true;
        } else if (object.consumer == .render_immediate and
            object.pointer_base == Gpr.rbp.slot() and
            try reachesAppend(executable, code[cursor..], address + cursor, object.slot))
        {
            // Explicit-length append after an inline copy without mov rcx, rax.
        } else {
            return null;
        }
    } else {
        if (zero.effects.memory_base != Gpr.rcx.slot()) return null;
        if (zero.effects.source_register == Gpr.r13.slot()) {
            if (object.pointer_base != Gpr.rbp.slot() or
                !try reachesAppend(executable, code[cursor..], address + cursor, object.slot)) return null;
        } else if (zero.effects.immediate_source and
            zero.immediates[0] != null and
            zero.immediates[0].?.value == 0)
        {
            if (!try reachesWidgetWithCleanup(
                executable,
                code[cursor..],
                address + cursor,
                object.pointer_base,
                object.slot,
                clobbered_gprs,
                clobbered_xmms,
                null,
            )) return null;
            widget_cleanup = true;
        } else {
            return null;
        }
    }
    const packed_fields = object.size_operand == 0;
    if (packed_fields and object.pointer_base != Gpr.rbp.slot()) return null;
    const entry = if (dictionary) |keys|
        keys.entries.getEntry(.{ .original_string = text[0..count] }) orelse return null
    else
        null;
    const can_grow = if (hoisted_alloc)
        false
    else if (render_consumer)
        try inline_copy.verifiesHeapCleanup(executable, code[cursor..], address + cursor, object.slot)
    else
        widget_cleanup;
    const inline_render: ?InlineRender = if (render_consumer and
        !object.pointer_stored_after and
        cursor - object.fields >= 2 * WRITE_LENGTH_SIZE + STUB_SIZE - JMP_REL32_SIZE)
        .{
            .address = address + object.fields,
            .file_offset = file_offset + object.fields,
            .span = cursor - object.fields,
            .can_grow = can_grow,
        }
    else
        null;
    const min_inline_copy = STUB_SIZE - JMP_REL32_SIZE +
        (if (packed_fields) 2 * WRITE_LENGTH_SIZE else @as(usize, 0));
    return .{
        .block = address,
        .address = address + object.copy,
        .span = copy_end - object.copy,
        .file_offset = file_offset + object.copy,
        .allocation = if (hoisted_alloc) null else file_offset + x86.MOV_ECX_IMM32_PREFIX.len,
        .size = file_offset + object.size_operand,
        .capacity = file_offset + object.capacity_operand,
        .original_capacity = object.capacity,
        .render_slot = if (render_consumer or packed_fields)
            std.math.cast(i32, object.slot + 16) orelse return null
        else
            null,
        .packed_fields = packed_fields,
        .can_grow = can_grow,
        .original = if (entry) |item| item.key_ptr.original_string else try allocator.dupe(u8, text[0..count]),
        .inline_render = inline_render,
        .inline_copy = widget_cleanup and
            copy_end - object.copy >= min_inline_copy,
    };
}

/// Finds and guards complete heap string initializers.
/// Supply an arena allocator when scanning without a dictionary to own the reconstructed text.
pub fn find(
    allocator: std.mem.Allocator,
    index: *branches.BranchIndex,
    executable: []const u8,
    strings: layout.Section,
    dictionary: ?*const Dictionary,
) ![]Candidate {
    const text = (try pe.namedCodeSection(executable, ".text")) orelse return allocator.alloc(Candidate, 0);
    const code = executable[text.offset..][0..text.size];
    var candidates: std.ArrayList(Candidate) = .empty;
    errdefer candidates.deinit(allocator);
    var cursor: usize = 0;
    while (std.mem.indexOfPos(u8, code, cursor, x86.MOV_ECX_IMM32_PREFIX)) |start| {
        cursor = start + x86.MOV_ECX_IMM32_PREFIX.len;
        const imm_end = start + x86.MOV_ECX_IMM32_PREFIX.len + @sizeOf(u32);
        if (imm_end >= code.len) continue;
        const allocation = std.mem.readInt(u32, code[start + x86.MOV_ECX_IMM32_PREFIX.len ..][0..4], .little);
        if (allocation < 32 or allocation > MAX_LENGTH or allocation % 16 != 0) continue;
        const call_offset = x86.MOV_ECX_IMM32_PREFIX.len + @sizeOf(u32);
        if (try match(
            allocator,
            index,
            executable,
            code[start..],
            text.address + start,
            text.offset + start,
            text.offset,
            strings,
            dictionary,
            allocation,
            call_offset,
            false,
        )) |candidate| {
            try candidates.append(allocator, candidate);
            cursor = start + (candidate.address - candidate.block) + candidate.span;
            continue;
        }
        // Check hoisted `mov ecx, allocation` followed by up to 6 instructions before `call alloc`.
        var scan_pos = imm_end;
        var matched_fallthrough = false;
        var cond_target: ?usize = null;
        for (0..6) |_| {
            if (scan_pos >= code.len) break;
            const step = decoder.decode(code[scan_pos..], text.address + scan_pos) catch break;
            if (step.flow == .call) {
                if (try match(
                    allocator,
                    index,
                    executable,
                    code[scan_pos..],
                    text.address + scan_pos,
                    text.offset + scan_pos,
                    text.offset,
                    strings,
                    dictionary,
                    allocation,
                    0,
                    true,
                )) |candidate| {
                    try candidates.append(allocator, candidate);
                    matched_fallthrough = true;
                }
                break;
            }
            if (step.effects.registers_written & Gpr.rcx.mask() != 0) break;
            if (step.flow == .conditional) {
                if (cond_target != null) break;
                if (step.branch_target) |target| {
                    if (target >= text.address and target < text.address + text.size) {
                        cond_target = @intCast(target - text.address);
                    }
                }
            } else if (step.flow != .next) {
                break;
            }
            scan_pos += step.length;
        }
        if (cond_target) |arm_start| {
            if (!(matched_fallthrough and scan_pos == arm_start)) {
                if (try match(
                    allocator,
                    index,
                    executable,
                    code[arm_start..],
                    text.address + arm_start,
                    text.offset + arm_start,
                    text.offset,
                    strings,
                    dictionary,
                    allocation,
                    0,
                    true,
                )) |candidate| {
                    try candidates.append(allocator, candidate);
                }
            }
        }
    }
    if (candidates.items.len != 0)
        try index.markInlineBranchEntries(allocator, executable, Candidate, candidates.items);
    return candidates.toOwnedSlice(allocator);
}

/// Returns the copy stub size, including the length/capacity stores when needed.
pub fn stubSize(candidate: Candidate) usize {
    const field_writes: usize = if (candidate.packed_fields)
        2
    else if (candidate.render_slot != null)
        1
    else
        0;
    return STUB_SIZE + field_writes * WRITE_LENGTH_SIZE;
}

/// Reports whether the replacement can reuse the original frame and cleanup.
pub fn canWriteInline(candidate: Candidate, length: usize) bool {
    if (candidate.inline_copy) return length <= 4079 and (candidate.can_grow or length <= candidate.original_capacity);
    const render = candidate.inline_render orelse return false;
    return length <= candidate.original_capacity or (render.can_grow and length <= 4079);
}

/// Emits a bounded copy in the original render assembly, without detouring from its unwind frame.
pub fn writeInline(bytes: []u8, candidate: Candidate, target: u64, length: u32) !void {
    if (!canWriteInline(candidate, length)) return error.InvalidStringReference;
    if (candidate.inline_copy) {
        const capacity = @max(length | 15, candidate.original_capacity);
        const code = bytes[candidate.file_offset..][0..candidate.span];
        @memset(code, x86.NOP_OPCODE);
        if (candidate.packed_fields) {
            const slot = candidate.render_slot.?;
            const copy_address = candidate.address + 2 * WRITE_LENGTH_SIZE;
            const displacement = encoder.ripLeaDisplacement(copy_address, target) orelse
                return error.InvalidStringReference;
            writeRenderField(code, slot, length);
            writeRenderField(code[WRITE_LENGTH_SIZE..], slot + 8, capacity);
            _ = writeCopy(code[2 * WRITE_LENGTH_SIZE ..], displacement, length);
        } else {
            const displacement = encoder.ripLeaDisplacement(candidate.address, target) orelse
                return error.InvalidStringReference;
            _ = writeCopy(code, displacement, length);
            std.mem.writeInt(u32, bytes[candidate.size..][0..4], length, .little);
            std.mem.writeInt(u32, bytes[candidate.capacity..][0..4], capacity, .little);
        }
        if (candidate.allocation) |alloc_off| {
            std.mem.writeInt(u32, bytes[alloc_off..][0..4], capacity + 1, .little);
        }
        return;
    }
    const render = candidate.inline_render.?;
    const slot = candidate.render_slot.?;
    const capacity = @max(length | 15, candidate.original_capacity);
    const copy_address = render.address + 2 * WRITE_LENGTH_SIZE;
    const displacement = encoder.ripLeaDisplacement(copy_address, target) orelse return error.InvalidStringReference;
    const code = bytes[render.file_offset..][0..render.span];
    @memset(code, x86.NOP_OPCODE);
    writeRenderField(code, slot, length);
    writeRenderField(code[WRITE_LENGTH_SIZE..], slot + 8, capacity);
    _ = writeCopy(code[2 * WRITE_LENGTH_SIZE ..], displacement, length);
    if (candidate.allocation) |alloc_off| {
        std.mem.writeInt(u32, bytes[alloc_off..][0..4], capacity + 1, .little);
    }
}

/// Writes one MSVC string field relative to the original frame pointer.
fn writeRenderField(code: []u8, slot: i32, value: u32) void {
    const field = code[0..WRITE_LENGTH_SIZE];
    @memcpy(field[0..x86.MOV_QWORD_RBP_DISP32_IMM32_PREFIX.len], x86.MOV_QWORD_RBP_DISP32_IMM32_PREFIX);
    std.mem.writeInt(i32, field[x86.MOV_QWORD_RBP_DISP32_IMM32_PREFIX.len..][0..4], slot, .little);
    std.mem.writeInt(u32, field[WRITE_LENGTH_SIZE - 4 ..][0..4], value, .little);
}

/// Writes the resized heap fields and a bounded copy preserving Win64 nonvolatile registers.
pub fn write(
    bytes: []u8,
    candidate: Candidate,
    target: u64,
    length: u32,
    stub: layout.Section,
) !void {
    if (length > 4079 or (!candidate.can_grow and length > candidate.original_capacity) or
        (candidate.render_slot != null and (!candidate.packed_fields or !candidate.can_grow) and
            length > candidate.original_capacity))
        return error.InvalidStringReference;
    const capacity = @max(length | 15, candidate.original_capacity);
    const displacement = encoder.ripLeaDisplacement(stub.address, target) orelse return error.InvalidStringReference;
    const code = bytes[stub.offset..][0..stub.size];
    var jump = writeCopy(code, displacement, length);
    if (candidate.render_slot) |slot| {
        writeRenderField(code[jump..], slot, length);
        jump += WRITE_LENGTH_SIZE;
        if (candidate.packed_fields) {
            writeRenderField(code[jump..], slot + 8, capacity);
            jump += WRITE_LENGTH_SIZE;
        }
    }
    try encoder.writeNearJump(code[jump..][0..JMP_REL32_SIZE], stub.address + jump, candidate.address + candidate.span);

    const original = bytes[candidate.file_offset..][0..candidate.span];
    try encoder.writeNearJump(original[0..JMP_REL32_SIZE], candidate.address, stub.address);
    @memset(original[JMP_REL32_SIZE..], x86.NOP_OPCODE);
    if (candidate.packed_fields) {
        if (candidate.allocation) |alloc_off| {
            std.mem.writeInt(u32, bytes[alloc_off..][0..4], capacity + 1, .little);
        }
    } else if (candidate.render_slot == null) {
        if (candidate.allocation) |alloc_off| {
            std.mem.writeInt(u32, bytes[alloc_off..][0..4], capacity + 1, .little);
        }
        std.mem.writeInt(u32, bytes[candidate.size..][0..4], length, .little);
        std.mem.writeInt(u32, bytes[candidate.capacity..][0..4], capacity, .little);
    }
}

/// Emits the same stack-neutral copy for in-place and out-of-line render patches.
fn writeCopy(code: []u8, displacement: i32, length: u32) usize {
    const lea = encoder.ripLea(.r10, displacement);
    @memcpy(code[0..lea.len], &lea);
    const count = lea.len;
    @memcpy(code[count..][0..x86.MOV_ECX_IMM32_PREFIX.len], x86.MOV_ECX_IMM32_PREFIX);
    std.mem.writeInt(u32, code[count + x86.MOV_ECX_IMM32_PREFIX.len ..][0..4], length + 1, .little);
    const copy = count + x86.MOV_ECX_IMM32_PREFIX.len + @sizeOf(u32);
    @memcpy(code[copy..][0..COPY_TAIL.len], COPY_TAIL);
    return copy + COPY_TAIL.len;
}

test "pe_heap_copy: render copy changes only the length of the heap object" {
    var bytes: [256]u8 = @splat(0);
    const candidate: Candidate = .{
        .block = 0x1000,
        .address = 0x1020,
        .span = 32,
        .file_offset = 32,
        .allocation = 1,
        .size = 0,
        .capacity = 0,
        .original_capacity = 47,
        .original = "Help text",
        .render_slot = -24,
    };
    const stub = layout.Section{ .address = 0x2000, .offset = 128, .size = stubSize(candidate) };
    try std.testing.expectError(error.InvalidStringReference, write(
        &bytes,
        candidate,
        0x3000,
        48,
        stub,
    ));
    try write(
        &bytes,
        candidate,
        0x3000,
        45,
        stub,
    );
    try std.testing.expectEqualSlices(u8, &@as([32]u8, @splat(0)), bytes[0..32]);
    const field_offset = stub.offset + stub.size - JMP_REL32_SIZE - WRITE_LENGTH_SIZE;
    const field = try decoder.decode(bytes[field_offset..], stub.address + field_offset - stub.offset);
    try std.testing.expectEqual(@as(i64, -24), field.effects.displacement);
    try std.testing.expectEqual(@as(u64, 45), field.immediates[0].?.value);
}

test "pe_heap_copy: resizes the allocation and copies the terminated translation" {
    var bytes: [256]u8 = @splat(0);
    const candidate: Candidate = .{
        .block = 0x1000,
        .address = 0x1020,
        .span = 32,
        .file_offset = 32,
        .allocation = 1,
        .size = 16,
        .capacity = 24,
        .original_capacity = 127,
        .original = "Help text",
    };
    const stub = layout.Section{ .address = 0x2000, .offset = 128, .size = STUB_SIZE };
    try write(
        &bytes,
        candidate,
        0x3000,
        180,
        stub,
    );
    try std.testing.expectEqual(@as(u32, 192), std.mem.readInt(u32, bytes[1..5], .little));
    try std.testing.expectEqual(@as(u32, 180), std.mem.readInt(u32, bytes[16..20], .little));
    try std.testing.expectEqual(@as(u32, 191), std.mem.readInt(u32, bytes[24..28], .little));
    const entry = try decoder.decode(bytes[candidate.file_offset..], candidate.address);
    try std.testing.expectEqual(@as(?u64, stub.address), entry.branch_target);
    const body = bytes[stub.offset..][0..stub.size];
    const lea = try decoder.decode(body, stub.address);
    try std.testing.expectEqual(@as(?u64, 0x3000), lea.rip_relative_address);
    const count_operand = x86.RIP_LEA_SIZE + x86.MOV_ECX_IMM32_PREFIX.len;
    try std.testing.expectEqual(@as(u32, 181), std.mem.readInt(u32, body[count_operand..][0..4], .little));
    const jump = try decoder.decode(body[body.len - JMP_REL32_SIZE ..], stub.address + body.len - JMP_REL32_SIZE);
    try std.testing.expectEqual(@as(?u64, candidate.address + candidate.span), jump.branch_target);
}

test "pe_heap_copy: inline rendering grows only with verified cleanup" {
    var bytes: [128]u8 = @splat(x86.NOP_OPCODE);
    var candidate: Candidate = .{
        .block = 0x1000,
        .address = 0x1030,
        .span = 64,
        .file_offset = 48,
        .allocation = 1,
        .size = 0,
        .capacity = 0,
        .original_capacity = 31,
        .original = "Heap label",
        .render_slot = -24,
        .inline_render = .{ .address = 0x1020, .file_offset = 32, .span = 64, .can_grow = false },
    };
    const original = bytes;
    try std.testing.expectError(error.InvalidStringReference, writeInline(&bytes, candidate, 0x2000, 45));
    try std.testing.expectEqual(original, bytes);
    candidate.inline_render.?.can_grow = true;
    try std.testing.expectError(error.InvalidStringReference, writeInline(&bytes, candidate, 0x100000000, 45));
    try std.testing.expectEqual(original, bytes);
    try writeInline(&bytes, candidate, 0x2000, 45);
    try std.testing.expectEqual(@as(u32, 48), std.mem.readInt(u32, bytes[1..5], .little));
    const size = try decoder.decode(bytes[32..], 0x1020);
    try std.testing.expectEqual(@as(i64, -24), size.effects.displacement);
    try std.testing.expectEqual(@as(u64, 45), size.immediates[0].?.value);
    const capacity = try decoder.decode(bytes[32 + WRITE_LENGTH_SIZE ..], 0x1020 + WRITE_LENGTH_SIZE);
    try std.testing.expectEqual(@as(i64, -16), capacity.effects.displacement);
    try std.testing.expectEqual(@as(u64, 47), capacity.immediates[0].?.value);
    const lea = try decoder.decode(bytes[32 + 2 * WRITE_LENGTH_SIZE ..], 0x1020 + 2 * WRITE_LENGTH_SIZE);
    try std.testing.expectEqual(@as(?u64, 0x2000), lea.rip_relative_address);
}

test "pe_heap_copy: finds rsp-backed heap string passed to widget with destructor" {
    const pe_fixture = @import("pe_fixture.zig");
    var bytes: [1024]u8 = @splat(0);
    try pe_fixture.buildWithReferences(&bytes);

    // Put a 46-byte string in .rdata at offset 512 (RVA 0x2000).
    const original = "Directly control a single individual or party.";
    @memcpy(bytes[512..][0..original.len], original);
    bytes[512 + original.len] = 0;

    // Move .text to offset 576 so .rdata (512..576) holds the 47-byte string cleanly.
    const alloc_rva: u32 = 0x1000;
    const dtor_rva: u32 = 0x1040;
    const widget_rva: u32 = 0x10b0;
    const site_rva: u32 = 0x10c0;
    const text_base: usize = 576;

    // Allocator stub matching pe.isHeapStringAllocator:
    // sub rsp, 0x28; test rcx, rcx; jne +7; xor eax, eax; add rsp, 0x28; ret;
    // cmp rcx, 0x1000; jb ...; lea rax, [rcx+0x27]; cmp rax, rcx; jbe ...; mov rcx, rax; call ...
    const alloc_code =
        "\x48\x83\xec\x28\x48\x85\xc9\x75\x07\x33\xc0\x48\x83\xc4\x28\xc3" ++
        "\x48\x81\xf9\x00\x10\x00\x00\x72\x10\x48\x8d\x41\x27\x48\x3b\xc1\x76\x07\x48\x8b\xc8\xe8\x00\x00\x00\x00";
    @memcpy(bytes[text_base..][0..alloc_code.len], alloc_code);

    // Destructor stub matching inline_copy.isStringDestructor.
    const dtor_code =
        "\x40\x53\x48\x83\xec\x20\x48\x8b\x51\x18\x48\x8b\xd9\x48\x83\xfa\x0f\x76\x2c" ++
        "\x48\x8b\x09\x48\xff\xc2\x48\x81\xfa\x00\x10\x00\x00\x72\x18";
    @memcpy(bytes[text_base + 0x40 ..][0..dtor_code.len], dtor_code);
    bytes[text_base + 0x40 + dtor_code.len + 24] = x86.CALL_REL32_OPCODE;

    // Widget stub overwriting volatile XMM0/XMM1 before returning.
    bytes[text_base + 0xb0 ..][0..7].* = "\x0f\x57\xc0\x0f\x57\xc9\xc3".*; // xorps xmm0, xmm0; xorps xmm1, xmm1; ret

    // Call site at RVA 0x10c0 (file offset 544 + 0xc0 = 736):
    var pos: usize = text_base + 0xc0;
    const site_start = pos;
    // mov ecx, 0x30; call alloc_rva
    @memcpy(bytes[pos..][0..5], "\xb9\x30\x00\x00\x00");
    pos += 5;
    bytes[pos] = x86.CALL_REL32_OPCODE;
    std.mem.writeInt(i32, bytes[pos + 1 ..][0..4], @as(i32, @intCast(alloc_rva)) - @as(i32, @intCast(site_rva + (pos - site_start) + 5)), .little);
    pos += 5;
    // mov rcx, rax; mov [rsp+0x58], rax
    @memcpy(bytes[pos..][0..8], "\x48\x8b\xc8\x48\x89\x44\x24\x58");
    pos += 8;
    // mov qword ptr [rbp-0x78], 0x2e; mov qword ptr [rbp-0x70], 0x2f
    @memcpy(bytes[pos..][0..16], "\x48\xc7\x45\x88\x2e\x00\x00\x00\x48\xc7\x45\x90\x2f\x00\x00\x00");
    pos += 16;
    // Copy 16 + 16 + 8 + 4 + 2 bytes from RVA 0x2000..0x202c
    const rdata_rva: i32 = 0x2000;
    const cur_rva = struct {
        fn get(s: usize, p: usize, base: u32) i32 {
            return @intCast(base + (p - s));
        }
    }.get;
    // movups xmm0, [rip+...]; movups [rax], xmm0
    @memcpy(bytes[pos..][0..3], "\x0f\x10\x05");
    std.mem.writeInt(i32, bytes[pos + 3 ..][0..4], rdata_rva - (cur_rva(site_start, pos, site_rva) + 7), .little);
    @memcpy(bytes[pos + 7 ..][0..3], "\x0f\x11\x00");
    pos += 10;
    // movups xmm1, [rip+...]; movups [rax+0x10], xmm1
    @memcpy(bytes[pos..][0..3], "\x0f\x10\x0d");
    std.mem.writeInt(i32, bytes[pos + 3 ..][0..4], rdata_rva + 16 - (cur_rva(site_start, pos, site_rva) + 7), .little);
    @memcpy(bytes[pos + 7 ..][0..4], "\x0f\x11\x48\x10");
    pos += 11;
    // movsd xmm0, [rip+...]; movsd [rax+0x20], xmm0
    @memcpy(bytes[pos..][0..4], "\xf2\x0f\x10\x05");
    std.mem.writeInt(i32, bytes[pos + 4 ..][0..4], rdata_rva + 32 - (cur_rva(site_start, pos, site_rva) + 8), .little);
    @memcpy(bytes[pos + 8 ..][0..5], "\xf2\x0f\x11\x40\x20");
    pos += 13;
    // mov eax, [rip+...]; mov [rcx+0x28], eax
    @memcpy(bytes[pos..][0..2], "\x8b\x05");
    std.mem.writeInt(i32, bytes[pos + 2 ..][0..4], rdata_rva + 40 - (cur_rva(site_start, pos, site_rva) + 6), .little);
    @memcpy(bytes[pos + 6 ..][0..3], "\x89\x41\x28");
    pos += 9;
    // movzx eax, word [rip+...]; mov [rcx+0x2c], ax
    @memcpy(bytes[pos..][0..3], "\x0f\xb7\x05");
    std.mem.writeInt(i32, bytes[pos + 3 ..][0..4], rdata_rva + 44 - (cur_rva(site_start, pos, site_rva) + 7), .little);
    @memcpy(bytes[pos + 7 ..][0..4], "\x66\x89\x41\x2c");
    pos += 11;
    // mov byte [rcx+0x2e], 0
    @memcpy(bytes[pos..][0..4], "\xc6\x41\x2e\x00");
    pos += 4;
    // mov r8d, 0x31; lea rdx, [rsp+0x58]; mov rcx, rdi; call widget_rva; nop; lea rcx, [rsp+0x58]; call dtor_rva
    @memcpy(bytes[pos..][0..14], "\x41\xb8\x31\x00\x00\x00\x48\x8d\x54\x24\x58\x48\x8b\xcf");
    pos += 14;
    bytes[pos] = x86.CALL_REL32_OPCODE;
    std.mem.writeInt(i32, bytes[pos + 1 ..][0..4], @as(i32, @intCast(widget_rva)) - (cur_rva(site_start, pos, site_rva) + 5), .little);
    pos += 5;
    bytes[pos] = x86.NOP_OPCODE;
    pos += 1;
    @memcpy(bytes[pos..][0..5], "\x48\x8d\x4c\x24\x58");
    pos += 5;
    bytes[pos] = x86.CALL_REL32_OPCODE;
    std.mem.writeInt(i32, bytes[pos + 1 ..][0..4], @as(i32, @intCast(dtor_rva)) - (cur_rva(site_start, pos, site_rva) + 5), .little);
    pos += 5;

    // Append RUNTIME_FUNCTION + UNWIND_INFO (rbp = rsp + 0xe0, so rbp - 0x78 == rsp + 0x58 + 0x10).
    const pdata_pos = pos;
    const pdata_rva: u32 = @intCast(cur_rva(site_start, pdata_pos, site_rva));
    const unwind_rva: u32 = pdata_rva + 12;
    std.mem.writeInt(u32, bytes[pos..][0..4], site_rva, .little);
    std.mem.writeInt(u32, bytes[pos + 4 ..][0..4], pdata_rva, .little);
    std.mem.writeInt(u32, bytes[pos + 8 ..][0..4], unwind_rva, .little);
    pos += 12;
    const unwind_pos = pos;
    bytes[pos..][0..4].* = .{ 1, 0, 0, (14 << 4) | Gpr.rbp.slot() };
    pos += 4;
    const directory_offset = 64 + std.coff.pe_signature.len + @sizeOf(std.coff.Header) +
        @sizeOf(std.coff.OptionalHeader.@"PE32+");
    std.mem.writeInt(u32, bytes[directory_offset + 3 * @sizeOf(std.coff.ImageDataDirectory) ..][0..4], pdata_rva, .little);
    std.mem.writeInt(u32, bytes[directory_offset + 3 * @sizeOf(std.coff.ImageDataDirectory) + 4 ..][0..4], 12, .little);

    // Update section sizes in PE headers by locating section headers.
    const rdata_hdr = std.mem.indexOf(u8, bytes[0..512], ".rdata\x00\x00").?;
    std.mem.writeInt(u32, bytes[rdata_hdr + 8 ..][0..4], 64, .little);
    std.mem.writeInt(u32, bytes[rdata_hdr + 16 ..][0..4], 64, .little);
    const text_hdr = std.mem.indexOf(u8, bytes[0..512], ".text\x00\x00\x00").?;
    std.mem.writeInt(u32, bytes[text_hdr + 8 ..][0..4], @intCast(pos - text_base), .little);
    std.mem.writeInt(u32, bytes[text_hdr + 16 ..][0..4], @intCast(pos - text_base), .little);
    std.mem.writeInt(u32, bytes[text_hdr + 20 ..][0..4], text_base, .little);

    const strings = layout.Section{ .address = 0x2000, .offset = 512, .size = 64 };
    const collect = struct {
        fn empty(_: std.mem.Allocator, _: []const u8, _: *std.ArrayList(branches.DirectBranch)) !void {}
    }.empty;
    var branches_index: branches.BranchIndex = .{ .collect = collect };
    defer branches_index.deinit(std.testing.allocator);
    const found = try find(
        std.testing.allocator,
        &branches_index,
        &bytes,
        strings,
        null,
    );
    defer {
        for (found) |item| std.testing.allocator.free(item.original);
        std.testing.allocator.free(found);
    }
    try std.testing.expectEqual(@as(usize, 1), found.len);
    try std.testing.expectEqualStrings(original, found[0].original);
    try std.testing.expect(canWriteInline(found[0], 48));

    // A mismatched rbp/rsp frame offset must reject the mixed-base candidate on pristine bytes.
    bytes[unwind_pos + 3] = (15 << 4) | Gpr.rbp.slot();
    const rejected = try find(
        std.testing.allocator,
        &branches_index,
        &bytes,
        strings,
        null,
    );
    defer std.testing.allocator.free(rejected);
    try std.testing.expectEqual(@as(usize, 0), rejected.len);
    bytes[unwind_pos + 3] = (14 << 4) | Gpr.rbp.slot();

    try writeInline(&bytes, found[0], 0x2000, 48);
    try std.testing.expectEqual(@as(u32, 64), std.mem.readInt(u32, bytes[found[0].allocation.?..][0..4], .little));
    try std.testing.expectEqual(@as(u32, 48), std.mem.readInt(u32, bytes[found[0].size..][0..4], .little));
    try std.testing.expectEqual(@as(u32, 63), std.mem.readInt(u32, bytes[found[0].capacity..][0..4], .little));
}

test "pe_heap_copy: matches packed header, inline tidy destructor, and byte ECX load" {
    const pe_fixture = @import("pe_fixture.zig");
    const allocator = std.testing.allocator;
    var bytes: [1024]u8 = @splat(0);
    try pe_fixture.buildWithReferences(&bytes);

    // .rdata is at file offset 512..576 (RVA 0x2000..0x2040):
    // 512 (0x2000): 17-byte literal string, 544 (0x2020): packed XMM header {17, 31}.
    const original = "HelloWorld1234567";
    @memcpy(bytes[512..][0..original.len], original);
    bytes[512 + original.len] = 0;
    std.mem.writeInt(u64, bytes[544..552], 17, .little);
    std.mem.writeInt(u64, bytes[552..560], 31, .little);

    const alloc_rva: u32 = 0x1000;
    const free_rva: u32 = 0x1040;
    const widget_rva: u32 = 0x10b0;
    const site_rva: u32 = 0x10c0;
    const text_base: usize = 576;

    const alloc_code =
        "\x48\x83\xec\x28\x48\x85\xc9\x75\x07\x33\xc0\x48\x83\xc4\x28\xc3" ++
        "\x48\x81\xf9\x00\x10\x00\x00\x72\x10\x48\x8d\x41\x27\x48\x3b\xc1\x76\x07\x48\x8b\xc8\xe8\x00\x00\x00\x00";
    @memcpy(bytes[text_base..][0..alloc_code.len], alloc_code);
    bytes[text_base + 0x40] = 0xc3;
    bytes[text_base + 0xb0 ..][0..4].* = "\x0f\x57\xc0\xc3".*; // xorps xmm0, xmm0; ret

    const site_start: usize = text_base + 0xc0;
    var pos: usize = site_start;

    // 1. mov ecx, 0x20
    bytes[pos..][0..5].* = "\xb9\x20\x00\x00\x00".*;
    pos += 5;

    // 2. call alloc_rva
    bytes[pos] = x86.CALL_REL32_OPCODE;
    const alloc_disp: i32 = @as(i32, @intCast(alloc_rva)) - @as(i32, @intCast(site_rva + (pos - site_start) + 5));
    std.mem.writeInt(i32, bytes[pos + 1 ..][0..4], alloc_disp, .little);
    pos += 5;

    // 3. mov [rbp - 0x40], rax
    bytes[pos..][0..4].* = "\x48\x89\x45\xc0".*;
    pos += 4;

    // 4. movdqa xmm0, [rip + disp] -> RVA 0x2020
    bytes[pos..][0..4].* = "\x66\x0f\x6f\x05".*;
    const xmm_disp: i32 = @as(i32, 0x2020) - @as(i32, @intCast(site_rva + (pos - site_start) + 8));
    std.mem.writeInt(i32, bytes[pos + 4 ..][0..4], xmm_disp, .little);
    pos += 8;

    // 5. movdqu [rbp - 0x30], xmm0
    bytes[pos..][0..5].* = "\xf3\x0f\x7f\x45\xd0".*;
    pos += 5;

    // 6. movups xmm0, [rip + disp] -> RVA 0x2000 (first 16 bytes)
    bytes[pos..][0..3].* = "\x0f\x10\x05".*;
    const str_xmm_disp: i32 = @as(i32, 0x2000) - @as(i32, @intCast(site_rva + (pos - site_start) + 7));
    std.mem.writeInt(i32, bytes[pos + 3 ..][0..4], str_xmm_disp, .little);
    pos += 7;

    // 7. movups [rax], xmm0
    bytes[pos..][0..3].* = "\x0f\x11\x00".*;
    pos += 3;

    // 8. movzx ecx, byte ptr [rip + disp] -> RVA 0x2010 (17th byte)
    bytes[pos..][0..3].* = "\x0f\xb6\x0d".*;
    const byte_disp: i32 = @as(i32, 0x2010) - @as(i32, @intCast(site_rva + (pos - site_start) + 7));
    std.mem.writeInt(i32, bytes[pos + 3 ..][0..4], byte_disp, .little);
    pos += 7;

    // 9. mov byte ptr [rax + 16], cl
    bytes[pos..][0..3].* = "\x88\x48\x10".*;
    pos += 3;

    // 10. mov byte ptr [rax + 17], 0
    bytes[pos..][0..4].* = "\xc6\x40\x11\x00".*;
    pos += 4;

    // 11. nop (to exercise 0..4 step search before lea rdx, [rbp - 0x40])
    bytes[pos] = 0x90;
    pos += 1;

    // 12. lea rdx, [rbp - 0x40]
    bytes[pos..][0..4].* = "\x48\x8d\x55\xc0".*;
    pos += 4;

    // 13. mov rcx, rdi
    bytes[pos..][0..3].* = "\x48\x8b\xcf".*;
    pos += 3;

    // 13. call widget_rva
    bytes[pos] = x86.CALL_REL32_OPCODE;
    const widget_disp: i32 = @as(i32, @intCast(widget_rva)) - @as(i32, @intCast(site_rva + (pos - site_start) + 5));
    std.mem.writeInt(i32, bytes[pos + 1 ..][0..4], widget_disp, .little);
    pos += 5;

    // 15. Inline tidy destructor: mov rdx, [rbp - 0x28]; cmp rdx, 15
    bytes[pos..][0..4].* = "\x48\x8b\x55\xd8".*;
    pos += 4;
    bytes[pos..][0..4].* = "\x48\x83\xfa\x0f".*;
    pos += 4;

    // 15. jbe +13
    bytes[pos..][0..2].* = "\x76\x0d".*;
    pos += 2;

    // 16. mov rcx, [rbp - 0x40]
    bytes[pos..][0..4].* = "\x48\x8b\x4d\xc0".*;
    pos += 4;

    // 17. lea rdx, [rdx + 1]
    const size_update_offset = pos;
    bytes[pos..][0..4].* = "\x48\x8d\x52\x01".*;
    pos += 4;

    // 18. call free_rva
    bytes[pos] = x86.CALL_REL32_OPCODE;
    const free_disp: i32 = @as(i32, @intCast(free_rva)) - @as(i32, @intCast(site_rva + (pos - site_start) + 5));
    std.mem.writeInt(i32, bytes[pos + 1 ..][0..4], free_disp, .little);
    pos += 5;

    // 19. ret
    bytes[pos] = 0xc3;
    pos += 1;

    const rdata_hdr = std.mem.indexOf(u8, bytes[0..512], ".rdata\x00\x00").?;
    std.mem.writeInt(u32, bytes[rdata_hdr + 8 ..][0..4], 64, .little);
    std.mem.writeInt(u32, bytes[rdata_hdr + 16 ..][0..4], 64, .little);
    const text_hdr = std.mem.indexOf(u8, bytes[0..512], ".text\x00\x00\x00").?;
    std.mem.writeInt(u32, bytes[text_hdr + 8 ..][0..4], @intCast(pos - text_base), .little);
    std.mem.writeInt(u32, bytes[text_hdr + 16 ..][0..4], @intCast(pos - text_base), .little);
    std.mem.writeInt(u32, bytes[text_hdr + 20 ..][0..4], text_base, .little);

    const strings = layout.Section{ .address = 0x2000, .offset = 512, .size = 64 };
    const collect = struct {
        fn empty(_: std.mem.Allocator, _: []const u8, _: *std.ArrayList(branches.DirectBranch)) !void {}
    }.empty;
    var branches_index: branches.BranchIndex = .{ .collect = collect };
    defer branches_index.deinit(allocator);
    const found = try find(
        allocator,
        &branches_index,
        &bytes,
        strings,
        null,
    );
    defer {
        for (found) |item| allocator.free(item.original);
        allocator.free(found);
    }
    try std.testing.expectEqual(@as(usize, 1), found.len);
    try std.testing.expectEqualStrings(original, found[0].original);
    try std.testing.expect(found[0].packed_fields);
    try std.testing.expectEqual(@as(?i32, -0x30), found[0].render_slot);
    try std.testing.expectEqual(@as(u32, 31), found[0].original_capacity);
    try std.testing.expect(found[0].can_grow);

    // Fixed-size / unrelated RDX write before the deallocator call must reject growth cleanup.
    bytes[size_update_offset..][0..4].* = "\x89\xca\x90\x90".*;
    const rejected = try find(
        allocator,
        &branches_index,
        &bytes,
        strings,
        null,
    );
    defer {
        for (rejected) |item| allocator.free(item.original);
        allocator.free(rejected);
    }
    try std.testing.expectEqual(@as(usize, 0), rejected.len);
}

test "pe_heap_copy: accepts callee-saved zeroed NUL, R8 widget arg, and jb inline tidy" {
    const pe_fixture = @import("pe_fixture.zig");
    const allocator = std.testing.allocator;
    var bytes: [1024]u8 = @splat(0);
    try pe_fixture.buildWithReferences(&bytes);

    const original = "HelloWorld123456";
    @memcpy(bytes[512..][0..original.len], original);
    bytes[512 + original.len] = 0;
    std.mem.writeInt(u64, bytes[544..552], 16, .little);
    std.mem.writeInt(u64, bytes[552..560], 31, .little);

    const alloc_rva: u32 = 0x1000;
    const free_rva: u32 = 0x1040;
    const widget_rva: u32 = 0x10b0;
    const site_rva: u32 = 0x10c0;
    const text_base: usize = 576;

    const alloc_code =
        "\x48\x83\xec\x28\x48\x85\xc9\x75\x07\x33\xc0\x48\x83\xc4\x28\xc3" ++
        "\x48\x81\xf9\x00\x10\x00\x00\x72\x10\x48\x8d\x41\x27\x48\x3b\xc1\x76\x07\x48\x8b\xc8\xe8\x00\x00\x00\x00";
    @memcpy(bytes[text_base..][0..alloc_code.len], alloc_code);
    bytes[text_base + 0x40] = 0xc3;
    bytes[text_base + 0xb0 ..][0..4].* = "\x0f\x57\xc0\xc3".*; // xorps xmm0, xmm0; ret

    const site_start: usize = text_base + 0xc0;
    var pos: usize = site_start;

    // 1. xor ebx, ebx + 3 NOPs (5-byte prefix so boundary replacement preserves allocator setup)
    bytes[pos..][0..5].* = "\x33\xdb\x90\x90\x90".*;
    pos += 5;

    // 2. mov ecx, 0x20; call alloc_rva
    bytes[pos..][0..5].* = "\xb9\x20\x00\x00\x00".*;
    pos += 5;
    bytes[pos] = x86.CALL_REL32_OPCODE;
    const alloc_disp: i32 = @as(i32, @intCast(alloc_rva)) - @as(i32, @intCast(site_rva + (pos - site_start) + 5));
    std.mem.writeInt(i32, bytes[pos + 1 ..][0..4], alloc_disp, .little);
    pos += 5;

    // 3. mov [rbp - 0x40], rax
    bytes[pos..][0..4].* = "\x48\x89\x45\xc0".*;
    pos += 4;

    // 4. movdqa xmm0, [rip + disp] -> RVA 0x2020; movdqu [rbp - 0x30], xmm0
    bytes[pos..][0..4].* = "\x66\x0f\x6f\x05".*;
    const xmm_disp: i32 = @as(i32, 0x2020) - @as(i32, @intCast(site_rva + (pos - site_start) + 8));
    std.mem.writeInt(i32, bytes[pos + 4 ..][0..4], xmm_disp, .little);
    pos += 8;
    bytes[pos..][0..5].* = "\xf3\x0f\x7f\x45\xd0".*;
    pos += 5;

    // 5. movups xmm0, [rip + disp] -> RVA 0x2000; movups [rax], xmm0
    bytes[pos..][0..3].* = "\x0f\x10\x05".*;
    const str_xmm_disp: i32 = @as(i32, 0x2000) - @as(i32, @intCast(site_rva + (pos - site_start) + 7));
    std.mem.writeInt(i32, bytes[pos + 3 ..][0..4], str_xmm_disp, .little);
    pos += 7;
    bytes[pos..][0..3].* = "\x0f\x11\x00".*;
    pos += 3;

    // 6. mov byte ptr [rax + 16], bl
    bytes[pos..][0..3].* = "\x88\x58\x10".*;
    pos += 3;

    // 7. lea r8, [rbp - 0x40]; lea rdx, [rbp - 0x20]; mov rcx, rdi; call widget_rva
    bytes[pos..][0..4].* = "\x4c\x8d\x45\xc0".*;
    pos += 4;
    bytes[pos..][0..4].* = "\x48\x8d\x55\xe0".*;
    pos += 4;
    bytes[pos..][0..3].* = "\x48\x8b\xcf".*;
    pos += 3;
    bytes[pos] = x86.CALL_REL32_OPCODE;
    const widget_disp: i32 = @as(i32, @intCast(widget_rva)) - @as(i32, @intCast(site_rva + (pos - site_start) + 5));
    std.mem.writeInt(i32, bytes[pos + 1 ..][0..4], widget_disp, .little);
    pos += 5;

    // 8. Inline tidy with jb over large-allocation adjustment:
    // mov rdx, [rbp - 0x28]; cmp rdx, 15; jbe +23; inc rdx; mov rcx, [rbp - 0x40];
    // cmp rdx, 0x1000; jb +4; add rdx, 0x27; call free_rva; ret
    bytes[pos..][0..4].* = "\x48\x8b\x55\xd8".*;
    pos += 4;
    bytes[pos..][0..4].* = "\x48\x83\xfa\x0f".*;
    pos += 4;
    bytes[pos..][0..2].* = "\x76\x17".*;
    pos += 2;
    bytes[pos..][0..3].* = "\x48\xff\xc2".*;
    pos += 3;
    bytes[pos..][0..4].* = "\x48\x8b\x4d\xc0".*;
    pos += 4;
    bytes[pos..][0..7].* = "\x48\x81\xfa\x00\x10\x00\x00".*;
    pos += 7;
    bytes[pos..][0..2].* = "\x72\x04".*;
    pos += 2;
    bytes[pos..][0..4].* = "\x48\x83\xc2\x27".*;
    pos += 4;
    bytes[pos] = x86.CALL_REL32_OPCODE;
    const free_disp: i32 = @as(i32, @intCast(free_rva)) - @as(i32, @intCast(site_rva + (pos - site_start) + 5));
    std.mem.writeInt(i32, bytes[pos + 1 ..][0..4], free_disp, .little);
    pos += 5;
    bytes[pos] = 0xc3;
    pos += 1;

    const rdata_hdr = std.mem.indexOf(u8, bytes[0..512], ".rdata\x00\x00").?;
    std.mem.writeInt(u32, bytes[rdata_hdr + 8 ..][0..4], 64, .little);
    std.mem.writeInt(u32, bytes[rdata_hdr + 16 ..][0..4], 64, .little);
    // Add a .pdata RUNTIME_FUNCTION entry at RVA 0x2030 (offset 560) for site_rva..site_rva+0x100.
    std.mem.writeInt(u32, bytes[560..564], site_rva, .little);
    std.mem.writeInt(u32, bytes[564..568], site_rva + 0x100, .little);
    std.mem.writeInt(u32, bytes[568..572], 0x203c, .little);
    const dir_off = 64 + 4 + 20 + 112;
    std.mem.writeInt(u32, bytes[dir_off + 3 * 8 ..][0..4], 0x2030, .little);
    std.mem.writeInt(u32, bytes[dir_off + 3 * 8 + 4 ..][0..4], 12, .little);
    const text_hdr = std.mem.indexOf(u8, bytes[0..512], ".text\x00\x00\x00").?;
    std.mem.writeInt(u32, bytes[text_hdr + 8 ..][0..4], @intCast(pos - text_base), .little);
    std.mem.writeInt(u32, bytes[text_hdr + 16 ..][0..4], @intCast(pos - text_base), .little);
    std.mem.writeInt(u32, bytes[text_hdr + 20 ..][0..4], text_base, .little);

    const strings = layout.Section{ .address = 0x2000, .offset = 512, .size = 64 };
    const collect = struct {
        fn empty(_: std.mem.Allocator, _: []const u8, _: *std.ArrayList(branches.DirectBranch)) !void {}
    }.empty;
    var branches_index: branches.BranchIndex = .{ .collect = collect };
    defer branches_index.deinit(allocator);
    const found = try find(
        allocator,
        &branches_index,
        &bytes,
        strings,
        null,
    );
    defer {
        for (found) |item| allocator.free(item.original);
        allocator.free(found);
    }
    try std.testing.expectEqual(@as(usize, 1), found.len);
    try std.testing.expectEqualStrings(original, found[0].original);
    try std.testing.expect(found[0].can_grow);

    // Mixed-register XOR (`41 31 f6` = `xor r14d, esi`) must not count as zeroing r14d.
    try std.testing.expectEqual(@as(?usize, null), isZeroingRegInstruction("\x41\x31\xf6", Gpr.r14.slot()));
    try std.testing.expectEqual(@as(?usize, 3), isZeroingRegInstruction("\x45\x31\xf6", Gpr.r14.slot()));

    // Immediate bytes `33 db` inside `mov esi, 0xdb330000` must not count as `xor ebx, ebx`.
    bytes[site_start..][0..5].* = "\xbe\x00\x00\x33\xdb".*;
    const bad_boundary = try find(
        allocator,
        &branches_index,
        &bytes,
        strings,
        null,
    );
    defer {
        for (bad_boundary) |item| allocator.free(item.original);
        allocator.free(bad_boundary);
    }
    try std.testing.expectEqual(@as(usize, 0), bad_boundary.len);
}

test "pe_heap_copy: accepts render_packed with explicit fields and widget cleanup" {
    const pe_fixture = @import("pe_fixture.zig");
    const allocator = std.testing.allocator;
    var bytes: [1024]u8 = @splat(0);
    try pe_fixture.buildWithReferences(&bytes);

    const original = "HelloWorld1234567";
    @memcpy(bytes[512..][0..original.len], original);
    bytes[512 + original.len] = 0;

    const alloc_rva: u32 = 0x1000;
    const helper_rva: u32 = 0x10b0;
    const site_rva: u32 = 0x10c0;
    const text_base: usize = 576;

    const alloc_code =
        "\x48\x83\xec\x28\x48\x85\xc9\x75\x07\x33\xc0\x48\x83\xc4\x28\xc3" ++
        "\x48\x81\xf9\x00\x10\x00\x00\x72\x10\x48\x8d\x41\x27\x48\x3b\xc1\x76\x07\x48\x8b\xc8\xe8\x00\x00\x00\x00";
    @memcpy(bytes[text_base..][0..alloc_code.len], alloc_code);
    bytes[text_base + 0xb0 ..][0..4].* = "\x0f\x57\xc0\xc3".*; // xorps xmm0, xmm0; ret

    const site_start: usize = text_base + 0xc0;
    var pos: usize = site_start;

    // 1. mov ecx, 0x20; call alloc_rva
    bytes[pos..][0..5].* = "\xb9\x20\x00\x00\x00".*;
    pos += 5;
    bytes[pos] = x86.CALL_REL32_OPCODE;
    const alloc_disp: i32 = @as(i32, @intCast(alloc_rva)) - @as(i32, @intCast(site_rva + (pos - site_start) + 5));
    std.mem.writeInt(i32, bytes[pos + 1 ..][0..4], alloc_disp, .little);
    pos += 5;

    // 2. mov rdx, rax; mov [rbp - 0x40], rax; mov qword [rbp - 0x30], 17; mov qword [rbp - 0x28], 31
    bytes[pos..][0..3].* = "\x48\x8b\xd0".*;
    pos += 3;
    bytes[pos..][0..4].* = "\x48\x89\x45\xc0".*;
    pos += 4;
    bytes[pos..][0..8].* = "\x48\xc7\x45\xd0\x11\x00\x00\x00".*;
    pos += 8;
    bytes[pos..][0..8].* = "\x48\xc7\x45\xd8\x1f\x00\x00\x00".*;
    pos += 8;

    // 3. movups xmm0, [rip + disp] -> RVA 0x2000; movups [rax], xmm0
    bytes[pos..][0..3].* = "\x0f\x10\x05".*;
    const str_xmm_disp: i32 = @as(i32, 0x2000) - @as(i32, @intCast(site_rva + (pos - site_start) + 7));
    std.mem.writeInt(i32, bytes[pos + 3 ..][0..4], str_xmm_disp, .little);
    pos += 7;
    bytes[pos..][0..3].* = "\x0f\x11\x00".*;
    pos += 3;

    // 4. movzx eax, byte ptr [rip + disp] -> RVA 0x2010; mov byte ptr [rdx + 16], al; mov byte ptr [rdx + 17], 0
    bytes[pos..][0..3].* = "\x0f\xb6\x05".*;
    const byte_disp: i32 = @as(i32, 0x2010) - @as(i32, @intCast(site_rva + (pos - site_start) + 7));
    std.mem.writeInt(i32, bytes[pos + 3 ..][0..4], byte_disp, .little);
    pos += 7;
    bytes[pos..][0..3].* = "\x88\x42\x10".*;
    pos += 3;
    bytes[pos..][0..4].* = "\xc6\x42\x11\x00".*;
    pos += 4;

    // 5. lea r8, [rbp - 0x40]; mov rcx, rbx; xorps xmm0, xmm0; call helper_rva; inline tidy cleanup; ret
    bytes[pos..][0..4].* = "\x4c\x8d\x45\xc0".*;
    pos += 4;
    bytes[pos..][0..3].* = "\x48\x8b\xcb".*;
    pos += 3;
    bytes[pos..][0..3].* = "\x0f\x57\xc0".*;
    pos += 3;
    bytes[pos] = x86.CALL_REL32_OPCODE;
    const helper_disp: i32 = @as(i32, @intCast(helper_rva)) - @as(i32, @intCast(site_rva + (pos - site_start) + 5));
    std.mem.writeInt(i32, bytes[pos + 1 ..][0..4], helper_disp, .little);
    pos += 5;
    // Inline tidy: mov rdx, [rbp - 0x28]; cmp rdx, 15; jbe +23; inc rdx; mov rcx, [rbp - 0x40];
    // cmp rdx, 0x1000; jb +4; add rdx, 0x27; call helper_rva; ret
    bytes[pos..][0..4].* = "\x48\x8b\x55\xd8".*;
    pos += 4;
    bytes[pos..][0..4].* = "\x48\x83\xfa\x0f".*;
    pos += 4;
    bytes[pos..][0..2].* = "\x76\x17".*;
    pos += 2;
    bytes[pos..][0..3].* = "\x48\xff\xc2".*;
    pos += 3;
    bytes[pos..][0..4].* = "\x48\x8b\x4d\xc0".*;
    pos += 4;
    bytes[pos..][0..7].* = "\x48\x81\xfa\x00\x10\x00\x00".*;
    pos += 7;
    bytes[pos..][0..2].* = "\x72\x04".*;
    pos += 2;
    bytes[pos..][0..4].* = "\x48\x83\xc2\x27".*;
    pos += 4;
    bytes[pos] = x86.CALL_REL32_OPCODE;
    const free_disp: i32 = @as(i32, @intCast(helper_rva)) - @as(i32, @intCast(site_rva + (pos - site_start) + 5));
    std.mem.writeInt(i32, bytes[pos + 1 ..][0..4], free_disp, .little);
    pos += 5;
    bytes[pos] = 0xc3;
    pos += 1;

    const rdata_hdr = std.mem.indexOf(u8, bytes[0..512], ".rdata\x00\x00").?;
    std.mem.writeInt(u32, bytes[rdata_hdr + 8 ..][0..4], 64, .little);
    std.mem.writeInt(u32, bytes[rdata_hdr + 16 ..][0..4], 64, .little);
    const text_hdr = std.mem.indexOf(u8, bytes[0..512], ".text\x00\x00\x00").?;
    std.mem.writeInt(u32, bytes[text_hdr + 8 ..][0..4], @intCast(pos - text_base), .little);
    std.mem.writeInt(u32, bytes[text_hdr + 16 ..][0..4], @intCast(pos - text_base), .little);
    std.mem.writeInt(u32, bytes[text_hdr + 20 ..][0..4], text_base, .little);

    const strings = layout.Section{ .address = 0x2000, .offset = 512, .size = 64 };
    const collect = struct {
        fn empty(_: std.mem.Allocator, _: []const u8, _: *std.ArrayList(branches.DirectBranch)) !void {}
    }.empty;
    var branches_index: branches.BranchIndex = .{ .collect = collect };
    defer branches_index.deinit(allocator);
    const found = try find(
        allocator,
        &branches_index,
        &bytes,
        strings,
        null,
    );
    defer {
        for (found) |item| allocator.free(item.original);
        allocator.free(found);
    }
    try std.testing.expectEqual(@as(usize, 1), found.len);
    try std.testing.expectEqualStrings(original, found[0].original);
    try std.testing.expect(found[0].can_grow);
}

test "pe_heap_copy: rejects unverified counted consumer even when scratch registers are dead" {
    const pe_fixture = @import("pe_fixture.zig");
    const allocator = std.testing.allocator;
    var bytes: [1024]u8 = @splat(0);
    try pe_fixture.buildWithReferences(&bytes);

    const original = "HelloWorld123456";
    @memcpy(bytes[512..][0..original.len], original);
    bytes[512 + original.len] = 0;

    const alloc_rva: u32 = 0x1000;
    const helper_rva: u32 = 0x10b0;
    const site_rva: u32 = 0x10c0;
    const text_base: usize = 576;

    const alloc_code =
        "\x48\x83\xec\x28\x48\x85\xc9\x75\x07\x33\xc0\x48\x83\xc4\x28\xc3" ++
        "\x48\x81\xf9\x00\x10\x00\x00\x72\x10\x48\x8d\x41\x27\x48\x3b\xc1\x76\x07\x48\x8b\xc8\xe8\x00\x00\x00\x00";
    @memcpy(bytes[text_base..][0..alloc_code.len], alloc_code);
    bytes[text_base + 0xb0 ..][0..4].* = "\x0f\x57\xc0\xc3".*; // xorps xmm0, xmm0; ret

    const site_start: usize = text_base + 0xc0;
    var pos: usize = site_start;

    // 1. mov ecx, 0x20; call alloc_rva
    bytes[pos..][0..5].* = "\xb9\x20\x00\x00\x00".*;
    pos += 5;
    bytes[pos] = x86.CALL_REL32_OPCODE;
    const alloc_disp: i32 = @as(i32, @intCast(alloc_rva)) - @as(i32, @intCast(site_rva + (pos - site_start) + 5));
    std.mem.writeInt(i32, bytes[pos + 1 ..][0..4], alloc_disp, .little);
    pos += 5;

    // 2. mov [rsp + 0x30], rax; mov qword [rsp + 0x40], 16; mov qword [rsp + 0x48], 31
    bytes[pos..][0..5].* = "\x48\x89\x44\x24\x30".*;
    pos += 5;
    bytes[pos..][0..9].* = "\x48\xc7\x44\x24\x40\x10\x00\x00\x00".*;
    pos += 9;
    bytes[pos..][0..9].* = "\x48\xc7\x44\x24\x48\x1f\x00\x00\x00".*;
    pos += 9;

    // 3. movups xmm0, [rip + disp] -> RVA 0x2000; movups [rax], xmm0; mov byte ptr [rax + 16], 0
    bytes[pos..][0..3].* = "\x0f\x10\x05".*;
    const str_xmm_disp: i32 = @as(i32, 0x2000) - @as(i32, @intCast(site_rva + (pos - site_start) + 7));
    std.mem.writeInt(i32, bytes[pos + 3 ..][0..4], str_xmm_disp, .little);
    pos += 7;
    bytes[pos..][0..3].* = "\x0f\x11\x00".*;
    pos += 3;
    bytes[pos..][0..4].* = "\xc6\x40\x10\x00".*;
    pos += 4;

    // 4. Fixed-count consumer (`mov r8d, 16; mov rdx, rax; lea rcx, [rsp + 0x50]; xorps xmm0, xmm0; call helper_rva`)
    bytes[pos..][0..6].* = "\x41\xb8\x10\x00\x00\x00".*;
    pos += 6;
    bytes[pos..][0..3].* = "\x48\x8b\xd0".*;
    pos += 3;
    bytes[pos..][0..5].* = "\x48\x8d\x4c\x24\x50".*;
    pos += 5;
    bytes[pos..][0..3].* = "\x0f\x57\xc0".*;
    pos += 3;
    bytes[pos] = x86.CALL_REL32_OPCODE;
    const helper_disp: i32 = @as(i32, @intCast(helper_rva)) - @as(i32, @intCast(site_rva + (pos - site_start) + 5));
    std.mem.writeInt(i32, bytes[pos + 1 ..][0..4], helper_disp, .little);
    pos += 5;
    bytes[pos] = 0xc3;
    pos += 1;

    const rdata_hdr = std.mem.indexOf(u8, bytes[0..512], ".rdata\x00\x00").?;
    std.mem.writeInt(u32, bytes[rdata_hdr + 8 ..][0..4], 64, .little);
    std.mem.writeInt(u32, bytes[rdata_hdr + 16 ..][0..4], 64, .little);
    const text_hdr = std.mem.indexOf(u8, bytes[0..512], ".text\x00\x00\x00").?;
    std.mem.writeInt(u32, bytes[text_hdr + 8 ..][0..4], @intCast(pos - text_base), .little);
    std.mem.writeInt(u32, bytes[text_hdr + 16 ..][0..4], @intCast(pos - text_base), .little);
    std.mem.writeInt(u32, bytes[text_hdr + 20 ..][0..4], text_base, .little);

    const strings = layout.Section{ .address = 0x2000, .offset = 512, .size = 64 };
    const collect = struct {
        fn empty(_: std.mem.Allocator, _: []const u8, _: *std.ArrayList(branches.DirectBranch)) !void {}
    }.empty;
    var branches_index: branches.BranchIndex = .{ .collect = collect };
    defer branches_index.deinit(allocator);
    const found = try find(
        allocator,
        &branches_index,
        &bytes,
        strings,
        null,
    );
    defer {
        for (found) |item| allocator.free(item.original);
        allocator.free(found);
    }
    try std.testing.expectEqual(@as(usize, 0), found.len);
}

test "pe_heap_copy: accepts EDX scalar load, deferred RBP pointer store, and widget cleanup" {
    const pe_fixture = @import("pe_fixture.zig");
    const allocator = std.testing.allocator;
    var bytes: [1024]u8 = @splat(0);
    try pe_fixture.buildWithReferences(&bytes);

    const original = "HelloWorld1234567";
    @memcpy(bytes[512..][0..original.len], original);
    bytes[512 + original.len] = 0;

    const alloc_rva: u32 = 0x1000;
    const helper_rva: u32 = 0x10b0;
    const site_rva: u32 = 0x10c0;
    const text_base: usize = 576;

    const alloc_code =
        "\x48\x83\xec\x28\x48\x85\xc9\x75\x07\x33\xc0\x48\x83\xc4\x28\xc3" ++
        "\x48\x81\xf9\x00\x10\x00\x00\x72\x10\x48\x8d\x41\x27\x48\x3b\xc1\x76\x07\x48\x8b\xc8\xe8\x00\x00\x00\x00";
    @memcpy(bytes[text_base..][0..alloc_code.len], alloc_code);
    bytes[text_base + 0xb0 ..][0..4].* = "\x0f\x57\xc0\xc3".*; // xorps xmm0, xmm0; ret

    const site_start: usize = text_base + 0xc0;
    var pos: usize = site_start;

    // 1. mov ecx, 0x20; call alloc_rva
    bytes[pos..][0..5].* = "\xb9\x20\x00\x00\x00".*;
    pos += 5;
    bytes[pos] = x86.CALL_REL32_OPCODE;
    const alloc_disp: i32 = @as(i32, @intCast(alloc_rva)) - @as(i32, @intCast(site_rva + (pos - site_start) + 5));
    std.mem.writeInt(i32, bytes[pos + 1 ..][0..4], alloc_disp, .little);
    pos += 5;

    // 2. mov qword [rbp - 0x30], 17; mov qword [rbp - 0x28], 31 (before mov [rbp - 0x40], rax)
    bytes[pos..][0..8].* = "\x48\xc7\x45\xd0\x11\x00\x00\x00".*;
    pos += 8;
    bytes[pos..][0..8].* = "\x48\xc7\x45\xd8\x1f\x00\x00\x00".*;
    pos += 8;

    // 3. movups xmm0, [rip + disp] -> RVA 0x2000; movups [rax], xmm0
    bytes[pos..][0..3].* = "\x0f\x10\x05".*;
    const str_xmm_disp: i32 = @as(i32, 0x2000) - @as(i32, @intCast(site_rva + (pos - site_start) + 7));
    std.mem.writeInt(i32, bytes[pos + 3 ..][0..4], str_xmm_disp, .little);
    pos += 7;
    bytes[pos..][0..3].* = "\x0f\x11\x00".*;
    pos += 3;

    // 4. movzx edx, byte ptr [rip + disp] -> RVA 0x2010; mov byte ptr [rax + 16], dl; mov byte ptr [rax + 17], 0
    bytes[pos..][0..3].* = "\x0f\xb6\x15".*;
    const byte_disp: i32 = @as(i32, 0x2010) - @as(i32, @intCast(site_rva + (pos - site_start) + 7));
    std.mem.writeInt(i32, bytes[pos + 3 ..][0..4], byte_disp, .little);
    pos += 7;
    bytes[pos..][0..3].* = "\x88\x50\x10".*;
    pos += 3;
    bytes[pos..][0..4].* = "\xc6\x40\x11\x00".*;
    pos += 4;

    // 5. Deferred mov [rbp - 0x40], rax
    bytes[pos..][0..4].* = "\x48\x89\x45\xc0".*;
    pos += 4;

    // 6. lea rdx, [rbp - 0x40]; mov rcx, rbx; xorps xmm0, xmm0; call helper_rva; inline tidy cleanup; ret
    const arg_pos = pos;
    bytes[pos..][0..4].* = "\x48\x8d\x55\xc0".*;
    pos += 4;
    bytes[pos..][0..3].* = "\x48\x8b\xcb".*;
    pos += 3;
    const call_pos = pos;
    bytes[pos..][0..3].* = "\x0f\x57\xc0".*;
    pos += 3;
    bytes[pos] = x86.CALL_REL32_OPCODE;
    const helper_disp: i32 = @as(i32, @intCast(helper_rva)) - @as(i32, @intCast(site_rva + (pos - site_start) + 5));
    std.mem.writeInt(i32, bytes[pos + 1 ..][0..4], helper_disp, .little);
    pos += 5;
    // Inline tidy: mov rdx, [rbp - 0x28]; cmp rdx, 15; jbe +23; inc rdx; mov rcx, [rbp - 0x40];
    // cmp rdx, 0x1000; jb +4; add rdx, 0x27; call helper_rva; ret
    bytes[pos..][0..4].* = "\x48\x8b\x55\xd8".*;
    pos += 4;
    bytes[pos..][0..4].* = "\x48\x83\xfa\x0f".*;
    pos += 4;
    bytes[pos..][0..2].* = "\x76\x17".*;
    pos += 2;
    bytes[pos..][0..3].* = "\x48\xff\xc2".*;
    pos += 3;
    bytes[pos..][0..4].* = "\x48\x8b\x4d\xc0".*;
    pos += 4;
    bytes[pos..][0..7].* = "\x48\x81\xfa\x00\x10\x00\x00".*;
    pos += 7;
    bytes[pos..][0..2].* = "\x72\x04".*;
    pos += 2;
    bytes[pos..][0..4].* = "\x48\x83\xc2\x27".*;
    pos += 4;
    bytes[pos] = x86.CALL_REL32_OPCODE;
    const free_disp: i32 = @as(i32, @intCast(helper_rva)) - @as(i32, @intCast(site_rva + (pos - site_start) + 5));
    std.mem.writeInt(i32, bytes[pos + 1 ..][0..4], free_disp, .little);
    pos += 5;
    bytes[pos] = 0xc3;
    pos += 1;

    const rdata_hdr = std.mem.indexOf(u8, bytes[0..512], ".rdata\x00\x00").?;
    std.mem.writeInt(u32, bytes[rdata_hdr + 8 ..][0..4], 64, .little);
    std.mem.writeInt(u32, bytes[rdata_hdr + 16 ..][0..4], 64, .little);
    const text_hdr = std.mem.indexOf(u8, bytes[0..512], ".text\x00\x00\x00").?;
    std.mem.writeInt(u32, bytes[text_hdr + 8 ..][0..4], @intCast(pos - text_base), .little);
    std.mem.writeInt(u32, bytes[text_hdr + 16 ..][0..4], @intCast(pos - text_base), .little);
    std.mem.writeInt(u32, bytes[text_hdr + 20 ..][0..4], text_base, .little);

    const strings = layout.Section{ .address = 0x2000, .offset = 512, .size = 64 };
    const collect = struct {
        fn empty(_: std.mem.Allocator, _: []const u8, _: *std.ArrayList(branches.DirectBranch)) !void {}
    }.empty;
    var branches_index: branches.BranchIndex = .{ .collect = collect };
    defer branches_index.deinit(allocator);
    const found = try find(
        allocator,
        &branches_index,
        &bytes,
        strings,
        null,
    );
    defer {
        for (found) |item| allocator.free(item.original);
        allocator.free(found);
    }
    try std.testing.expectEqual(@as(usize, 1), found.len);
    try std.testing.expectEqualStrings(original, found[0].original);
    try std.testing.expect(found[0].can_grow);

    // Reading XMM0 before overwriting it must reject reachesWidgetWithCleanup.
    bytes[call_pos..][0..3].* = "\x0f\x28\xc8".*; // movaps xmm1, xmm0
    const xmm_live = try find(
        allocator,
        &branches_index,
        &bytes,
        strings,
        null,
    );
    defer {
        for (xmm_live) |item| allocator.free(item.original);
        allocator.free(xmm_live);
    }
    try std.testing.expectEqual(@as(usize, 0), xmm_live.len);

    // Full register-to-register XMM overwrite (`movaps xmm0, xmm2`) clears pending XMM0.
    bytes[call_pos..][0..3].* = "\x0f\x28\xc2".*; // movaps xmm0, xmm2
    const xmm_overwritten = try find(
        allocator,
        &branches_index,
        &bytes,
        strings,
        null,
    );
    defer {
        for (xmm_overwritten) |item| allocator.free(item.original);
        allocator.free(xmm_overwritten);
    }
    try std.testing.expectEqual(@as(usize, 1), xmm_overwritten.len);

    // Passing object in R8 leaves removed EDX scalar load unresolved at widget call that reads RDX.
    bytes[text_base + 0xb0 ..][0..4].* = "\x48\x8b\xc2\xc3".*; // mov rax, rdx; ret
    bytes[arg_pos..][0..4].* = "\x4c\x8d\x45\xc0".*; // lea r8, [rbp - 0x40]
    const pending_rdx = try find(
        allocator,
        &branches_index,
        &bytes,
        strings,
        null,
    );
    defer {
        for (pending_rdx) |item| allocator.free(item.original);
        allocator.free(pending_rdx);
    }
    try std.testing.expectEqual(@as(usize, 0), pending_rdx.len);

    // Indirect widget calls (`call r10`) cannot be validated and may depend on R10 clobbered by writeCopy.
    bytes[arg_pos..][0..4].* = "\x48\x8d\x55\xc0".*; // lea rdx, [rbp - 0x40]
    bytes[call_pos + 3 ..][0..5].* = "\x41\xff\xd2\x90\x90".*; // call r10; nop; nop
    const indirect_call = try find(
        allocator,
        &branches_index,
        &bytes,
        strings,
        null,
    );
    defer {
        for (indirect_call) |item| allocator.free(item.original);
        allocator.free(indirect_call);
    }
    try std.testing.expectEqual(@as(usize, 0), indirect_call.len);

    // Leaving XMM0 unresolved when widget_rva returns without overwriting it must be rejected.
    bytes[text_base + 0xb0] = 0xc3; // ret
    bytes[call_pos..][0..3].* = "\x90\x90\x90".*; // nop; nop; nop
    bytes[call_pos + 3] = x86.CALL_REL32_OPCODE;
    std.mem.writeInt(i32, bytes[call_pos + 4 ..][0..4], helper_disp, .little);
    const unresolved_xmm_at_ret = try find(
        allocator,
        &branches_index,
        &bytes,
        strings,
        null,
    );
    defer {
        for (unresolved_xmm_at_ret) |item| allocator.free(item.original);
        allocator.free(unresolved_xmm_at_ret);
    }
    try std.testing.expectEqual(@as(usize, 0), unresolved_xmm_at_ret.len);
}

test "pe_heap_copy: accepts hoisted mov ecx, 0x20 before conditional branch with can_grow false" {
    const pe_fixture = @import("pe_fixture.zig");
    const allocator = std.testing.allocator;
    var bytes: [1024]u8 = @splat(0);
    try pe_fixture.buildWithReferences(&bytes);

    const original = "No object of worship";
    @memcpy(bytes[512..][0..original.len], original);
    bytes[512 + original.len] = 0;

    const alloc_rva: u32 = 0x1000;
    const helper_rva: u32 = 0x10b0;
    const site_rva: u32 = 0x10c0;
    const text_base: usize = 576;

    const alloc_code =
        "\x48\x83\xec\x28\x48\x85\xc9\x75\x07\x33\xc0\x48\x83\xc4\x28\xc3" ++
        "\x48\x81\xf9\x00\x10\x00\x00\x72\x10\x48\x8d\x41\x27\x48\x3b\xc1\x76\x07\x48\x8b\xc8\xe8\x00\x00\x00\x00";
    @memcpy(bytes[text_base..][0..alloc_code.len], alloc_code);
    bytes[text_base + 0xb0 ..][0..4].* = "\x0f\x57\xc0\xc3".*; // xorps xmm0, xmm0; ret

    const site_start: usize = text_base + 0xc0;
    var pos: usize = site_start;

    // 1. Hoisted mov ecx, 0x20; test ebx, ebx; jne +2; call alloc_rva
    bytes[pos..][0..5].* = "\xb9\x20\x00\x00\x00".*;
    pos += 5;
    bytes[pos..][0..2].* = "\x85\xdb".*; // test ebx, ebx
    pos += 2;
    bytes[pos..][0..2].* = "\x75\x02".*; // jne +2
    pos += 2;
    bytes[pos] = x86.CALL_REL32_OPCODE;
    const alloc_disp: i32 = @as(i32, @intCast(alloc_rva)) - @as(i32, @intCast(site_rva + (pos - site_start) + 5));
    std.mem.writeInt(i32, bytes[pos + 1 ..][0..4], alloc_disp, .little);
    pos += 5;

    // 2. mov qword [rbp - 0x30], 20; mov qword [rbp - 0x28], 31
    bytes[pos..][0..8].* = "\x48\xc7\x45\xd0\x14\x00\x00\x00".*;
    pos += 8;
    bytes[pos..][0..8].* = "\x48\xc7\x45\xd8\x1f\x00\x00\x00".*;
    pos += 8;

    // 3. movups xmm0, [rip + disp] -> RVA 0x2000; movups [rax], xmm0
    bytes[pos..][0..3].* = "\x0f\x10\x05".*;
    const str_xmm_disp: i32 = @as(i32, 0x2000) - @as(i32, @intCast(site_rva + (pos - site_start) + 7));
    std.mem.writeInt(i32, bytes[pos + 3 ..][0..4], str_xmm_disp, .little);
    pos += 7;
    bytes[pos..][0..3].* = "\x0f\x11\x00".*;
    pos += 3;

    // 4. mov ecx, [rip + disp] -> RVA 0x2010; mov [rax + 16], ecx; mov byte [rax + 20], 0
    bytes[pos..][0..2].* = "\x8b\x0d".*;
    const dword_disp: i32 = @as(i32, 0x2010) - @as(i32, @intCast(site_rva + (pos - site_start) + 6));
    std.mem.writeInt(i32, bytes[pos + 2 ..][0..4], dword_disp, .little);
    pos += 6;
    bytes[pos..][0..3].* = "\x89\x48\x10".*;
    pos += 3;
    bytes[pos..][0..4].* = "\xc6\x40\x14\x00".*;
    pos += 4;

    // 5. Deferred mov [rbp - 0x40], rax
    bytes[pos..][0..4].* = "\x48\x89\x45\xc0".*;
    pos += 4;

    // 6. lea rdx, [rbp - 0x40]; mov rcx, rbx; call helper_rva; inline tidy; ret
    bytes[pos..][0..4].* = "\x48\x8d\x55\xc0".*;
    pos += 4;
    bytes[pos..][0..3].* = "\x48\x8b\xcb".*;
    pos += 3;
    bytes[pos] = x86.CALL_REL32_OPCODE;
    const helper_disp: i32 = @as(i32, @intCast(helper_rva)) - @as(i32, @intCast(site_rva + (pos - site_start) + 5));
    std.mem.writeInt(i32, bytes[pos + 1 ..][0..4], helper_disp, .little);
    pos += 5;
    bytes[pos..][0..4].* = "\x48\x8b\x55\xd8".*;
    pos += 4;
    bytes[pos..][0..4].* = "\x48\x83\xfa\x0f".*;
    pos += 4;
    bytes[pos..][0..2].* = "\x76\x17".*;
    pos += 2;
    bytes[pos..][0..3].* = "\x48\xff\xc2".*;
    pos += 3;
    bytes[pos..][0..4].* = "\x48\x8b\x4d\xc0".*;
    pos += 4;
    bytes[pos..][0..7].* = "\x48\x81\xfa\x00\x10\x00\x00".*;
    pos += 7;
    bytes[pos..][0..2].* = "\x72\x04".*;
    pos += 2;
    bytes[pos..][0..4].* = "\x48\x83\xc2\x27".*;
    pos += 4;
    bytes[pos] = x86.CALL_REL32_OPCODE;
    const free_disp: i32 = @as(i32, @intCast(helper_rva)) - @as(i32, @intCast(site_rva + (pos - site_start) + 5));
    std.mem.writeInt(i32, bytes[pos + 1 ..][0..4], free_disp, .little);
    pos += 5;
    bytes[pos] = 0xc3;
    pos += 1;

    const rdata_hdr = std.mem.indexOf(u8, bytes[0..512], ".rdata\x00\x00").?;
    std.mem.writeInt(u32, bytes[rdata_hdr + 8 ..][0..4], 64, .little);
    std.mem.writeInt(u32, bytes[rdata_hdr + 16 ..][0..4], 64, .little);
    const text_hdr = std.mem.indexOf(u8, bytes[0..512], ".text\x00\x00\x00").?;
    std.mem.writeInt(u32, bytes[text_hdr + 8 ..][0..4], @intCast(pos - text_base), .little);
    std.mem.writeInt(u32, bytes[text_hdr + 16 ..][0..4], @intCast(pos - text_base), .little);
    std.mem.writeInt(u32, bytes[text_hdr + 20 ..][0..4], text_base, .little);

    const strings = layout.Section{ .address = 0x2000, .offset = 512, .size = 64 };
    const collect = struct {
        fn empty(_: std.mem.Allocator, _: []const u8, _: *std.ArrayList(branches.DirectBranch)) !void {}
    }.empty;
    var branches_index: branches.BranchIndex = .{ .collect = collect };
    defer branches_index.deinit(allocator);
    const found = try find(
        allocator,
        &branches_index,
        &bytes,
        strings,
        null,
    );
    defer {
        for (found) |item| allocator.free(item.original);
        allocator.free(found);
    }
    try std.testing.expectEqual(@as(usize, 1), found.len);
    try std.testing.expectEqualStrings(original, found[0].original);
    try std.testing.expect(!found[0].can_grow);
    try std.testing.expectEqual(@as(?usize, null), found[0].allocation);
}

test "pe_heap_copy: accepts 32-bit mov dword size field and movaps xmm0/xmm1 loads" {
    const pe_fixture = @import("pe_fixture.zig");
    const allocator = std.testing.allocator;
    var bytes: [1024]u8 = @splat(0);
    try pe_fixture.buildWithReferences(&bytes);

    const original = "Only a fool would travel alone at night!.";
    @memcpy(bytes[512..][0..original.len], original);
    bytes[512 + original.len] = 0;

    const alloc_rva: u32 = 0x1000;
    const helper_rva: u32 = 0x10b0;
    const site_rva: u32 = 0x10c0;
    const text_base: usize = 576;

    const alloc_code =
        "\x48\x83\xec\x28\x48\x85\xc9\x75\x07\x33\xc0\x48\x83\xc4\x28\xc3" ++
        "\x48\x81\xf9\x00\x10\x00\x00\x72\x10\x48\x8d\x41\x27\x48\x3b\xc1\x76\x07\x48\x8b\xc8\xe8\x00\x00\x00\x00";
    @memcpy(bytes[text_base..][0..alloc_code.len], alloc_code);
    bytes[text_base + 0xb0 ..][0..7].* = "\x0f\x57\xc0\x0f\x57\xc9\xc3".*; // xorps xmm0, xmm0; xorps xmm1, xmm1; ret

    const site_start: usize = text_base + 0xc0;
    var pos: usize = site_start;

    // 1. mov ecx, 0x30; call alloc_rva
    bytes[pos..][0..5].* = "\xb9\x30\x00\x00\x00".*;
    pos += 5;
    bytes[pos] = x86.CALL_REL32_OPCODE;
    const alloc_disp: i32 = @as(i32, @intCast(alloc_rva)) - @as(i32, @intCast(site_rva + (pos - site_start) + 5));
    std.mem.writeInt(i32, bytes[pos + 1 ..][0..4], alloc_disp, .little);
    pos += 5;

    // 2. mov [rbp - 0x40], rax; mov dword [rbp - 0x30], 41; mov qword [rbp - 0x28], 47
    bytes[pos..][0..4].* = "\x48\x89\x45\xc0".*;
    pos += 4;
    bytes[pos..][0..7].* = "\xc7\x45\xd0\x29\x00\x00\x00".*;
    pos += 7;
    bytes[pos..][0..8].* = "\x48\xc7\x45\xd8\x2f\x00\x00\x00".*;
    pos += 8;

    // 3. movaps xmm0, [rip + disp]; movups [rax], xmm0
    bytes[pos..][0..3].* = "\x0f\x28\x05".*;
    const xmm0_disp: i32 = @as(i32, 0x2000) - @as(i32, @intCast(site_rva + (pos - site_start) + 7));
    std.mem.writeInt(i32, bytes[pos + 3 ..][0..4], xmm0_disp, .little);
    pos += 7;
    bytes[pos..][0..3].* = "\x0f\x11\x00".*;
    pos += 3;

    // 4. movaps xmm1, [rip + disp]; movups [rax + 16], xmm1
    bytes[pos..][0..3].* = "\x0f\x28\x0d".*;
    const xmm1_disp: i32 = @as(i32, 0x2010) - @as(i32, @intCast(site_rva + (pos - site_start) + 7));
    std.mem.writeInt(i32, bytes[pos + 3 ..][0..4], xmm1_disp, .little);
    pos += 7;
    bytes[pos..][0..4].* = "\x0f\x11\x48\x10".*;
    pos += 4;

    // 5. mov rcx, [rip + disp] / qword tail: mov rax, [rip]; mov [rax+32]... wait: use mov rax, [rip] -> 8 bytes + byte + nul
    // mov eax, [rip+0x2020]; mov [rcx+32], eax -> no, buffer_in_rax is true, so mov ecx, [rip]; mov [rax+32], ecx; mov eax, [rip]; mov [rax+36], eax; movzx ecx, byte [rip]; mov [rax+40], cl; mov byte [rax+41], 0
    bytes[pos..][0..2].* = "\x8b\x0d".*;
    const d1_disp: i32 = @as(i32, 0x2020) - @as(i32, @intCast(site_rva + (pos - site_start) + 6));
    std.mem.writeInt(i32, bytes[pos + 2 ..][0..4], d1_disp, .little);
    pos += 6;
    bytes[pos..][0..3].* = "\x89\x48\x20".*;
    pos += 3;
    bytes[pos..][0..2].* = "\x8b\x0d".*;
    const d2_disp: i32 = @as(i32, 0x2024) - @as(i32, @intCast(site_rva + (pos - site_start) + 6));
    std.mem.writeInt(i32, bytes[pos + 2 ..][0..4], d2_disp, .little);
    pos += 6;
    bytes[pos..][0..3].* = "\x89\x48\x24".*;
    pos += 3;
    bytes[pos..][0..3].* = "\x0f\xb6\x0d".*;
    const b_disp: i32 = @as(i32, 0x2028) - @as(i32, @intCast(site_rva + (pos - site_start) + 7));
    std.mem.writeInt(i32, bytes[pos + 3 ..][0..4], b_disp, .little);
    pos += 7;
    bytes[pos..][0..3].* = "\x88\x48\x28".*;
    pos += 3;
    bytes[pos..][0..4].* = "\xc6\x40\x29\x00".*;
    pos += 4;

    // 6. lea rdx, [rbp - 0x40]; mov rcx, rbx; call helper_rva; inline tidy; ret
    bytes[pos..][0..4].* = "\x48\x8d\x55\xc0".*;
    pos += 4;
    bytes[pos..][0..3].* = "\x48\x8b\xcb".*;
    pos += 3;
    bytes[pos] = x86.CALL_REL32_OPCODE;
    const helper_disp: i32 = @as(i32, @intCast(helper_rva)) - @as(i32, @intCast(site_rva + (pos - site_start) + 5));
    std.mem.writeInt(i32, bytes[pos + 1 ..][0..4], helper_disp, .little);
    pos += 5;
    bytes[pos..][0..4].* = "\x48\x8b\x55\xd8".*;
    pos += 4;
    bytes[pos..][0..4].* = "\x48\x83\xfa\x0f".*;
    pos += 4;
    bytes[pos..][0..2].* = "\x76\x17".*;
    pos += 2;
    bytes[pos..][0..3].* = "\x48\xff\xc2".*;
    pos += 3;
    bytes[pos..][0..4].* = "\x48\x8b\x4d\xc0".*;
    pos += 4;
    bytes[pos..][0..7].* = "\x48\x81\xfa\x00\x10\x00\x00".*;
    pos += 7;
    bytes[pos..][0..2].* = "\x72\x04".*;
    pos += 2;
    bytes[pos..][0..4].* = "\x48\x83\xc2\x27".*;
    pos += 4;
    bytes[pos] = x86.CALL_REL32_OPCODE;
    const free_disp: i32 = @as(i32, @intCast(helper_rva)) - @as(i32, @intCast(site_rva + (pos - site_start) + 5));
    std.mem.writeInt(i32, bytes[pos + 1 ..][0..4], free_disp, .little);
    pos += 5;
    bytes[pos] = 0xc3;
    pos += 1;

    const rdata_hdr = std.mem.indexOf(u8, bytes[0..512], ".rdata\x00\x00").?;
    std.mem.writeInt(u32, bytes[rdata_hdr + 8 ..][0..4], 64, .little);
    std.mem.writeInt(u32, bytes[rdata_hdr + 16 ..][0..4], 64, .little);
    const text_hdr = std.mem.indexOf(u8, bytes[0..512], ".text\x00\x00\x00").?;
    std.mem.writeInt(u32, bytes[text_hdr + 8 ..][0..4], @intCast(pos - text_base), .little);
    std.mem.writeInt(u32, bytes[text_hdr + 16 ..][0..4], @intCast(pos - text_base), .little);
    std.mem.writeInt(u32, bytes[text_hdr + 20 ..][0..4], text_base, .little);

    const strings = layout.Section{ .address = 0x2000, .offset = 512, .size = 64 };
    const collect = struct {
        fn empty(_: std.mem.Allocator, _: []const u8, _: *std.ArrayList(branches.DirectBranch)) !void {}
    }.empty;
    var branches_index: branches.BranchIndex = .{ .collect = collect };
    defer branches_index.deinit(allocator);
    const found = try find(
        allocator,
        &branches_index,
        &bytes,
        strings,
        null,
    );
    defer {
        for (found) |item| allocator.free(item.original);
        allocator.free(found);
    }
    try std.testing.expectEqual(@as(usize, 1), found.len);
    try std.testing.expectEqualStrings(original, found[0].original);
}
