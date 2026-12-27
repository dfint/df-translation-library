//! Copies verified short Win64 string objects from the PE translation section.

const std = @import("std");
const Dictionary = @import("../../dictionary/Dictionary.zig");
const assembled = @import("../common/assembled_strings.zig");
const BranchIndex = @import("../common/branch_index.zig").BranchIndex;
const layout = @import("../common/executable_layout.zig");
const x86_constants = @import("../x86/x86_constants.zig");
const decoder = @import("../x86/x86_decoder.zig");
const encoder = @import("../x86/x86_encoder.zig");
const registers = @import("../x86/x86_registers.zig");
const pe = @import("pe.zig");
const pe_heap_copy = @import("pe_heap_copy.zig");
const Gpr = registers.Gpr;
const Xmm = registers.Xmm;

pub const PAYLOAD_SIZE = 16;
pub const JMP_REL32_SIZE: usize = 5;
const CONSUMER_PROLOGUE =
    "\x40\x53" ++ // rex push rbx
    "\x56" ++ // push rsi
    "\x57" ++ // push rdi
    "\x48\x83\xec\x50" ++ // sub rsp, 0x50
    "\x48\x8b\x05"; // mov rax, QWORD PTR [rip + disp32] (operand follows)
const CONSUMER_STRING_USE =
    "\x48\x33\xc4" ++ // xor rax, rsp
    "\x48\x89\x44\x24\x40" ++ // mov QWORD PTR [rsp+0x40], rax
    "\x49\x63\xd9" ++ // movsxd rbx, r9d
    "\x48\x8b\xf9" ++ // mov rdi, rcx
    "\x48\x83\x7a\x10\x00"; // cmp QWORD PTR [rdx+0x10], 0x0

/// Recognized PE inline stack-string construction candidate.
pub const Candidate = struct {
    address: u64,
    file_offset: usize,
    span: usize,
    base_register: u8 = Gpr.rbp.slot(),
    slot: i64 = 0,
    original: [PAYLOAD_SIZE - 1]u8,
    original_len: u8,
    store: [8]u8,
    store_len: usize,
    size_field: [12]u8,
    size_field_len: usize,
    capacity_field: [12]u8,
    capacity_field_len: usize,
    heap_constructor: ?u64 = null,
    hoisted_header: bool = false,
    packed_header: bool = false,
    preserve_r8: bool = true,
    zero_xmm0: bool = true,
    blocked: bool = false,
};

const Memory = struct { displacement: i64, end: usize };

/// Decodes an RBP-relative operand with an eight- or 32-bit displacement.
fn memory(code: []const u8, prefix: []const u8, register: u8) ?Memory {
    if (code.len <= prefix.len or !std.mem.startsWith(u8, code, prefix)) return null;
    const modrm = code[prefix.len];
    if (modrm & 0x3f != (register << 3) | 5) return null;
    const displacement = code[prefix.len + 1 ..];
    return switch (modrm >> 6) {
        1 => if (displacement.len >= 1) .{ .displacement = @as(i8, @bitCast(displacement[0])), .end = prefix.len +
            2 } else null,
        2 => if (displacement.len >= 4) .{
            .displacement = std.mem.readInt(i32, displacement[0..4], .little),
            .end = prefix.len + 5,
        } else null,
        else => null,
    };
}

/// Encodes `movups [base + slot], xmm0` into `buf` and returns the slice length.
fn encodeXmm0Store(base_register: u8, slot: i64, buf: *[8]u8) ?usize {
    const disp = std.math.cast(i32, slot) orelse return null;
    buf[0] = 0x0f;
    buf[1] = 0x11;
    if (std.math.cast(i8, disp)) |d8| {
        if (base_register == Gpr.rsp.slot()) {
            buf[2] = 0x44;
            buf[3] = 0x24;
            buf[4] = @bitCast(d8);
            return 5;
        }
        buf[2] = 0x45;
        buf[3] = @bitCast(d8);
        return 4;
    }
    if (base_register == Gpr.rsp.slot()) {
        buf[2] = 0x84;
        buf[3] = 0x24;
        std.mem.writeInt(i32, buf[4..8], disp, .little);
        return 8;
    }
    buf[2] = 0x85;
    std.mem.writeInt(i32, buf[3..7], disp, .little);
    return 7;
}

/// Matches a hoisted-header SSO arm starting directly with `mov qword/dword [base+slot+16], len`.
fn matchHoistedHeader(code: []const u8, address: u64, file_offset: usize) ?Candidate {
    const is_qword = code.len >= 8 and code[0] == 0x48 and code[1] == 0xc7 and (code[2] & 0x38) == 0;
    const is_dword = code.len >= 7 and code[0] == 0xc7 and (code[1] & 0x38) == 0;
    if (!is_qword and !is_dword) return null;
    const field = decoder.decode(code, address) catch return null;
    if (field.flow != .next or !field.effects.writes_memory or
        (field.effects.memory_base != Gpr.rbp.slot() and field.effects.memory_base != Gpr.rsp.slot()) or
        (field.effects.memory_width != @sizeOf(u64) and field.effects.memory_width != @sizeOf(u32)) or
        !field.effects.immediate_source or field.immediates[0] == null or
        field.length > 12) return null;
    const value = field.immediates[0].?.value;
    if (value <= 0 or value >= PAYLOAD_SIZE) return null;
    const slot = field.effects.displacement - PAYLOAD_SIZE;
    var candidate: Candidate = .{
        .address = address,
        .file_offset = file_offset,
        .span = field.length,
        .base_register = field.effects.memory_base,
        .slot = slot,
        .original = @splat(0),
        .original_len = @intCast(value),
        .store = @splat(0),
        .store_len = 0,
        .size_field = @splat(0),
        .size_field_len = field.length,
        .capacity_field = @splat(0),
        .capacity_field_len = 0,
        .hoisted_header = true,
        .preserve_r8 = false,
        .zero_xmm0 = false,
    };
    candidate.store_len = encodeXmm0Store(candidate.base_register, slot, &candidate.store) orelse return null;
    @memcpy(candidate.size_field[0..field.length], code[0..field.length]);
    return candidate;
}

/// Encodes `mov qword [base + disp], imm32` into `buf` and returns the slice length.
fn encodeQwordImm32Store(base_register: u8, disp_i64: i64, imm: u32, buf: *[12]u8) ?usize {
    const disp = std.math.cast(i32, disp_i64) orelse return null;
    if (std.math.cast(i8, disp)) |d8| {
        if (base_register == Gpr.rsp.slot()) {
            const inst = encoder.movImmediate(.rsp, d8, imm);
            @memcpy(buf[0..inst.len], &inst);
            return inst.len;
        }
        const inst = encoder.movImmediate(.rbp, d8, imm);
        @memcpy(buf[0..inst.len], &inst);
        return inst.len;
    }
    if (base_register == Gpr.rsp.slot()) {
        const inst = encoder.movImmediate(.rsp, disp, imm);
        @memcpy(buf[0..inst.len], &inst);
        return inst.len;
    }
    const inst = encoder.movImmediate(.rbp, disp, imm);
    @memcpy(buf[0..inst.len], &inst);
    return inst.len;
}

/// Matches the inline MSVC string object and recovers its four- or eight-byte contents.
fn matchHeader(
    code: []const u8,
    address: u64,
    file_offset: usize,
    data: []const u8,
    data_address: u64,
) ?struct { candidate: Candidate, clobbered_xmms: u32 } {
    var cursor: usize = if (code.len >= 4 and code[0] == 0x40 and
        std.mem.startsWith(u8, code[1..], x86_constants.XORPS_XMM0_XMM0))
        4
    else if (std.mem.startsWith(u8, code, x86_constants.XORPS_XMM0_XMM0))
        x86_constants.XORPS_XMM0_XMM0.len
    else
        return null;
    if (cursor >= code.len) return null;
    const storage = decoder.decode(code[cursor..], address + cursor) catch return null;
    if (storage.flow != .next or !storage.effects.writes_memory or
        storage.vector.store_register != Xmm.xmm0.slot() or
        storage.effects.memory_width != PAYLOAD_SIZE or
        (storage.effects.memory_base != Gpr.rbp.slot() and storage.effects.memory_base != Gpr.rsp.slot()) or
        storage.length > 8) return null;
    var candidate: Candidate = .{
        .address = address,
        .file_offset = file_offset,
        .span = 0,
        .base_register = storage.effects.memory_base,
        .slot = storage.effects.displacement,
        .original = @splat(0),
        .original_len = 0,
        .store = @splat(0),
        .store_len = storage.length,
        .size_field = @splat(0),
        .size_field_len = 0,
        .capacity_field = @splat(0),
        .capacity_field_len = 0,
    };
    @memcpy(candidate.store[0..storage.length], code[cursor..][0..storage.length]);
    cursor += storage.length;
    if (cursor >= code.len) return null;

    const first = decoder.decode(code[cursor..], address + cursor) catch return null;
    if (first.flow == .next and first.rip_relative_address != null and first.vector.load_register != 0) {
        const target = first.rip_relative_address.?;
        if (target < data_address or target - data_address > data.len or
            16 > data.len - (target - data_address)) return null;
        const header_off: usize = @intCast(target - data_address);
        const size = std.mem.readInt(u64, data[header_off..][0..8], .little);
        const cap = std.mem.readInt(u64, data[header_off + 8 ..][0..8], .little);
        if (size == 0 or size >= PAYLOAD_SIZE or cap != PAYLOAD_SIZE - 1) return null;
        cursor += first.length;
        if (cursor >= code.len) return null;
        const store = decoder.decode(code[cursor..], address + cursor) catch return null;
        if (store.flow != .next or !store.effects.writes_memory or
            store.effects.memory_base != candidate.base_register or
            store.effects.displacement != candidate.slot + PAYLOAD_SIZE or
            store.effects.memory_width != PAYLOAD_SIZE or
            store.vector.store_register != first.vector.load_register) return null;
        cursor += store.length;
        candidate.original_len = @intCast(size);
        candidate.packed_header = true;
        candidate.size_field_len = encodeQwordImm32Store(
            candidate.base_register,
            candidate.slot + PAYLOAD_SIZE,
            @intCast(size),
            &candidate.size_field,
        ) orelse return null;
        candidate.capacity_field_len = encodeQwordImm32Store(
            candidate.base_register,
            candidate.slot + PAYLOAD_SIZE + @sizeOf(u64),
            PAYLOAD_SIZE - 1,
            &candidate.capacity_field,
        ) orelse return null;
        candidate.span = cursor;
        return .{ .candidate = candidate, .clobbered_xmms = Xmm.xmm0.mask() | first.vector.written };
    }

    for (0..2) |_| {
        if (cursor >= code.len) return null;
        const field = decoder.decode(code[cursor..], address + cursor) catch return null;
        if (field.flow != .next or !field.effects.writes_memory or
            field.effects.memory_base != candidate.base_register or
            (field.effects.memory_width != @sizeOf(u64) and field.effects.memory_width != @sizeOf(u32)) or
            !field.effects.immediate_source or field.immediates[0] == null or
            field.length > candidate.size_field.len) return null;
        const value = field.immediates[0].?.value;
        if (field.effects.displacement == candidate.slot + PAYLOAD_SIZE and
            value > 0 and value < PAYLOAD_SIZE and candidate.size_field_len == 0)
        {
            candidate.original_len = @intCast(value);
            candidate.size_field_len = field.length;
            @memcpy(candidate.size_field[0..field.length], code[cursor..][0..field.length]);
        } else if (field.effects.displacement == candidate.slot + PAYLOAD_SIZE + @sizeOf(u64) and
            field.effects.memory_width == @sizeOf(u64) and
            value == PAYLOAD_SIZE - 1 and candidate.capacity_field_len == 0)
        {
            candidate.capacity_field_len = field.length;
            @memcpy(candidate.capacity_field[0..field.length], code[cursor..][0..field.length]);
        } else return null;
        cursor += field.length;
    }
    if (candidate.original_len == 0 or candidate.capacity_field_len == 0) return null;
    candidate.span = cursor;
    return .{ .candidate = candidate, .clobbered_xmms = Xmm.xmm0.mask() };
}

/// Returns the minimum byte span needed to rewrite an inline copy.
fn minInlineSpan(candidate: Candidate) usize {
    return 7 + candidate.store_len + candidate.size_field_len + candidate.capacity_field_len +
        (if (candidate.zero_xmm0) x86_constants.XORPS_XMM0_XMM0.len else @as(usize, 0));
}

/// Decodes the original immediate-only string forms.
fn match(code: []const u8, address: u64, file_offset: usize) ?struct {
    candidate: Candidate,
    clobbered_gprs: u16,
} {
    const header = matchHeader(
        code,
        address,
        file_offset,
        &.{},
        0,
    ) orelse return null;
    var candidate = header.candidate;
    var cursor = candidate.span;
    var clobbered_gprs: u16 = 0;
    if (candidate.original_len == 4) {
        if (cursor >= code.len) return null;
        const store = decoder.decode(code[cursor..], address + cursor) catch return null;
        if (store.flow != .next or !store.effects.writes_memory or
            store.effects.memory_base != candidate.base_register or
            store.effects.displacement != candidate.slot or
            store.effects.memory_width != 4 or !store.effects.immediate_source or
            store.immediates[0] == null) return null;
        std.mem.writeInt(u32, candidate.original[0..4], @truncate(@as(u64, @bitCast(store.immediates[0].?.value))), .little);
        cursor += store.length;
    } else if (candidate.original_len == 8) {
        if (cursor >= code.len) return null;
        const load = decoder.decode(code[cursor..], address + cursor) catch return null;
        if (load.flow != .next or load.effects.destination_register != Gpr.rax.slot() or
            !load.effects.immediate_source or load.immediates[0] == null or load.length != 10) return null;
        clobbered_gprs |= Gpr.rax.mask();
        std.mem.writeInt(u64, candidate.original[0..8], @bitCast(load.immediates[0].?.value), .little);
        cursor += load.length;
        if (cursor >= code.len) return null;
        const store = decoder.decode(code[cursor..], address + cursor) catch return null;
        if (store.flow != .next or !store.effects.writes_memory or
            store.effects.memory_base != candidate.base_register or
            store.effects.displacement != candidate.slot or
            store.effects.memory_width != 8 or store.effects.source_register != Gpr.rax.slot()) return null;
        cursor += store.length;
    } else return null;
    if (cursor >= code.len) return null;
    const nul = decoder.decode(code[cursor..], address + cursor) catch return null;
    if (nul.flow != .next or !nul.effects.writes_memory or
        nul.effects.memory_base != candidate.base_register or
        nul.effects.displacement != candidate.slot + candidate.original_len or
        nul.effects.memory_width != 1 or !nul.effects.immediate_source or
        nul.immediates[0] == null or nul.immediates[0].?.value != 0) return null;
    candidate.span = cursor + nul.length;
    if (candidate.span < minInlineSpan(candidate)) return null;
    if (std.mem.indexOfScalar(u8, candidate.original[0..candidate.original_len], 0) != null) return null;
    return .{ .candidate = candidate, .clobbered_gprs = clobbered_gprs };
}

const FragmentScan = struct {
    allocator: std.mem.Allocator,
    data: []const u8,
    data_address: u64,
    dictionary: ?*const Dictionary,
    matches: *std.ArrayList(assembled.Match),
};

/// Finds a verified NUL store after writes confined to the in-place MSVC buffer.
fn fragmentEnd(code: []const u8, address: u64, candidate: Candidate, clobbered_gprs: *u16) ?usize {
    var cursor = candidate.span;
    clobbered_gprs.* = 0;
    for (0..16) |_| {
        if (cursor >= code.len) return null;
        const instruction = decoder.decode(code[cursor..], address + cursor) catch return null;
        const effects = instruction.effects;
        cursor += instruction.length;
        if (instruction.flow != .next) return null;
        if (effects.writes_memory) {
            if (effects.memory_base != candidate.base_register or effects.displacement < candidate.slot or
                effects.displacement + effects.memory_width > candidate.slot + PAYLOAD_SIZE or
                effects.registers_written != 0 or
                !(effects.immediate_source or effects.source_register == Gpr.rax.slot() or
                    instruction.vector.store_register == Xmm.xmm0.slot())) return null;
            if (effects.memory_width == 1 and effects.displacement == candidate.slot + candidate.original_len and
                effects.immediate_source and instruction.immediates[0].?.value == 0) return cursor;
        } else {
            if (effects.registers_written & ~Gpr.rax.mask() != 0 or
                instruction.vector.written & ~Xmm.xmm0.mask() != 0) return null;
            clobbered_gprs.* |= effects.registers_written;
            const scalar = effects.destination_register == Gpr.rax.slot();
            const rip_load = instruction.rip_relative_address != null and
                (scalar or instruction.vector.load_register == Xmm.xmm0.slot());
            if (!rip_load and !(scalar and effects.immediate_source)) return null;
        }
    }
    return null;
}

/// Reconstructs scalar and SIMD fragments using the same byte tracker as ELF.
fn matchFragments(
    code: []const u8,
    address: u64,
    file_offset: usize,
    scan: FragmentScan,
    hoisted: bool,
) !?struct {
    candidate: Candidate,
    clobbered_gprs: u16,
    clobbered_xmms: u32,
} {
    var clobbered_xmms: u32 = Xmm.xmm0.mask();
    var candidate = if (hoisted)
        matchHoistedHeader(code, address, file_offset) orelse return null
    else blk: {
        const header = matchHeader(
            code,
            address,
            file_offset,
            scan.data,
            scan.data_address,
        ) orelse return null;
        clobbered_xmms = header.clobbered_xmms;
        break :blk header.candidate;
    };
    var clobbered_gprs: u16 = 0;
    const end = fragmentEnd(code, address, candidate, &clobbered_gprs) orelse return null;
    if (end < minInlineSpan(candidate)) return null;
    scan.matches.clearRetainingCapacity();
    try assembled.scanCode(
        scan.allocator,
        code[candidate.span..end],
        address + candidate.span,
        scan.data,
        scan.data_address,
        scan.dictionary,
        scan.matches,
    );
    var matched = false;
    for (scan.matches.items) |entry| {
        if (entry.base_register_slot != candidate.base_register or entry.displacement != candidate.slot or
            entry.text.len != candidate.original_len or !entry.terminated) continue;
        if (matched and !std.mem.eql(u8, candidate.original[0..candidate.original_len], entry.text)) return null;
        @memcpy(candidate.original[0..entry.text.len], entry.text);
        matched = true;
    }
    if (!matched) return null;
    candidate.span = end;
    return .{ .candidate = candidate, .clobbered_gprs = clobbered_gprs, .clobbered_xmms = clobbered_xmms };
}

/// Confirms the same stack object is passed to the recognized Win64 text consumer.
pub fn verifyConsumer(executable: []const u8, tail: []const u8, address: u64, slot: i64) !bool {
    const zero_r9 = "\x45\x33\xc9";
    if (!std.mem.startsWith(u8, tail, zero_r9)) return false;
    var cursor: usize = zero_r9.len;
    const object = memory(tail[cursor..], x86_constants.LEA_QWORD_PREFIX, 2) orelse return false;
    if (object.displacement != slot) return false;
    cursor += object.end;
    if (tail.len - cursor < 12 or !std.mem.startsWith(u8, tail[cursor..], encoder.leaRipPrefix(.rcx)))
        return false;
    cursor += 7;
    const call = decoder.decode(tail[cursor..], address + cursor) catch return false;
    if (call.flow != .call) return false;
    const code = (try pe.codeAt(executable, call.branch_target orelse return false)) orelse return false;
    return isTextConsumer(code);
}

const STRING_DESTRUCTOR_PREFIX =
    "\x40\x53" ++ // rex push rbx
    "\x48\x83\xec\x20" ++ // sub rsp, 0x20
    "\x48\x8b\x51\x18" ++ // mov rdx, [rcx+0x18]
    "\x48\x8b\xd9" ++ // mov rbx, rcx
    "\x48\x83\xfa\x0f" ++ // cmp rdx, 15
    "\x76\x2c" ++ // jbe inline_cleanup
    "\x48\x8b\x09" ++ // mov rcx, [rcx]
    "\x48\xff\xc2" ++ // inc rdx
    "\x48\x81\xfa\x00\x10\x00\x00" ++ // cmp rdx, 0x1000
    "\x72\x18"; // jb ordinary_delete
const RENDER_CALL_SETUP_SIZE = 3;
const DESTRUCTOR_CALL_OFFSET = STRING_DESTRUCTOR_PREFIX.len + 24;

/// Confirms the call target matches the MSVC std::string capacity-based destructor.
pub fn isStringDestructor(executable: []const u8, target: u64) !bool {
    const destructor = (try pe.codeAt(executable, target)) orelse return false;
    return destructor.len > DESTRUCTOR_CALL_OFFSET and
        std.mem.startsWith(u8, destructor, STRING_DESTRUCTOR_PREFIX) and
        destructor[DESTRUCTOR_CALL_OFFSET] == x86_constants.CALL_REL32_OPCODE;
}

/// Checks the immediate renderer cleanup against the object's capacity-based destructor.
pub fn verifiesHeapCleanup(executable: []const u8, code: []const u8, address: u64, slot: i64) !bool {
    if (code.len < RENDER_CALL_SETUP_SIZE) return false;
    const argument = memory(code[RENDER_CALL_SETUP_SIZE..], x86_constants.LEA_QWORD_PREFIX, 2) orelse return false;
    const call_end = RENDER_CALL_SETUP_SIZE + argument.end + 7 + 5;
    if (code.len <= call_end) return false;
    const cleanup = call_end + @as(usize, @intFromBool(code[call_end] == x86_constants.NOP_OPCODE));
    var cleanup_code = code[cleanup..];
    var cleanup_addr = address + cleanup;
    const maybe_jump = decoder.decode(cleanup_code, cleanup_addr) catch return false;
    if (maybe_jump.flow == .jump) {
        const target = maybe_jump.branch_target orelse return false;
        cleanup_code = (try pe.codeAt(executable, target)) orelse return false;
        cleanup_addr = target;
    }
    const object = memory(cleanup_code, x86_constants.LEA_QWORD_PREFIX, 1) orelse return false;
    if (object.displacement != slot) return false;
    const call = decoder.decode(cleanup_code[object.end..], cleanup_addr + object.end) catch return false;
    if (call.flow != .call) return false;
    return isStringDestructor(executable, call.branch_target orelse return false);
}

/// Recognizes the shared Win64 text rendering consumer.
pub fn isTextConsumer(code: []const u8) bool {
    const check_offset = CONSUMER_PROLOGUE.len + @sizeOf(i32);
    return std.mem.startsWith(u8, code, CONSUMER_PROLOGUE) and code.len >= check_offset and
        std.mem.startsWith(u8, code[check_offset..], CONSUMER_STRING_USE);
}

/// Checks the candidate against decoded boundaries starting at a known function entry.
fn startsAtInstruction(code: []const u8, address: u64, target: u64) bool {
    const distance = target - address;
    var offset: usize = 0;
    while (offset < distance) {
        if (offset >= code.len) return false;
        const instruction = decoder.decode(code[offset..], address + offset) catch return false;
        offset += instruction.length;
    }
    return offset == distance;
}

/// Checks whether a ModR/M memory operand at `modrm_offset` addresses `[base_register + expected_disp]`.
fn matchesBaseSlotMemory(
    code: []const u8,
    modrm_offset: usize,
    base_register: u8,
    expected_disp: i64,
    expected_reg: u8,
) bool {
    if (modrm_offset >= code.len) return false;
    const modrm = code[modrm_offset];
    const mod_bits = (modrm >> 6) & 3;
    if ((modrm >> 3) & 7 != expected_reg) return false;
    const rm = modrm & 7;
    var disp_offset = modrm_offset + 1;
    if (base_register == Gpr.rsp.slot()) {
        if (rm != 4 or disp_offset >= code.len or code[disp_offset] != 0x24) return false;
        disp_offset += 1;
    } else if (base_register == Gpr.rbp.slot()) {
        if (rm != 5) return false;
    } else return false;
    const disp: i64 = switch (mod_bits) {
        1 => if (disp_offset < code.len) @as(i8, @bitCast(code[disp_offset])) else return false,
        2 => if (disp_offset + 4 <= code.len) std.mem.readInt(i32, code[disp_offset..][0..4], .little) else return false,
        else => return false,
    };
    return disp == expected_disp;
}

/// Confirms a join block reads the stack object via `cmp [base+slot+24], 15; cmova rdx, [base+slot]; mov r8, [base+slot+16]`
/// after overwriting any clobbered `clobbered_gprs` and `clobbered_xmms`.
fn reachesCmovaStringAssign(
    executable: []const u8,
    tail: []const u8,
    address: u64,
    base_register: u8,
    slot: i64,
    clobbered_gprs: u16,
    clobbered_xmms: u32,
) !bool {
    var pending_gprs = clobbered_gprs;
    var pending_xmms = clobbered_xmms;
    var cursor: usize = 0;
    var saw_lea = false;
    var saw_cmp = false;
    var saw_cmova = false;
    var saw_len = false;
    for (0..24) |_| {
        if (cursor >= tail.len) return false;
        const step = decoder.decode(tail[cursor..], address + cursor) catch return false;
        if (step.effects.registers_read & pending_gprs != 0) return false;
        if (step.vector.read & pending_xmms != 0) {
            const self_zero = tail.len - cursor >= 3 and tail[cursor] == 0x0f and
                tail[cursor + 1] == 0x57 and (tail[cursor + 2] & 0xc0) == 0xc0 and
                ((tail[cursor + 2] >> 3) & 7) == (tail[cursor + 2] & 7);
            if (!self_zero) return false;
            pending_xmms &= ~(@as(u32, 1) << @intCast(tail[cursor + 2] & 7));
        }
        pending_gprs &= ~step.effects.registers_fully_written;
        pending_xmms &= ~step.vector.fully_written;

        if (step.flow == .call) {
            if (saw_lea and saw_cmp and saw_cmova and saw_len and
                (pending_gprs & ~Gpr.maskOf(&.{ .r10, .r11, .rax })) == 0 and pending_xmms == 0)
            {
                const target = step.branch_target orelse return false;
                const body = (try pe.codeAt(executable, target)) orelse return false;
                return std.mem.startsWith(u8, body, pe.STRING_ASSIGN_PREFIX);
            }
            if ((pending_gprs & ~Gpr.maskOf(&.{ .r10, .r11, .rax })) != 0 or pending_xmms != 0 or
                saw_lea or saw_cmova or saw_len)
            {
                return false;
            }
            pending_gprs &= ~Gpr.maskOf(&.{ .r10, .r11, .rax });
            cursor += step.length;
            continue;
        }
        if (step.flow != .next) return false;

        var recognized_rdx_write = false;
        var recognized_r8_write = false;
        if (step.effects.base_address) |base_addr| {
            if (step.effects.destination_register == Gpr.rdx.slot() and
                base_addr.register == base_register and base_addr.displacement == slot)
            {
                saw_lea = true;
                recognized_rdx_write = true;
            }
        }
        if (step.length >= 6 and tail[cursor] == 0x48 and tail[cursor + 1] == 0x83 and
            (tail[cursor + 2] & 0x38) == 0x38 and step.immediates[0] != null and
            step.immediates[0].?.value == PAYLOAD_SIZE - 1 and
            matchesBaseSlotMemory(
                tail[cursor..][0..step.length],
                2,
                base_register,
                slot + PAYLOAD_SIZE + @sizeOf(u64),
                7,
            ))
        {
            saw_cmp = true;
        } else if (saw_cmp and !saw_cmova and step.length >= 6 and tail[cursor] == 0x48 and
            tail[cursor + 1] == 0x0f and tail[cursor + 2] == 0x47 and
            step.effects.destination_register == Gpr.rdx.slot() and
            matchesBaseSlotMemory(
                tail[cursor..][0..step.length],
                3,
                base_register,
                slot,
                2,
            ))
        {
            saw_cmova = true;
            recognized_rdx_write = true;
        } else if (step.effects.source_memory) |mem| {
            if (mem.base == base_register and mem.width == 8 and
                mem.displacement == slot + PAYLOAD_SIZE and
                step.effects.destination_register == Gpr.r8.slot())
            {
                saw_len = true;
                recognized_r8_write = true;
            }
        }
        if (!recognized_rdx_write and (saw_lea or saw_cmova) and
            step.effects.registers_written & Gpr.rdx.mask() != 0) return false;
        if (!recognized_r8_write and saw_len and
            step.effects.registers_written & Gpr.r8.mask() != 0) return false;
        cursor += step.length;
    }
    return false;
}

/// Finds recognized complete SSO initializers and checks their control-flow entries.
/// Supply an arena allocator when scanning without a dictionary.
pub fn find(
    allocator: std.mem.Allocator,
    branches: *BranchIndex,
    executable: []const u8,
    strings: layout.Section,
    dictionary: ?*const Dictionary,
) ![]Candidate {
    const text = (try pe.namedCodeSection(executable, ".text")) orelse return allocator.alloc(Candidate, 0);
    const code = executable[text.offset..][0..text.size];
    var candidates: std.ArrayList(Candidate) = .empty;
    errdefer candidates.deinit(allocator);
    var matches: std.ArrayList(assembled.Match) = .empty;
    defer matches.deinit(allocator);
    const scan: FragmentScan = .{
        .allocator = allocator,
        .data = executable[strings.offset..][0..strings.size],
        .data_address = strings.address,
        .dictionary = dictionary,
        .matches = &matches,
    };
    var constructor: ?u64 = null;
    var searched_constructor = false;
    var cursor: usize = 0;
    while (cursor < code.len) {
        const is_xorps = std.mem.startsWith(u8, code[cursor..], x86_constants.XORPS_XMM0_XMM0) or
            (cursor + 4 <= code.len and code[cursor] == 0x40 and
                std.mem.startsWith(u8, code[cursor + 1 ..], x86_constants.XORPS_XMM0_XMM0));
        const is_hoisted = !is_xorps and
            ((cursor + 8 <= code.len and code[cursor] == 0x48 and code[cursor + 1] == 0xc7 and (code[cursor + 2] & 0x38) == 0) or
                (cursor + 7 <= code.len and code[cursor] == 0xc7 and (code[cursor + 1] & 0x38) == 0));
        if (!is_xorps and !is_hoisted) {
            cursor += 1;
            continue;
        }
        const offset = cursor;
        const address = text.address + offset;
        const file_offset = text.offset + offset;
        var clobbered_gprs: u16 = 0;
        var clobbered_xmms: u32 = Xmm.xmm0.mask();
        var candidate = if (is_xorps) (if (match(code[offset..], address, file_offset)) |matched_imm| blk: {
            clobbered_gprs = matched_imm.clobbered_gprs;
            break :blk matched_imm.candidate;
        } else if (try matchFragments(
            code[offset..],
            address,
            file_offset,
            scan,
            false,
        )) |matched_frag| blk: {
            clobbered_gprs = matched_frag.clobbered_gprs;
            clobbered_xmms = matched_frag.clobbered_xmms;
            break :blk matched_frag.candidate;
        } else {
            cursor += 1;
            continue;
        }) else if (try matchFragments(
            code[offset..],
            address,
            file_offset,
            scan,
            true,
        )) |matched_frag| blk: {
            clobbered_gprs = matched_frag.clobbered_gprs;
            clobbered_xmms = matched_frag.clobbered_xmms;
            break :blk matched_frag.candidate;
        } else {
            cursor += 1;
            continue;
        };

        const raw_tail = code[offset + candidate.span ..];
        const raw_tail_addr = candidate.address + candidate.span;
        var verified_cleanup = false;
        if (!candidate.hoisted_header and candidate.base_register == Gpr.rbp.slot() and
            clobbered_xmms == Xmm.xmm0.mask() and
            try verifyConsumer(executable, raw_tail, raw_tail_addr, candidate.slot))
        {
            if (candidate.span < minInlineSpan(candidate)) {
                cursor += 1;
                continue;
            }
            candidate.preserve_r8 = true;
            candidate.zero_xmm0 = true;
            verified_cleanup = try verifiesHeapCleanup(executable, raw_tail, raw_tail_addr, candidate.slot);
        } else {
            const joined = try pe_heap_copy.followJoinJump(executable, raw_tail, raw_tail_addr);
            var tail_written_gprs: u16 = 0;
            if (try pe_heap_copy.reachesWidgetWithCleanup(
                executable,
                joined.code,
                joined.address,
                candidate.base_register,
                candidate.slot,
                clobbered_gprs,
                clobbered_xmms,
                &tail_written_gprs,
            )) {
                candidate.preserve_r8 = (tail_written_gprs & Gpr.r8.mask()) == 0;
                candidate.zero_xmm0 = false;
                const growth_gprs = clobbered_gprs |
                    Gpr.maskOf(&.{ .rax, .rcx, .rdx, .r9, .r10, .r11 }) |
                    (if (candidate.preserve_r8) @as(u16, 0) else Gpr.r8.mask());
                const growth_xmms = clobbered_xmms | 0x3f;
                verified_cleanup = try pe_heap_copy.reachesWidgetWithCleanup(
                    executable,
                    joined.code,
                    joined.address,
                    candidate.base_register,
                    candidate.slot,
                    growth_gprs,
                    growth_xmms,
                    null,
                );
            } else if (try reachesCmovaStringAssign(
                executable,
                joined.code,
                joined.address,
                candidate.base_register,
                candidate.slot,
                clobbered_gprs,
                clobbered_xmms,
            )) {
                candidate.preserve_r8 = false;
                candidate.zero_xmm0 = false;
                verified_cleanup = false;
            } else {
                cursor += 1;
                continue;
            }
        }

        const entry = (try pe.functionStart(executable, candidate.address)) orelse {
            cursor += 1;
            continue;
        };
        const function = (try pe.codeAt(executable, entry)) orelse {
            cursor += 1;
            continue;
        };
        if (!startsAtInstruction(function, entry, candidate.address)) {
            cursor += 1;
            continue;
        }
        const original = candidate.original[0..candidate.original_len];
        const translation_value = if (dictionary) |keys| try keys.get(.{ .original_string = original }) else null;
        if (translation_value) |translation| {
            if (translation.len >= PAYLOAD_SIZE and
                verified_cleanup and
                (candidate.span >= heapSetupSize(candidate) or
                    (candidate.span >= JMP_REL32_SIZE and
                        try pe.supportsStubFrame(executable, candidate.address, null))))
            {
                if (!searched_constructor) {
                    constructor = try pe.findLengthConstructor(executable, text);
                    searched_constructor = true;
                }
                candidate.heap_constructor = constructor;
            }
        }
        try candidates.append(allocator, candidate);
        cursor = offset + candidate.span;
    }
    if (candidates.items.len != 0)
        try branches.markInlineBranchEntries(allocator, executable, Candidate, candidates.items);
    return candidates.toOwnedSlice(allocator);
}

const SAVE_RENDER_R8 = "\x4c\x89\x04\x24"; // mov [rsp], r8
const RESTORE_RENDER_R8 = "\x4c\x8b\x04\x24"; // mov r8, [rsp]
const HEAP_OBJECT_LEA_SIZE = encoder.leaBase(.rcx, .rbp, @as(i32, 0)).len;
const HEAP_SETUP_SIZE = SAVE_RENDER_R8.len + HEAP_OBJECT_LEA_SIZE + 7 +
    encoder.movImm32Prefix(.r8).len + 4 + 5 + RESTORE_RENDER_R8.len;

/// Encodes `lea rcx, [base + slot]` into `buf` and returns the slice written.
fn encodeObjectLea(base_register: u8, slot: i64, buf: *[8]u8) ![]const u8 {
    const disp = std.math.cast(i32, slot) orelse return error.InvalidStringReference;
    if (base_register == Gpr.rsp.slot()) {
        const lea = encoder.leaBase(.rcx, .rsp, disp);
        @memcpy(buf[0..lea.len], &lea);
        return buf[0..lea.len];
    }
    const lea = encoder.leaBase(.rcx, .rbp, disp);
    @memcpy(buf[0..lea.len], &lea);
    return buf[0..lea.len];
}

/// File and virtual bounds of an emitted PE heap-copy stub.
pub const StubTarget = struct {
    address: u64,
    offset: usize,
    size: usize,
};

/// Returns the byte span required by `writeHeap` for `candidate`.
pub fn heapSetupSize(candidate: Candidate) usize {
    const lea_len: usize = if (candidate.base_register == Gpr.rsp.slot())
        encoder.leaBase(.rcx, .rsp, @as(i32, 0)).len
    else
        HEAP_OBJECT_LEA_SIZE;
    const r8_save_len: usize = if (candidate.preserve_r8)
        SAVE_RENDER_R8.len + RESTORE_RENDER_R8.len
    else
        0;
    return r8_save_len + lea_len + 7 + encoder.movImm32Prefix(.r8).len + 4 + 5;
}

/// Returns the out-of-line stub size for `candidate`.
pub fn stubSize(candidate: Candidate) usize {
    return heapSetupSize(candidate) + JMP_REL32_SIZE;
}

/// Writes the heap-constructor call sequence into `out` starting at `base_address`.
fn writeHeapBody(
    out: []u8,
    base_address: u64,
    candidate: Candidate,
    target: u64,
    length: u32,
) !usize {
    const constructor = candidate.heap_constructor orelse return error.InvalidStringReference;
    var lea_buf: [8]u8 = undefined;
    const object_lea = try encodeObjectLea(candidate.base_register, candidate.slot, &lea_buf);
    const object = if (candidate.preserve_r8) SAVE_RENDER_R8.len else 0;
    const payload = object + object_lea.len;
    const size = payload + 7;
    const operand = size + encoder.movImm32Prefix(.r8).len;
    const call = operand + 4;
    const displacement = encoder.ripLeaDisplacement(base_address + payload, target) orelse
        return error.StringReferenceOutOfRange;
    var call_bytes: [5]u8 = undefined;
    try encoder.writeNearCall(&call_bytes, base_address + call, constructor);

    // The verified constructor uses the other three home slots and keeps this spill intact.
    if (candidate.preserve_r8) @memcpy(out[0..SAVE_RENDER_R8.len], SAVE_RENDER_R8);
    @memcpy(out[object..][0..object_lea.len], object_lea);
    const payload_lea = encoder.ripLea(.rdx, displacement);
    @memcpy(out[payload..][0..payload_lea.len], &payload_lea);
    @memcpy(out[size..][0..encoder.movImm32Prefix(.r8).len], encoder.movImm32Prefix(.r8));
    std.mem.writeInt(u32, out[operand..][0..4], length, .little);
    @memcpy(out[call..][0..call_bytes.len], &call_bytes);
    if (candidate.preserve_r8) @memcpy(out[call + call_bytes.len ..][0..RESTORE_RENDER_R8.len], RESTORE_RENDER_R8);
    return call + call_bytes.len + (if (candidate.preserve_r8) RESTORE_RENDER_R8.len else 0);
}

/// Constructs an owned heap string inside the original function and optionally preserves R8.
fn writeHeap(executable: []u8, candidate: Candidate, target: u64, length: u32) !void {
    if (candidate.span < heapSetupSize(candidate)) return error.InvalidStringReference;
    const code = executable[candidate.file_offset..][0..candidate.span];
    var scratch: [64]u8 = undefined;
    const body_len = try writeHeapBody(
        &scratch,
        candidate.address,
        candidate,
        target,
        length,
    );
    @memset(code, x86_constants.NOP_OPCODE);
    @memcpy(code[0..body_len], scratch[0..body_len]);
}

/// Checks whether `writeStub` can encode its detour, payload load, constructor call, and return jump.
pub fn canWriteStub(candidate: Candidate, target: u64, stub_address: u64) bool {
    const constructor = candidate.heap_constructor orelse return false;
    if (candidate.span < JMP_REL32_SIZE) return false;
    var jump: [JMP_REL32_SIZE]u8 = undefined;
    encoder.writeNearJump(&jump, candidate.address, stub_address) catch return false;
    const body_len = heapSetupSize(candidate);
    if (encoder.ripLeaDisplacement(stub_address, target) == null) return false;
    encoder.writeNearCall(&jump, stub_address + body_len - JMP_REL32_SIZE, constructor) catch return false;
    encoder.writeNearJump(&jump, stub_address + body_len, candidate.address + candidate.span) catch return false;
    return true;
}

/// Detours an inline SSO initializer to an out-of-line heap-constructor stub.
pub fn writeStub(
    executable: []u8,
    candidate: Candidate,
    target: u64,
    length: u32,
    stub: StubTarget,
) !void {
    if (candidate.span < JMP_REL32_SIZE or stub.size < stubSize(candidate)) {
        return error.InvalidStringReference;
    }
    var detour: [JMP_REL32_SIZE]u8 = undefined;
    try encoder.writeNearJump(&detour, candidate.address, stub.address);

    const stub_bytes = executable[stub.offset..][0..stub.size];
    @memset(stub_bytes, x86_constants.NOP_OPCODE);
    const body_len = try writeHeapBody(
        stub_bytes,
        stub.address,
        candidate,
        target,
        length,
    );
    var return_jump: [JMP_REL32_SIZE]u8 = undefined;
    try encoder.writeNearJump(&return_jump, stub.address + body_len, candidate.address + candidate.span);
    @memcpy(stub_bytes[body_len..][0..return_jump.len], &return_jump);

    const code = executable[candidate.file_offset..][0..candidate.span];
    @memset(code, x86_constants.NOP_OPCODE);
    @memcpy(code[0..detour.len], &detour);
}

/// Emits the verified heap constructor or replaces the original inline stores.
pub fn write(executable: []u8, candidate: Candidate, target: u64, length: u32) !void {
    if (length >= PAYLOAD_SIZE) return writeHeap(executable, candidate, target, length);
    const displacement = encoder.ripLeaDisplacement(candidate.address, target) orelse
        return error.StringReferenceOutOfRange;
    const code = executable[candidate.file_offset..][0..candidate.span];
    @memset(code, x86_constants.NOP_OPCODE);
    @memcpy(code[0..3], encoder.movXmmRipPrefix(.xmm0, false));
    std.mem.writeInt(i32, code[3..7], displacement, .little);
    var cursor: usize = 7;
    @memcpy(code[cursor..][0..candidate.store_len], candidate.store[0..candidate.store_len]);
    cursor += candidate.store_len;
    @memcpy(code[cursor..][0..candidate.size_field_len], candidate.size_field[0..candidate.size_field_len]);
    cursor += candidate.size_field_len;
    std.mem.writeInt(u32, code[cursor - 4 ..][0..4], length, .little);
    @memcpy(code[cursor..][0..candidate.capacity_field_len], candidate.capacity_field[0..candidate.capacity_field_len]);
    cursor += candidate.capacity_field_len;
    if (candidate.zero_xmm0 and cursor + x86_constants.XORPS_XMM0_XMM0.len <= candidate.span) {
        @memcpy(code[cursor..][0..x86_constants.XORPS_XMM0_XMM0.len], x86_constants.XORPS_XMM0_XMM0);
    }
}

test "pe_inline_copy: matches an inline object and checks its size and capacity fields" {
    const sample = x86_constants.XORPS_XMM0_XMM0 ++ "\x0f\x11\x45\xd8" ++
        "\x48\xc7\x45\xe8\x04\x00\x00\x00\x48\xc7\x45\xf0\x0f\x00\x00\x00" ++
        "\xc7\x45\xd8Test\xc6\x45\xdc\x00";
    const candidate = match(sample, 0x1000, 0).?.candidate;
    try std.testing.expectEqualSlices(u8, "Test", candidate.original[0..candidate.original_len]);
    var output = sample.*;
    try write(&output, candidate, 0x2000, 7);
    const load = try decoder.decode(&output, 0x1000);
    try std.testing.expectEqual(@as(?u64, 0x2000), load.rip_relative_address);
    try std.testing.expectEqual(@as(u32, 7), std.mem.readInt(u32, output[15..19], .little));
    try std.testing.expectEqual(@as(u32, 15), std.mem.readInt(u32, output[23..27], .little));
}

test "pe_inline_copy: rejects an initializer inside an instruction operand" {
    const code =
        "\xb8\x0f\x57\xc0\x00" ++ // mov eax, 0xc0570f
        x86_constants.XORPS_XMM0_XMM0; // xorps xmm0, xmm0
    try std.testing.expect(!startsAtInstruction(code, 0x1000, 0x1001));
    try std.testing.expect(startsAtInstruction(code, 0x1000, 0x1005));
}

test "pe_inline_copy: reconstructs split RIP-relative inline text" {
    const load_csv = @import("../../dictionary/load_csv_dictionary.zig");
    const sample =
        x86_constants.XORPS_XMM0_XMM0 ++ // xorps xmm0, xmm0
        "\x0f\x11\x45\xd8" ++ // movups [rbp-0x28], xmm0
        "\x48\xc7\x45\xe8\x05\x00\x00\x00" ++ // mov qword ptr [rbp-0x18], 5
        "\x48\xc7\x45\xf0\x0f\x00\x00\x00" ++ // mov qword ptr [rbp-0x10], 15
        x86_constants.MOV_EAX_RIP_PREFIX ++ "\x00\x00\x00\x00" ++ // mov eax, [rip]
        "\x89\x45\xd8" ++ // mov [rbp-0x28], eax
        "\xc6\x45\xdc!" ++ // mov byte ptr [rbp-0x24], '!'
        "\xc6\x45\xdd\x00"; // mov byte ptr [rbp-0x23], 0
    var dictionary = try load_csv.loadFromBytes(std.testing.allocator, "Test!,Replacement\n", .context_free);
    defer dictionary.deinit();
    var matches: std.ArrayList(assembled.Match) = .empty;
    defer matches.deinit(std.testing.allocator);
    const matched = (try matchFragments(
        sample,
        0x1000,
        0,
        .{
            .allocator = std.testing.allocator,
            .data = "Test",
            .data_address = 0x1000 + sample.len - 11,
            .dictionary = &dictionary,
            .matches = &matches,
        },
        false,
    )).?;
    try std.testing.expectEqualStrings("Test!", matched.candidate.original[0..matched.candidate.original_len]);
}

test "pe_inline_copy: constructs a grown string with a native call and restores R8" {
    const sample = x86_constants.XORPS_XMM0_XMM0 ++ "\x0f\x11\x45\xd8" ++
        "\x48\xc7\x45\xe8\x04\x00\x00\x00\x48\xc7\x45\xf0\x0f\x00\x00\x00" ++
        "\xc7\x45\xd8Test\xc6\x45\xdc\x00";
    var candidate = match(sample, 0x1000, 0).?.candidate;
    var output = sample.*;
    try std.testing.expectError(error.InvalidStringReference, write(&output, candidate, 0x2000, 28));
    try std.testing.expectEqualSlices(u8, sample, &output);
    candidate.heap_constructor = 0x100000000;
    try std.testing.expectError(error.InvalidStringReference, write(&output, candidate, 0x2000, 28));
    try std.testing.expectEqualSlices(u8, sample, &output);
    candidate.heap_constructor = 0x3000;
    try std.testing.expectError(error.StringReferenceOutOfRange, write(&output, candidate, 0x100000000, 28));
    try std.testing.expectEqualSlices(u8, sample, &output);
    try write(&output, candidate, 0x2000, 28);
    try std.testing.expectEqualSlices(u8, SAVE_RENDER_R8, output[0..SAVE_RENDER_R8.len]);
    const call_offset = HEAP_SETUP_SIZE - RESTORE_RENDER_R8.len - 5;
    const call = try decoder.decode(output[call_offset..], 0x1000 + call_offset);
    try std.testing.expectEqual(decoder.Flow.call, call.flow);
    try std.testing.expectEqual(@as(?u64, 0x3000), call.branch_target);
    try std.testing.expectEqualSlices(u8, RESTORE_RENDER_R8, output[call_offset + 5 ..][0..RESTORE_RENDER_R8.len]);
}

test "pe_inline_copy: matches rsp-backed hoisted SSO header and cmova join block" {
    const load_csv = @import("../../dictionary/load_csv_dictionary.zig");
    const sample =
        "\x48\xc7\x44\x24\x68\x05\x00\x00\x00" ++ // mov qword [rsp+0x68], 5
        x86_constants.MOV_EAX_RIP_PREFIX ++ "\x00\x00\x00\x00" ++ // mov eax, [rip]
        "\x89\x44\x24\x58" ++ // mov [rsp+0x58], eax
        "\xc6\x44\x24\x5c!" ++ // mov byte [rsp+0x5c], '!'
        "\xc6\x44\x24\x5d\x00"; // mov byte [rsp+0x5d], 0
    var dictionary = try load_csv.loadFromBytes(std.testing.allocator, "Test!,NewText\n", .context_free);
    defer dictionary.deinit();
    var matches: std.ArrayList(assembled.Match) = .empty;
    defer matches.deinit(std.testing.allocator);
    const matched = (try matchFragments(
        sample,
        0x1000,
        0,
        .{
            .allocator = std.testing.allocator,
            .data = "Test",
            .data_address = 0x1000 + 9 + 6,
            .dictionary = &dictionary,
            .matches = &matches,
        },
        true,
    )).?;
    try std.testing.expectEqual(@as(u8, Gpr.rsp.slot()), matched.candidate.base_register);
    try std.testing.expectEqual(@as(i64, 0x58), matched.candidate.slot);
    try std.testing.expect(matched.candidate.hoisted_header);
    try std.testing.expectEqualStrings("Test!", matched.candidate.original[0..matched.candidate.original_len]);

    var output = sample.*;
    try write(&output, matched.candidate, 0x2000, 7);
    const load = try decoder.decode(&output, 0x1000);
    try std.testing.expectEqual(@as(?u64, 0x2000), load.rip_relative_address);

    const assign_addr: u64 = 0x1300;
    const join =
        "\x0f\x57\xc0" ++ // xorps xmm0, xmm0
        "\x48\x8d\x54\x24\x58" ++ // lea rdx, [rsp+0x58]
        "\x48\x83\x7c\x24\x70\x0f" ++ // cmp qword [rsp+0x70], 15
        "\x48\x0f\x47\x54\x24\x58" ++ // cmova rdx, [rsp+0x58]
        "\x4c\x8b\x44\x24\x68" ++ // mov r8, [rsp+0x68]
        "\x48\x8b\xcf" ++ // mov rcx, rdi
        "\xe8\x00\x00\x00\x00"; // call assign
    var join_bytes: [join.len]u8 = join.*;
    std.mem.writeInt(i32, join_bytes[join_bytes.len - 4 ..][0..4], @intCast(@as(i64, @intCast(assign_addr)) - @as(i64, @intCast(0x1200 + join.len))), .little);
    const pe_fixture = @import("pe_fixture.zig");
    var pe_bytes: [0x800]u8 = @splat(0);
    try pe_fixture.buildWithReferences(&pe_bytes);
    const text_hdr = std.mem.indexOf(u8, pe_bytes[0..512], ".text\x00\x00\x00").?;
    const text_off = std.mem.readInt(u32, pe_bytes[text_hdr + 20 ..][0..4], .little);
    std.mem.writeInt(u32, pe_bytes[text_hdr + 8 ..][0..4], 0x400, .little);
    std.mem.writeInt(u32, pe_bytes[text_hdr + 16 ..][0..4], 0x400, .little);
    @memcpy(pe_bytes[text_off + 0x300 ..][0..pe.STRING_ASSIGN_PREFIX.len], pe.STRING_ASSIGN_PREFIX);
    try std.testing.expect(try reachesCmovaStringAssign(
        &pe_bytes,
        &join_bytes,
        0x1200,
        Gpr.rsp.slot(),
        0x58,
        matched.clobbered_gprs,
        Xmm.xmm0.mask(),
    ));
}

test "pe_inline_copy: writeHeap omits R8 spill when preserve_r8 is false" {
    var candidate = match(
        x86_constants.XORPS_XMM0_XMM0 ++ "\x0f\x11\x45\xd8" ++
            "\x48\xc7\x45\xe8\x04\x00\x00\x00\x48\xc7\x45\xf0\x0f\x00\x00\x00" ++
            "\xc7\x45\xd8Test\xc6\x45\xdc\x00",
        0x1000,
        0,
    ).?.candidate;
    candidate.preserve_r8 = false;
    candidate.heap_constructor = 0x3000;
    var output: [36]u8 = @splat(0);
    try write(&output, candidate, 0x2000, 28);
    const lea = try decoder.decode(&output, 0x1000);
    try std.testing.expectEqual(@as(u8, Gpr.rcx.slot()), lea.effects.destination_register);
    try std.testing.expectEqual(@as(u8, Gpr.rbp.slot()), lea.effects.base_address.?.register);
}

test "pe_inline_copy: writeStub detours short SSO initializer to out-of-line heap constructor" {
    var candidate = match(
        x86_constants.XORPS_XMM0_XMM0 ++ "\x0f\x11\x45\xd8" ++
            "\x48\xc7\x45\xe8\x04\x00\x00\x00\x48\xc7\x45\xf0\x0f\x00\x00\x00" ++
            "\xc7\x45\xd8Test\xc6\x45\xdc\x00",
        0x1000,
        0,
    ).?.candidate;
    candidate.span = JMP_REL32_SIZE;
    candidate.heap_constructor = 0x3000;
    var image: [128]u8 = @splat(0);
    const stub_offset: usize = 64;
    const stub_size = stubSize(candidate);
    try writeStub(
        &image,
        candidate,
        0x2000,
        28,
        .{
            .address = 0x1040,
            .offset = stub_offset,
            .size = stub_size,
        },
    );
    const entry_jump = try decoder.decode(image[0..candidate.span], 0x1000);
    try std.testing.expectEqual(decoder.Flow.jump, entry_jump.flow);
    try std.testing.expectEqual(@as(?u64, 0x1040), entry_jump.branch_target);
    const back_jump_pos = stub_offset + heapSetupSize(candidate);
    const back_jump = try decoder.decode(image[back_jump_pos..], 0x1040 + heapSetupSize(candidate));
    try std.testing.expectEqual(decoder.Flow.jump, back_jump.flow);
    try std.testing.expectEqual(@as(?u64, 0x1000 + candidate.span), back_jump.branch_target);
}

test "pe_inline_copy: accepts 32-bit mov dword length store in SSO header" {
    const sample = x86_constants.XORPS_XMM0_XMM0 ++ "\x0f\x11\x45\xd8" ++
        "\xc7\x45\xe8\x04\x00\x00\x00\x48\xc7\x45\xf0\x0f\x00\x00\x00" ++
        "\xc7\x45\xd8Test\xc6\x45\xdc\x00";
    const candidate = match(sample, 0x1000, 0).?.candidate;
    try std.testing.expectEqualStrings("Test", candidate.original[0..candidate.original_len]);
    var output = sample.*;
    try write(&output, candidate, 0x2000, 7);
    try std.testing.expectEqual(@as(u32, 7), std.mem.readInt(u32, output[14..18], .little));
}

test "pe_inline_copy: accepts rex xorps and packed XMM header" {
    const load_csv = @import("../../dictionary/load_csv_dictionary.zig");
    var data: [64]u8 = @splat(0);
    @memcpy(data[0..11], "Set worship");
    std.mem.writeInt(u64, data[32..40], 11, .little);
    std.mem.writeInt(u64, data[40..48], 15, .little);

    const sample =
        "\x40\x0f\x57\xc0" ++ // rex xorps xmm0, xmm0
        "\x0f\x11\x45\x60" ++ // movups [rbp+0x60], xmm0
        "\x66\x0f\x6f\x0d\x00\x00\x00\x00" ++ // movdqa xmm1, [rip+disp]
        "\xf3\x0f\x7f\x4d\x70" ++ // movdqu [rbp+0x70], xmm1
        "\xf2\x0f\x10\x05\x00\x00\x00\x00" ++ // movsd xmm0, [rip+disp]
        "\xf2\x0f\x11\x45\x60" ++ // movsd [rbp+0x60], xmm0
        "\x0f\xb7\x05\x00\x00\x00\x00" ++ // movzx eax, word [rip+disp]
        "\x66\x89\x45\x68" ++ // mov [rbp+0x68], ax
        "\x0f\xb6\x05\x00\x00\x00\x00" ++ // movzx eax, byte [rip+disp]
        "\x88\x45\x6a" ++ // mov [rbp+0x6a], al
        "\xc6\x45\x6b\x00"; // mov byte [rbp+0x6b], 0
    var code: [sample.len]u8 = sample.*;
    const base_addr: u64 = 0x1000;
    const data_addr: u64 = 0x2000;
    std.mem.writeInt(i32, code[12..16], @intCast(@as(i64, @intCast(data_addr + 32)) - @as(i64, @intCast(base_addr + 16))), .little);
    std.mem.writeInt(i32, code[25..29], @intCast(@as(i64, @intCast(data_addr)) - @as(i64, @intCast(base_addr + 29))), .little);
    std.mem.writeInt(i32, code[37..41], @intCast(@as(i64, @intCast(data_addr + 8)) - @as(i64, @intCast(base_addr + 41))), .little);
    std.mem.writeInt(i32, code[48..52], @intCast(@as(i64, @intCast(data_addr + 10)) - @as(i64, @intCast(base_addr + 52))), .little);

    var dictionary = try load_csv.loadFromBytes(std.testing.allocator, "Set worship,New\n", .context_free);
    defer dictionary.deinit();
    var matches: std.ArrayList(assembled.Match) = .empty;
    defer matches.deinit(std.testing.allocator);
    const matched = (try matchFragments(
        &code,
        base_addr,
        0,
        .{
            .allocator = std.testing.allocator,
            .data = &data,
            .data_address = data_addr,
            .dictionary = &dictionary,
            .matches = &matches,
        },
        false,
    )).?;
    try std.testing.expect(matched.candidate.packed_header);
    try std.testing.expectEqualStrings("Set worship", matched.candidate.original[0..matched.candidate.original_len]);
    try write(&code, matched.candidate, 0x2100, 3);
    const load = try decoder.decode(&code, base_addr);
    try std.testing.expectEqual(@as(?u64, 0x2100), load.rip_relative_address);
}

test "pe_inline_copy: 8-byte immediate match records RAX clobber and widget tail preserves R8 read before write" {
    const sample8 = x86_constants.XORPS_XMM0_XMM0 ++ "\x0f\x11\x45\xd8" ++
        "\x48\xc7\x45\xe8\x08\x00\x00\x00\x48\xc7\x45\xf0\x0f\x00\x00\x00" ++
        "\x48\xb8" ++ "12345678" ++ // movabs rax, ...
        "\x48\x89\x45\xd8" ++ // mov [rbp-0x28], rax
        "\xc6\x45\xe0\x00"; // mov byte [rbp-0x20], 0
    const matched8 = match(sample8, 0x1000, 0).?;
    try std.testing.expectEqual(Gpr.rax.mask(), matched8.clobbered_gprs);

    const pe_fixture = @import("pe_fixture.zig");
    var pe_bytes: [0x800]u8 = @splat(0);
    try pe_fixture.buildWithReferences(&pe_bytes);
    const text_hdr = std.mem.indexOf(u8, pe_bytes[0..512], ".text\x00\x00\x00").?;
    const text_off = std.mem.readInt(u32, pe_bytes[text_hdr + 20 ..][0..4], .little);
    std.mem.writeInt(u32, pe_bytes[text_hdr + 8 ..][0..4], 0x400, .little);
    std.mem.writeInt(u32, pe_bytes[text_hdr + 16 ..][0..4], 0x400, .little);
    // Widget at 0x1300 returns immediately without reading pending args.
    pe_bytes[text_off + 0x300] = x86_constants.RET_NEAR_OPCODE;

    const tail =
        "\x4d\x89\xc1" ++ // mov r9, r8 (reads R8 before R8 is written)
        "\x4c\x8d\x45\xd8" ++ // lea r8, [rbp-0x28]
        "\x48\x8b\xcf" ++ // mov rcx, rdi
        "\xe8\x00\x00\x00\x00" ++ // call widget (0x1300)
        "\x48\x8b\x55\xf0" ++ // mov rdx, [rbp-0x10]
        "\x48\x83\xfa\x0f" ++ // cmp rdx, 15
        "\x76\x0c" ++ // jbe done
        "\x48\xff\xc2" ++ // inc rdx
        "\x48\x8b\x4d\xd8" ++ // mov rcx, [rbp-0x28]
        "\xe8\x00\x00\x00\x00"; // call free
    var tail_bytes: [tail.len]u8 = tail.*;
    std.mem.writeInt(i32, tail_bytes[11..15], @intCast(@as(i64, 0x1300) - @as(i64, 0x1200 + 15)), .little);

    var written_before_read: u16 = 0;
    try std.testing.expect(try pe_heap_copy.reachesWidgetWithCleanup(
        &pe_bytes,
        &tail_bytes,
        0x1200,
        Gpr.rbp.slot(),
        -0x28,
        0,
        0,
        &written_before_read,
    ));
    try std.testing.expectEqual(@as(u16, 0), written_before_read & Gpr.r8.mask());
}

test "pe_inline_copy: verifiesHeapCleanup follows a cleanup jump to the destructor" {
    const fixture = @import("pe_fixture.zig");
    var pe_bytes: [0x800]u8 = @splat(0);
    try fixture.buildWithReferences(&pe_bytes);
    const text_hdr = std.mem.indexOf(u8, pe_bytes[0..512], ".text\x00\x00\x00").?;
    const text_off = std.mem.readInt(u32, pe_bytes[text_hdr + 20 ..][0..4], .little);
    std.mem.writeInt(u32, pe_bytes[text_hdr + 8 ..][0..4], 0x400, .little);
    std.mem.writeInt(u32, pe_bytes[text_hdr + 16 ..][0..4], 0x400, .little);

    // Place ~std::string() at 0x1300 (text_off + 0x300) and shared cleanup at 0x1200 (text_off + 0x200).
    @memcpy(
        pe_bytes[text_off + 0x300 ..][0..STRING_DESTRUCTOR_PREFIX.len],
        STRING_DESTRUCTOR_PREFIX,
    );
    pe_bytes[text_off + 0x300 + DESTRUCTOR_CALL_OFFSET] = x86_constants.CALL_REL32_OPCODE;

    const shared_cleanup =
        "\x48\x8d\x4d\xd8" ++ // lea rcx, [rbp-0x28]
        "\xe8\x00\x00\x00\x00"; // call destructor
    @memcpy(pe_bytes[text_off + 0x200 ..][0..shared_cleanup.len], shared_cleanup);
    std.mem.writeInt(
        i32,
        pe_bytes[text_off + 0x200 + 5 ..][0..4],
        @intCast(@as(i64, 0x1300) - @as(i64, 0x1200 + shared_cleanup.len)),
        .little,
    );

    const tail =
        "\x45\x33\xc9" ++ // xor r9d, r9d
        "\x48\x8d\x55\xd8" ++ // lea rdx, [rbp-0x28]
        "\x48\x8d\x0d\x00\x00\x00\x00" ++ // lea rcx, [rip+0]
        "\xe8\x00\x00\x00\x00" ++ // call widget
        "\x90" ++ // nop
        "\xe9\x00\x00\x00\x00"; // jmp shared_cleanup (0x1200)
    var tail_bytes: [tail.len]u8 = tail.*;
    std.mem.writeInt(
        i32,
        tail_bytes[tail.len - 4 ..][0..4],
        @intCast(@as(i64, 0x1200) - @as(i64, 0x1100 + tail.len)),
        .little,
    );

    try std.testing.expect(try verifiesHeapCleanup(&pe_bytes, &tail_bytes, 0x1100, -0x28));
}
