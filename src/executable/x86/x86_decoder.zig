//! x86-64 instruction decoding for executable patch analysis.

const std = @import("std");
const c = @import("zydis_c");
const x86 = @import("x86_constants.zig");
const registers = @import("x86_registers.zig");
const Gpr = registers.Gpr;
const Xmm = registers.Xmm;

/// Recognizes the encoding of a 64-bit LEA with a 32-bit RIP displacement.
pub fn isRipLea(code: []const u8) bool {
    return code.len >= x86.RIP_LEA_SIZE and code[0] & 0xf8 == 0x48 and
        code[1] == x86.LEA_OPCODE and code[2] & 0xc7 == 0x05;
}

/// Immediate operand decoded from an instruction with its byte offset and width.
pub const Immediate = struct {
    value: u64,
    byte_offset: u8,
    bit_size: u8,
};

/// Control-flow effect of an instruction.
pub const Flow = enum { next, call, ret, jump, conditional, stop };

/// Base-plus-displacement memory address expression.
pub const BaseAddress = struct { register: u8, displacement: i64 };

/// Memory read operand descriptor with base register, displacement, and bit width.
pub const MemoryRead = struct { base: u8, displacement: i64, width: u16 };

/// Indexed memory write operand descriptor (`base + index * scale + displacement`).
pub const IndexedMemoryWrite = struct { base: u8, index: u8, displacement: i64, width: u16 };

/// Arithmetic operation kind tracked for length and offset analysis.
pub const AluKind = enum { add, sub };

/// Register-to-register ALU operation descriptor.
pub const AluOp = struct { kind: AluKind, source_register: u8 };

/// Register and memory side effects extracted from a decoded instruction.
pub const Effects = struct {
    base_address: ?BaseAddress = null,
    source_memory: ?MemoryRead = null,
    memory_read: ?MemoryRead = null,
    indexed_write: ?IndexedMemoryWrite = null,
    alu: ?AluOp = null,
    displacement: i64 = 0,
    memory_width: u16 = 0,
    registers_written: u16 = 0,
    registers_accessed: u16 = 0,
    registers_read: u16 = 0,
    registers_used_as_values: u16 = 0,
    registers_fully_written: u16 = 0,
    memory_base: u8 = 0,
    destination_register: u8 = 0,
    source_register: u8 = 0,
    move_width: u8 = 0,
    source_size: u8 = 0,
    writes_memory: bool = false,
    reads_memory: bool = false,
    immediate_source: bool = false,
    zero_source: bool = false,
};

/// Decoded x86-64 instruction with length, control flow, and operand effects.
pub const Instruction = struct {
    length: u8,
    flow: Flow = .next,
    branch_target: ?u64 = null,
    rip_relative_address: ?u64 = null,
    effects: Effects = .{},
    vector: VectorEffects = .{},
    immediates: [2]?Immediate = @splat(null),
};

/// Vector register read/write and memory transfer effects for an instruction.
pub const VectorEffects = struct {
    read: u32 = 0,
    written: u32 = 0,
    /// Vector slots whose 128-bit XMM value is unconditionally overwritten without reading.
    fully_written: u32 = 0,
    accessed: u32 = 0,
    load_register: u8 = 0,
    store_register: u8 = 0,
    width: u8 = 0,
};

/// Identifies fixed-address vector loads and scalar or vector stores from XMM registers.
fn decodeVectorEffects(decoded: *const c.ZbDecodedInstruction) VectorEffects {
    var result: VectorEffects = .{};
    for (decoded.operands[0..decoded.operand_count]) |operand| {
        if (operand.vector_slot == 0) continue;
        const bit = @as(u32, 1) << @intCast(operand.vector_slot - 1);
        result.accessed |= bit;
        if (operand.reads) result.read |= bit;
        if (operand.writes) {
            result.written |= bit;
            if (operand.unconditional_write and !operand.reads and operand.bit_size >= 128)
                result.fully_written |= bit;
        }
    }
    if (decoded.opcode != c.ZB_OPCODE_VECTOR_MOV or decoded.visible_operand_count != 2)
        return result;
    const dest = decoded.operands[0];
    const source = decoded.operands[1];
    if (dest.vector_slot != 0 and source.kind == c.ZB_OPERAND_MEMORY and decoded.has_rip_relative_address) {
        result.load_register = dest.vector_slot;
        result.width = @intCast(source.bit_size / 8);
    } else if (dest.kind == c.ZB_OPERAND_MEMORY and source.vector_slot != 0) {
        result.store_register = source.vector_slot;
        result.width = @intCast(dest.bit_size / 8);
    }
    return result;
}

/// Lightweight decoded instruction summary containing only length and target addresses.
pub const InstructionAddresses = struct {
    length: u8,
    branch_target: ?u64,
    rip_relative_address: ?u64,
};

/// Decodes instruction length and destinations without computing operand effects.
pub fn scanAddresses(bytes: []const u8, address: u64) error{InvalidInstruction}!InstructionAddresses {
    // SAFETY: The bridge initializes the result before returning success.
    var decoded: c.ZbInstructionAddresses = undefined;
    if (!c.zb_scan_x86_64(bytes.ptr, bytes.len, address, &decoded)) return error.InvalidInstruction;
    return .{
        .length = decoded.length,
        .branch_target = if (decoded.has_branch_target) decoded.branch_target else null,
        .rip_relative_address = if (decoded.has_rip_relative_address) decoded.rip_relative_address else null,
    };
}

test "x86_decoder: register slots agree with decoded instruction operands" {
    const move = try decode("\x49\x89\xc5", 0);
    try std.testing.expectEqual(Gpr.rax.slot(), move.effects.source_register);
    try std.testing.expectEqual(Gpr.r13.slot(), move.effects.destination_register);
    try std.testing.expectEqual(Gpr.maskOf(&.{ .rax, .r13 }), move.effects.registers_accessed);
    try std.testing.expectEqual(Gpr.r13.mask(), move.effects.registers_written);

    const store = try decode("\x0f\x11\x08", 0);
    try std.testing.expectEqual(Xmm.xmm1.slot(), store.vector.store_register);
    try std.testing.expectEqual(Xmm.xmm1.mask(), store.vector.accessed);

    const vec_full = try decode("\x0f\x28\xc2", 0); // movaps xmm0, xmm2
    try std.testing.expectEqual(Xmm.xmm0.mask(), vec_full.vector.fully_written);
    const vec_partial = try decode("\xf2\x0f\x10\xc1", 0); // movsd xmm0, xmm1
    try std.testing.expectEqual(@as(u32, 0), vec_partial.vector.fully_written);
    const vec_masked = try decode("\x62\xf1\x7c\x09\x10\xc1", 0); // vmovups xmm0{k1}, xmm1
    try std.testing.expectEqual(@as(u32, 0), vec_masked.vector.fully_written);
}

test "x86_decoder: address scan agrees with full decoding" {
    const code =
        "H\x8d5\xff\x00\x00\x00" ++ // lea    rsi,[rip+0xff]
        "u\xf7" ++ // jne    0x0
        "\xe8\x00\x00\x00\x00" ++ // call   0xe
        "H\x83\xec(" ++ // sub    rsp,0x28
        "gH\x8b\x05\x00\x00\x00\x00"; // mov    rax,QWORD PTR [eip+0x0]
    var offset: usize = 0;
    while (offset < code.len) {
        const full = try decode(code[offset..], 0x1000 + offset);
        const scan = try scanAddresses(code[offset..], 0x1000 + offset);
        try std.testing.expectEqual(full.length, scan.length);
        try std.testing.expectEqual(full.branch_target, scan.branch_target);
        try std.testing.expectEqual(full.rip_relative_address, scan.rip_relative_address);
        offset += scan.length;
    }
    try std.testing.expectError(error.InvalidInstruction, scanAddresses("\x48", 0x1000));
}

/// Decodes one 64-bit x86 instruction at the given virtual address.
pub fn decode(bytes: []const u8, address: u64) error{InvalidInstruction}!Instruction {
    // SAFETY: The bridge initializes the result before returning success.
    var decoded: c.ZbDecodedInstruction = undefined;
    if (!c.zb_decode_x86_64(bytes.ptr, bytes.len, address, &decoded))
        return error.InvalidInstruction;

    var result: Instruction = .{
        .length = decoded.length,
        .effects = decodeEffects(&decoded),
        .vector = decodeVectorEffects(&decoded),
        .flow = switch (decoded.flow) {
            c.ZB_FLOW_NEXT => .next,
            c.ZB_FLOW_CALL => .call,
            c.ZB_FLOW_RETURN => .ret,
            c.ZB_FLOW_JUMP => .jump,
            c.ZB_FLOW_CONDITIONAL => .conditional,
            else => .stop,
        },
        .branch_target = if (decoded.has_branch_target) decoded.branch_target else null,
        .rip_relative_address = if (decoded.has_rip_relative_address) decoded.rip_relative_address else null,
    };
    for (decoded.immediates, &result.immediates) |raw, *immediate| {
        if (raw.bit_size != 0) immediate.* = .{
            .value = raw.value,
            .byte_offset = raw.byte_offset,
            .bit_size = raw.bit_size,
        };
    }
    return result;
}

/// Interprets explicit and hidden operands for the stack-value tracer.
fn decodeEffects(decoded: *const c.ZbDecodedInstruction) Effects {
    var effects: Effects = .{};
    for (decoded.operands[0..decoded.operand_count], 0..) |operand, index| {
        const address_registers =
            registers.registerBit(operand.memory_base) | registers.registerBit(operand.memory_index);
        effects.registers_accessed |= registers.registerBit(operand.register_slot) | address_registers;
        effects.registers_read |= address_registers;
        if (index < decoded.visible_operand_count) {
            effects.registers_used_as_values |= registers.registerBit(operand.register_slot);
            if (decoded.opcode == c.ZB_OPCODE_LEA) effects.registers_used_as_values |= address_registers;
        }
        if (operand.reads) {
            effects.registers_read |= registers.registerBit(operand.register_slot);
            if (operand.kind == c.ZB_OPERAND_MEMORY and decoded.opcode != c.ZB_OPCODE_LEA) {
                effects.reads_memory = true;
                if (effects.memory_read == null and !operand.has_index and operand.flat_segment and
                    decoded.address_width == 64 and operand.bit_size > 0 and operand.bit_size % 8 == 0 and
                    operand.memory_base != 0)
                {
                    effects.memory_read = .{
                        .base = operand.memory_base,
                        .displacement = operand.displacement,
                        .width = @intCast(operand.bit_size / 8),
                    };
                }
            }
        }
        if (!operand.writes) continue;
        switch (operand.kind) {
            c.ZB_OPERAND_REGISTER => {
                effects.registers_written |= registers.registerBit(operand.register_slot);
                if (operand.unconditional_write and operand.bit_size >= 32)
                    effects.registers_fully_written |= registers.registerBit(operand.register_slot);
            },
            c.ZB_OPERAND_MEMORY => {
                if (!effects.writes_memory and !operand.has_index and operand.flat_segment and
                    decoded.address_width == 64 and operand.bit_size > 0 and operand.bit_size % 8 == 0)
                {
                    effects.memory_base = operand.memory_base;
                    effects.displacement = operand.displacement;
                    effects.memory_width = operand.bit_size / 8;
                } else {
                    effects.memory_base = 0;
                    if (!effects.writes_memory and operand.has_index and operand.flat_segment and
                        decoded.address_width == 64 and operand.bit_size > 0 and operand.bit_size % 8 == 0 and
                        operand.memory_base != 0 and operand.memory_index != 0 and operand.memory_scale == 1)
                    {
                        effects.indexed_write = .{
                            .base = operand.memory_base,
                            .index = operand.memory_index,
                            .displacement = operand.displacement,
                            .width = operand.bit_size / 8,
                        };
                    }
                }
                effects.writes_memory = true;
            },
            else => {},
        }
    }
    if (decoded.visible_operand_count != 2) return effects;
    const destination = decoded.operands[0];
    const source = decoded.operands[1];
    if (destination.bit_size == 0 or destination.bit_size > 64 or destination.bit_size % 8 != 0)
        return effects;
    if (destination.kind == c.ZB_OPERAND_REGISTER and !destination.high_byte) {
        effects.destination_register = destination.register_slot;
    } else if (destination.kind != c.ZB_OPERAND_MEMORY or
        (effects.memory_base == 0 and effects.indexed_write == null))
    {
        return effects;
    }
    switch (decoded.opcode) {
        c.ZB_OPCODE_MOV => switch (source.kind) {
            c.ZB_OPERAND_IMMEDIATE => effects.immediate_source = true,
            c.ZB_OPERAND_MEMORY => if (!source.has_index and source.flat_segment and
                decoded.address_width == 64 and source.bit_size > 0 and source.bit_size % 8 == 0 and
                source.memory_base != 0)
            {
                effects.source_memory = .{
                    .base = source.memory_base,
                    .displacement = source.displacement,
                    .width = @intCast(source.bit_size / 8),
                };
            },
            c.ZB_OPERAND_REGISTER => if (!source.high_byte) {
                effects.source_register = source.register_slot;
                effects.source_size = @truncate(source.bit_size / 8);
            },
            else => {},
        },
        c.ZB_OPCODE_LEA => {
            if (effects.destination_register != 0 and destination.bit_size == 64 and decoded.address_width == 64 and
                source.kind == c.ZB_OPERAND_MEMORY and source.memory_base != 0 and !source.has_index)
            {
                effects.base_address = .{ .register = source.memory_base, .displacement = source.displacement };
            }
        },
        c.ZB_OPCODE_XOR => effects.zero_source = effects.destination_register != 0 and
            source.kind == c.ZB_OPERAND_REGISTER and source.register_id == destination.register_id,
        c.ZB_OPCODE_ADD, c.ZB_OPCODE_SUB => {
            if (effects.destination_register != 0 and destination.bit_size == 64 and
                source.kind == c.ZB_OPERAND_REGISTER and !source.high_byte and source.bit_size == 64 and
                source.register_slot != 0)
            {
                effects.alu = .{
                    .kind = if (decoded.opcode == c.ZB_OPCODE_ADD) .add else .sub,
                    .source_register = source.register_slot,
                };
            }
        },
        else => {},
    }
    effects.move_width = @intCast(destination.bit_size / 8);
    return effects;
}

test "x86_decoder: tracks hidden stack effects and rejects indexed writes as fixed locations" {
    const push = try decode("\x50", 0);
    try std.testing.expect(push.effects.writes_memory);
    try std.testing.expect(push.effects.registers_written & Gpr.rsp.mask() != 0);

    const indexed = try decode("\xc6\x04\x04A", 0);
    try std.testing.expect(indexed.effects.writes_memory);
    try std.testing.expectEqual(@as(u8, 0), indexed.effects.memory_base);
    try std.testing.expect(indexed.effects.indexed_write != null);
    try std.testing.expect(indexed.effects.immediate_source);

    const indexed_reg = try decode("\x4a\x89\x34\x28", 0); // mov [rax+r13], rsi
    try std.testing.expect(indexed_reg.effects.writes_memory);
    try std.testing.expectEqual(@as(u8, 0), indexed_reg.effects.memory_base);
    try std.testing.expect(indexed_reg.effects.indexed_write != null);
    try std.testing.expectEqual(Gpr.rsi.slot(), indexed_reg.effects.source_register);
}

test "x86_decoder: decodes the PE Activity reference and length" {
    const code =
        "H\x8d\x15\xc6rX\x01" ++ // lea    rdx,[rip+0x15872c6]
        "A\xb8\x08\x00\x00\x00"; // mov    r8d,0x8
    const address: u64 = 0x140077533;
    const reference = try decode(code, address);
    try std.testing.expectEqual(@as(?u64, 0x1415fe800), reference.rip_relative_address);
    try std.testing.expectEqual(@as(u8, 7), reference.length);

    const length = try decode(code[reference.length..], address + reference.length);
    try std.testing.expectEqualDeep(Immediate{ .value = 8, .byte_offset = 2, .bit_size = 32 }, length.immediates[0].?);
}

test "x86_decoder: decodes the ELF engraving length and reference" {
    const code =
        "A\xb8!\x00\x00\x00" ++ // mov    r8d,0x21
        "1\xd2" ++ // xor    edx,edx
        "H\x89\xde" ++ // mov    rsi,rbx
        "H\x8d\x0d\x1e\xd9\x99\x01"; // lea    rcx,[rip+0x199d91e]
    const address: u64 = 0x754a98;
    const length = try decode(code, address);
    try std.testing.expectEqualDeep(Immediate{ .value = 33, .byte_offset = 2, .bit_size = 32 }, length.immediates[0].?);
    const reference_offset = length.length + 2 + 3;
    const reference = try decode(code[reference_offset..], address + reference_offset);
    try std.testing.expectEqual(@as(?u64, 0x20f23c8), reference.rip_relative_address);
    try std.testing.expectError(error.InvalidInstruction, decode(code[reference_offset..][0..3], address +
        reference_offset));
}
