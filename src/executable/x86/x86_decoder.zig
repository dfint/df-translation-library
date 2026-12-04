//! x86-64 instruction decoding for executable patch analysis.

const std = @import("std");
const c = @import("zydis_c");
const x86 = @import("x86_constants.zig");
const executable_layout = @import("../common/executable_layout.zig");

/// General-purpose registers in x86 encoding order.
pub const Gpr = enum(u8) {
    rax,
    rcx,
    rdx,
    rbx,
    rsp,
    rbp,
    rsi,
    rdi,
    r8,
    r9,
    r10,
    r11,
    r12,
    r13,
    r14,
    r15,

    /// Returns the zero-based encoding, including the REX extension bit.
    pub fn encoding(self: Gpr) u8 {
        return @backingInt(self);
    }

    /// Returns the one-based slot used by the decoder. Zero represents no register.
    pub fn slot(self: Gpr) u8 {
        return self.encoding() + 1;
    }

    /// Returns the bit for this register in a decoder effects mask.
    pub fn mask(self: Gpr) u16 {
        return registerBit(self.slot());
    }

    /// Returns the combined decoder effects mask for the given registers.
    pub fn maskOf(registers: []const Gpr) u16 {
        var result: u16 = 0;
        for (registers) |register| result |= register.mask();
        return result;
    }
};

/// One-based slots for the XMM registers used by the copy recognizers.
pub const Xmm = enum(u8) {
    xmm0 = 1,
    xmm1 = 2,

    /// Returns the vector slot used by the decoder.
    pub fn slot(self: Xmm) u8 {
        return @backingInt(self);
    }

    /// Returns the bit for this register in a vector effects mask.
    pub fn mask(self: Xmm) u32 {
        return @as(u32, 1) << @intCast(self.slot() - 1);
    }
};

pub const Immediate = struct {
    value: u64,
    byte_offset: u8,
    bit_size: u8,
};

pub const Flow = enum { next, call, ret, jump, conditional, stop };

pub const Effects = struct {
    displacement: i64 = 0,
    memory_width: u16 = 0,
    registers_written: u16 = 0,
    registers_accessed: u16 = 0,
    registers_read: u16 = 0,
    registers_fully_written: u16 = 0,
    memory_base: u8 = 0,
    destination_register: u8 = 0,
    source_register: u8 = 0,
    move_width: u8 = 0,
    source_size: u8 = 0,
    writes_memory: bool = false,
    immediate_source: bool = false,
    zero_source: bool = false,
};

pub const Instruction = struct {
    length: u8,
    flow: Flow = .next,
    branch_target: ?u64 = null,
    rip_relative_address: ?u64 = null,
    effects: Effects = .{},
    vector: VectorEffects = .{},
    immediates: [2]?Immediate = @splat(null),
};

pub const VectorEffects = struct {
    written: u32 = 0,
    accessed: u32 = 0,
    load_register: u8 = 0,
    store_register: u8 = 0,
    width: u8 = 0,
};

/// Identifies fixed-address vector loads and scalar or vector stores from XMM registers.
fn decodeVectorEffects(decoded: *const c.DfDecodedInstruction) VectorEffects {
    var result: VectorEffects = .{};
    for (decoded.operands[0..decoded.operand_count]) |operand| {
        if (operand.vector_slot == 0) continue;
        const bit = @as(u32, 1) << @intCast(operand.vector_slot - 1);
        result.accessed |= bit;
        if (operand.writes) result.written |= bit;
    }
    if (decoded.opcode != c.DF_OPCODE_VECTOR_MOV or decoded.visible_operand_count != 2)
        return result;
    const dest = decoded.operands[0];
    const source = decoded.operands[1];
    if (dest.vector_slot != 0 and source.kind == c.DF_OPERAND_MEMORY and decoded.has_rip_relative_address) {
        result.load_register = dest.vector_slot;
        result.width = @intCast(source.bit_size / 8);
    } else if (dest.kind == c.DF_OPERAND_MEMORY and source.vector_slot != 0) {
        result.store_register = source.vector_slot;
        result.width = @intCast(dest.bit_size / 8);
    }
    return result;
}

pub const InstructionAddresses = struct {
    length: u8,
    branch_target: ?u64,
    rip_relative_address: ?u64,
};

/// Decodes instruction length and destinations without computing operand effects.
pub fn scanAddresses(bytes: []const u8, address: u64) error{InvalidInstruction}!InstructionAddresses {
    // SAFETY: The bridge initializes the result before returning success.
    var decoded: c.DfInstructionAddresses = undefined;
    if (!c.df_scan_x86_64(bytes.ptr, bytes.len, address, &decoded)) return error.InvalidInstruction;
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
}

test "x86_decoder: address scan agrees with full decoding" {
    const code = "\x48\x8d\x35\xff\x00\x00\x00\x75\xf7\xe8\x00\x00\x00\x00\x48\x83\xec\x28\x67\x48" ++
        "\x8b\x05\x00\x00\x00\x00";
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
    var decoded: c.DfDecodedInstruction = undefined;
    if (!c.df_decode_x86_64(bytes.ptr, bytes.len, address, &decoded))
        return error.InvalidInstruction;

    var result: Instruction = .{
        .length = decoded.length,
        .effects = decodeEffects(&decoded),
        .vector = decodeVectorEffects(&decoded),
        .flow = switch (decoded.flow) {
            c.DF_FLOW_NEXT => .next,
            c.DF_FLOW_CALL => .call,
            c.DF_FLOW_RETURN => .ret,
            c.DF_FLOW_JUMP => .jump,
            c.DF_FLOW_CONDITIONAL => .conditional,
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

/// Returns the mask bit for a one-based general-purpose register slot.
pub fn registerBit(slot: u8) u16 {
    return if (slot == 0) 0 else @as(u16, 1) << @intCast(slot - 1);
}

/// Interprets explicit and hidden operands for the stack-value tracer.
fn decodeEffects(decoded: *const c.DfDecodedInstruction) Effects {
    var effects: Effects = .{};
    for (decoded.operands[0..decoded.operand_count]) |operand| {
        const address_registers = registerBit(operand.memory_base) | registerBit(operand.memory_index);
        effects.registers_accessed |= registerBit(operand.register_slot) | address_registers;
        effects.registers_read |= address_registers;
        if (operand.reads) effects.registers_read |= registerBit(operand.register_slot);
        if (!operand.writes) continue;
        switch (operand.kind) {
            c.DF_OPERAND_REGISTER => {
                effects.registers_written |= registerBit(operand.register_slot);
                if (operand.unconditional_write and operand.bit_size >= 32)
                    effects.registers_fully_written |= registerBit(operand.register_slot);
            },
            c.DF_OPERAND_MEMORY => {
                if (!effects.writes_memory and !operand.has_index and operand.flat_segment and
                    decoded.address_width == 64 and operand.bit_size > 0 and operand.bit_size % 8 == 0)
                {
                    effects.memory_base = operand.memory_base;
                    effects.displacement = operand.displacement;
                    effects.memory_width = operand.bit_size / 8;
                } else {
                    effects.memory_base = 0;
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
    if (destination.kind == c.DF_OPERAND_REGISTER and !destination.high_byte) {
        effects.destination_register = destination.register_slot;
    } else if (destination.kind != c.DF_OPERAND_MEMORY or effects.memory_base == 0) {
        return effects;
    }
    switch (decoded.opcode) {
        c.DF_OPCODE_MOV => switch (source.kind) {
            c.DF_OPERAND_IMMEDIATE => effects.immediate_source = true,
            c.DF_OPERAND_REGISTER => if (!source.high_byte) {
                effects.source_register = source.register_slot;
                effects.source_size = @truncate(source.bit_size / 8);
            },
            else => {},
        },
        c.DF_OPCODE_XOR => effects.zero_source = effects.destination_register != 0 and
            source.kind == c.DF_OPERAND_REGISTER and source.register_id == destination.register_id,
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
    try std.testing.expect(!indexed.effects.immediate_source);
}

test "x86_decoder: decodes the PE Activity reference and length" {
    const code = "\x48\x8d\x15\xc6\x72\x58\x01\x41\xb8\x08\x00\x00\x00";
    const address: u64 = 0x140077533;
    const reference = try decode(code, address);
    try std.testing.expectEqual(@as(?u64, 0x1415fe800), reference.rip_relative_address);
    try std.testing.expectEqual(@as(u8, 7), reference.length);

    const length = try decode(code[reference.length..], address + reference.length);
    try std.testing.expectEqualDeep(Immediate{ .value = 8, .byte_offset = 2, .bit_size = 32 }, length.immediates[0].?);
}

test "x86_decoder: decodes the ELF engraving length and reference" {
    const code = "\x41\xb8\x21\x00\x00\x00\x31\xd2\x48\x89\xde\x48\x8d\x0d\x1e\xd9\x99\x01";
    const address: u64 = 0x754a98;
    const length = try decode(code, address);
    try std.testing.expectEqualDeep(Immediate{ .value = 33, .byte_offset = 2, .bit_size = 32 }, length.immediates[0].?);
    const reference_offset = length.length + 2 + 3;
    const reference = try decode(code[reference_offset..], address + reference_offset);
    try std.testing.expectEqual(@as(?u64, 0x20f23c8), reference.rip_relative_address);
    try std.testing.expectError(error.InvalidInstruction, decode(code[reference_offset..][0..3], address +
        reference_offset));
}

pub const RIP_LEA_SIZE = 7;

/// Recognizes the encoding of a 64-bit LEA with a 32-bit RIP displacement.
pub fn isRipLea(code: []const u8) bool {
    return code.len >= RIP_LEA_SIZE and code[0] & 0xf8 == 0x48 and
        code[1] == 0x8d and code[2] & 0xc7 == 0x05;
}

pub const NEAR_JUMP_SIZE = 5;

/// Encodes a near jump after verifying that the destination fits in a signed rel32.
pub fn writeNearJump(code: *[NEAR_JUMP_SIZE]u8, address: u64, target: u64) !void {
    const displacement = std.math.cast(i32, @as(i128, target) - address - NEAR_JUMP_SIZE) orelse
        return error.InvalidStringReference;
    code[0] = x86.JMP_REL32_OPCODE;
    std.mem.writeInt(i32, code[1..], displacement, .little);
}

/// Returns the signed displacement between addresses in the same coordinate system.
pub fn ripLeaDisplacement(source: u64, target: u64) ?i32 {
    return std.math.cast(i32, @as(i128, target) - @as(i128, source) - RIP_LEA_SIZE);
}

/// Checks the mapping and original target before changing the LEA displacement.
pub fn redirectRipLea(
    bytes: []u8,
    mapped: []const u8,
    source: u64,
    offset: usize,
    original_target: u64,
    target: u64,
) !void {
    const instruction = try executable_layout.region(bytes, offset, RIP_LEA_SIZE);
    if (mapped.len < RIP_LEA_SIZE or mapped.ptr != instruction.ptr) return error.InvalidStringReference;
    if (!isRipLea(instruction)) return error.UnsupportedStringReference;
    const decoded = try decode(instruction, source);
    if (decoded.length != RIP_LEA_SIZE or decoded.rip_relative_address != original_target)
        return error.InvalidStringReference;

    const displacement = ripLeaDisplacement(source, target) orelse return error.StringReferenceOutOfRange;
    std.mem.writeInt(i32, bytes[offset + 3 ..][0..4], displacement, .little);
}

test "x86_decoder: redirects RIP-relative LEA at both signed displacement limits" {
    const lea = "\x48\x8d\x15\x00\x00\x00\x00"; // lea rdx, [rip]
    const source: u64 = 0x100000000;
    const original_target = source + RIP_LEA_SIZE;
    const limits = [_]i32{ std.math.minInt(i32), std.math.maxInt(i32) };
    for (limits) |limit| {
        const target: u64 = @intCast(@as(i64, original_target) + limit);
        var bytes = lea.*;
        try redirectRipLea(&bytes, &bytes, source, 0, original_target, target);
        try std.testing.expectEqual(limit, std.mem.readInt(i32, bytes[3..7], .little));
        try std.testing.expectEqual(@as(?u64, target), (try decode(&bytes, source)).rip_relative_address);
    }
}

test "x86_decoder: rejects unsafe RIP-relative LEA redirects without changing bytes" {
    const lea = "\x48\x8d\x15\x00\x00\x00\x00"; // lea rdx, [rip]
    const source: u64 = 0x100000000;
    const original_target = source + RIP_LEA_SIZE;
    var bytes = (lea ++ lea).*;
    const saved = bytes;
    try std.testing.expectError(
        error.InvalidStringReference,
        redirectRipLea(&bytes, bytes[RIP_LEA_SIZE..], source, 0, original_target, original_target + 1),
    );
    try std.testing.expectEqualSlices(u8, &saved, &bytes);
    try std.testing.expectError(
        error.InvalidStringReference,
        redirectRipLea(&bytes, &bytes, source, 0, original_target + 1, original_target + 2),
    );
    try std.testing.expectEqualSlices(u8, &saved, &bytes);

    const out_of_range = [_]u64{
        original_target - (@as(u64, std.math.maxInt(i32)) + 2),
        original_target + (@as(u64, std.math.maxInt(i32)) + 1),
    };
    for (out_of_range) |target| {
        try std.testing.expectError(
            error.StringReferenceOutOfRange,
            redirectRipLea(&bytes, &bytes, source, 0, original_target, target),
        );
        try std.testing.expectEqualSlices(u8, &saved, &bytes);
    }
}

test "x86_decoder: writes near jumps only within signed rel32 limits" {
    const source: u64 = 0x100000000;
    const next = source + NEAR_JUMP_SIZE;
    const limits = [_]i32{ std.math.minInt(i32), std.math.maxInt(i32) };
    for (limits) |limit| {
        const target: u64 = @intCast(@as(i64, next) + limit);
        var code: [NEAR_JUMP_SIZE]u8 = @splat(x86.NOP_OPCODE);
        try writeNearJump(&code, source, target);
        try std.testing.expectEqual(@as(?u64, target), (try decode(&code, source)).branch_target);
    }
    var code: [NEAR_JUMP_SIZE]u8 = @splat(x86.NOP_OPCODE);
    const saved = code;
    const out_of_range = [_]u64{
        next - (@as(u64, std.math.maxInt(i32)) + 2),
        next + (@as(u64, std.math.maxInt(i32)) + 1),
    };
    for (out_of_range) |target| {
        try std.testing.expectError(error.InvalidStringReference, writeNearJump(&code, source, target));
        try std.testing.expectEqualSlices(u8, &saved, &code);
    }
}
