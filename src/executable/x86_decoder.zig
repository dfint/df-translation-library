//! x86-64 instruction decoding for executable patch analysis.

const std = @import("std");
const c = @import("zydis_c");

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
    immediates: [2]?Immediate = @splat(null),
};

/// Decodes one 64-bit x86 instruction at the given virtual address.
pub fn decode(bytes: []const u8, address: u64) error{InvalidInstruction}!Instruction {
    // SAFETY: The bridge initializes the result before returning success.
    var decoded: c.DfDecodedInstruction = undefined;
    if (!c.df_decode_x86_64(bytes.ptr, bytes.len, address, &decoded))
        return error.InvalidInstruction;

    var result: Instruction = .{
        .length = decoded.length,
        .effects = .{
            .displacement = decoded.effects.displacement,
            .memory_width = decoded.effects.memory_width,
            .registers_written = decoded.effects.registers_written,
            .memory_base = decoded.effects.memory_base,
            .destination_register = decoded.effects.destination_register,
            .source_register = decoded.effects.source_register,
            .move_width = decoded.effects.move_width,
            .source_size = decoded.effects.source_size,
            .writes_memory = decoded.effects.writes_memory,
            .immediate_source = decoded.effects.immediate_source,
            .zero_source = decoded.effects.zero_source,
        },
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
    try std.testing.expectError(error.InvalidInstruction, decode(code[reference_offset..][0..3], address + reference_offset));
}
