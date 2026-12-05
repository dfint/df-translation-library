//! Shared x86-64 instruction layouts and displacement arithmetic.

const std = @import("std");
const x86 = @import("x86_constants.zig");

pub const RIP_LEA_DISPLACEMENT_OFFSET = 3;
pub const RIP_LEA_SIZE = RIP_LEA_DISPLACEMENT_OFFSET + @sizeOf(i32);
pub const NEAR_JUMP_SIZE = 1 + @sizeOf(i32);
pub const NEAR_CONDITIONAL_JUMP_SIZE = 2 + @sizeOf(i32);

/// Recognizes the encoding of a 64-bit LEA with a 32-bit RIP displacement.
pub fn isRipLea(code: []const u8) bool {
    return code.len >= RIP_LEA_SIZE and code[0] & 0xf8 == 0x48 and
        code[1] == x86.LEA_OPCODE and code[2] & 0xc7 == 0x05;
}

/// Returns the signed rel32 from the end of the instruction to the target.
pub fn rel32(source: u64, target: u64, instruction_length: usize) ?i32 {
    return std.math.cast(i32, @as(i128, target) - source - instruction_length);
}
