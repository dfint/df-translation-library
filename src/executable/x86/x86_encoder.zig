//! Checked x86-64 instruction encoding for executable patches.

const std = @import("std");
const decoder = @import("x86_decoder.zig");
const x86 = @import("x86_constants.zig");
const executable_layout = @import("../common/executable_layout.zig");

const Gpr = @import("x86_registers.zig").Gpr;

/// Encodes ModRM and the optional no-index SIB for a base register with a signed displacement.
fn baseOperand(comptime base: Gpr, comptime reg_field: u3, comptime Displacement: type) []const u8 {
    return comptime blk: {
        const mode: u8 = switch (Displacement) {
            void => if (base.encoding() & 7 != 5) 0 else @compileError("RBP and R13 require a displacement"),
            i8 => 0x40,
            i32 => 0x80,
            else => @compileError("expected i8 or i32 x86 displacement"),
        };
        const rm = base.encoding() & 7;
        const modrm = mode | (@as(u8, reg_field) << 3) | rm;
        break :blk if (rm == Gpr.rsp.encoding()) &.{ modrm, x86.RSP_SIB } else &.{modrm};
    };
}

/// Builds a 64-bit LEA prefix with a base register and an explicitly sized displacement.
pub fn leaBasePrefix(comptime dest: Gpr, comptime base: Gpr, comptime Displacement: type) []const u8 {
    return comptime blk: {
        const rex = 0x48 | ((dest.encoding() >> 3) << 2) | (base.encoding() >> 3);
        const operand = baseOperand(base, @truncate(dest.encoding()), Displacement);
        break :blk &([_]u8{ rex, x86.LEA_OPCODE } ++ operand[0..operand.len].*);
    };
}

/// Encodes 64-bit LEA with the displacement width specified by the operand type.
pub fn leaBase(
    comptime dest: Gpr,
    comptime base: Gpr,
    displacement: anytype,
) [leaBasePrefix(dest, base, @TypeOf(displacement)).len + @sizeOf(@TypeOf(displacement))]u8 {
    const Displacement = @TypeOf(displacement);
    const prefix = comptime leaBasePrefix(dest, base, Displacement);
    var instruction: [prefix.len + @sizeOf(Displacement)]u8 = undefined;
    @memcpy(instruction[0..prefix.len], prefix);
    std.mem.writeInt(Displacement, instruction[prefix.len..], displacement, .little);
    return instruction;
}

/// Builds a MOV immediate store prefix, including the operand-size override when needed.
fn movImmediatePrefix(comptime base: Gpr, comptime Displacement: type, comptime Immediate: type) []const u8 {
    return comptime blk: {
        const size_override: []const u8 = switch (Immediate) {
            u8, u32 => &.{},
            u16 => x86.OPERAND_SIZE_OVERRIDE_PREFIX,
            else => @compileError("expected u8, u16 or u32 x86 immediate"),
        };
        const rex: []const u8 = if (base.encoding() >= 8) &.{0x41} else &.{};
        const opcode = if (Immediate == u8) x86.MOV_IMM8_TO_RM8_OPCODE else x86.MOV_IMM_TO_RM_OPCODE;
        const operand = baseOperand(base, 0, Displacement);
        break :blk &(size_override[0..size_override.len].* ++ rex[0..rex.len].* ++
            [_]u8{opcode} ++ operand[0..operand.len].*);
    };
}

/// Returns the length of a MOV immediate store for the exact operand form.
fn movImmediateSize(comptime base: Gpr, comptime Displacement: type, comptime Immediate: type) usize {
    return movImmediatePrefix(base, Displacement, Immediate).len + @sizeOf(Displacement) + @sizeOf(Immediate);
}

/// Encodes MOV [base + displacement], imm. Pass void to omit the displacement.
pub fn movImmediate(
    comptime base: Gpr,
    displacement: anytype,
    immediate: anytype,
) [movImmediateSize(base, @TypeOf(displacement), @TypeOf(immediate))]u8 {
    const Displacement = @TypeOf(displacement);
    const Immediate = @TypeOf(immediate);
    const prefix = comptime movImmediatePrefix(base, Displacement, Immediate);
    var instruction: [movImmediateSize(base, Displacement, Immediate)]u8 = undefined;
    @memcpy(instruction[0..prefix.len], prefix);
    if (Displacement != void)
        std.mem.writeInt(Displacement, instruction[prefix.len..][0..@sizeOf(Displacement)], displacement, .little);
    std.mem.writeInt(Immediate, instruction[prefix.len + @sizeOf(Displacement) ..], immediate, .little);
    return instruction;
}

/// Returns the byte length of a MOV immediate byte store with the given operand form.
pub fn movByteImmediateSize(comptime base: Gpr, comptime Displacement: type) usize {
    return movImmediateSize(base, Displacement, u8);
}

/// Encodes MOV byte ptr [base + displacement], immediate.
pub fn movByteImmediate(
    comptime base: Gpr,
    displacement: anytype,
    immediate: u8,
) [movByteImmediateSize(base, @TypeOf(displacement))]u8 {
    return movImmediate(base, displacement, immediate);
}

/// Returns the signed displacement for a near jump, if the target is reachable.
pub fn nearJumpDisplacement(source: u64, target: u64) ?i32 {
    return rel32(source, target, x86.NEAR_JUMP_SIZE);
}

/// Encodes a near jump after verifying that the destination fits in a signed rel32.
pub fn writeNearJump(code: *[x86.NEAR_JUMP_SIZE]u8, address: u64, target: u64) !void {
    const displacement = nearJumpDisplacement(address, target) orelse
        return error.InvalidStringReference;
    code[0] = x86.JMP_REL32_OPCODE;
    std.mem.writeInt(i32, code[1..], displacement, .little);
}

pub const Condition = enum(u4) {
    equal = 4,
    not_equal = 5,
    below_or_equal = 6,
    above = 7,
};

/// Encodes a conditional near jump after checking the signed rel32 displacement.
pub fn writeNearConditionalJump(
    condition: Condition,
    code: *[x86.NEAR_CONDITIONAL_JUMP_SIZE]u8,
    address: u64,
    target: u64,
) !void {
    const displacement = rel32(address, target, x86.NEAR_CONDITIONAL_JUMP_SIZE) orelse
        return error.InvalidStringReference;
    code[0] = x86.TWO_BYTE_OPCODE_ESCAPE;
    code[1] = x86.NEAR_CONDITIONAL_OPCODE_BASE | @backingInt(condition);
    std.mem.writeInt(i32, code[2..], displacement, .little);
}

/// Encodes a direct near call after checking its signed displacement.
pub fn writeNearCall(code: *[x86.NEAR_JUMP_SIZE]u8, address: u64, target: u64) !void {
    const displacement = rel32(address, target, x86.NEAR_JUMP_SIZE) orelse
        return error.InvalidStringReference;
    code[0] = x86.CALL_REL32_OPCODE;
    std.mem.writeInt(i32, code[1..], displacement, .little);
}

/// Encodes LEA reg, [RIP + disp32] with an already verified displacement.
pub fn ripLea(comptime dest: Gpr, displacement: i32) [x86.RIP_LEA_SIZE]u8 {
    const register = comptime dest.encoding();
    var instruction: [x86.RIP_LEA_SIZE]u8 = undefined;
    instruction[0] = 0x48 | ((register >> 3) << 2);
    instruction[1] = x86.LEA_OPCODE;
    instruction[2] = 0x05 | ((register & 7) << 3);
    std.mem.writeInt(i32, instruction[x86.RIP_LEA_DISPLACEMENT_OFFSET..], displacement, .little);
    return instruction;
}

/// Writes a RIP-relative LEA after checking that the target is reachable.
pub fn writeRipLea(
    comptime dest: Gpr,
    code: *[x86.RIP_LEA_SIZE]u8,
    source: u64,
    target: u64,
) !void {
    const displacement = ripLeaDisplacement(source, target) orelse return error.StringReferenceOutOfRange;
    code.* = ripLea(dest, displacement);
}

/// Returns the signed rel32 from the end of the instruction to the target.
fn rel32(source: u64, target: u64, instruction_length: usize) ?i32 {
    return std.math.cast(i32, @as(i128, target) - source - instruction_length);
}

/// Returns the signed displacement between addresses in the same coordinate system.
pub fn ripLeaDisplacement(source: u64, target: u64) ?i32 {
    return rel32(source, target, x86.RIP_LEA_SIZE);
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
    const instruction = try executable_layout.region(bytes, offset, x86.RIP_LEA_SIZE);
    if (mapped.len < x86.RIP_LEA_SIZE or mapped.ptr != instruction.ptr) return error.InvalidStringReference;
    if (!decoder.isRipLea(instruction)) return error.UnsupportedStringReference;
    const decoded = try decoder.decode(instruction, source);
    if (decoded.length != x86.RIP_LEA_SIZE or decoded.rip_relative_address != original_target)
        return error.InvalidStringReference;

    const displacement = ripLeaDisplacement(source, target) orelse return error.StringReferenceOutOfRange;
    std.mem.writeInt(i32, bytes[offset + x86.RIP_LEA_DISPLACEMENT_OFFSET ..][0..4], displacement, .little);
}

test "x86_encoder: redirects RIP-relative LEA at both signed displacement limits" {
    const lea = "\x48\x8d\x15\x00\x00\x00\x00"; // lea rdx, [rip]
    const source: u64 = 0x100000000;
    const original_target = source + x86.RIP_LEA_SIZE;
    const limits = [_]i32{ std.math.minInt(i32), std.math.maxInt(i32) };
    for (limits) |limit| {
        const target: u64 = @intCast(@as(i64, original_target) + limit);
        var bytes = lea.*;
        try redirectRipLea(
            &bytes,
            &bytes,
            source,
            0,
            original_target,
            target,
        );
        const field = bytes[x86.RIP_LEA_DISPLACEMENT_OFFSET..][0..4];
        try std.testing.expectEqual(limit, std.mem.readInt(i32, field, .little));
        try std.testing.expectEqual(@as(?u64, target), (try decoder.decode(&bytes, source)).rip_relative_address);
    }
}

test "x86_encoder: rejects unsafe RIP-relative LEA redirects without changing bytes" {
    const lea = "\x48\x8d\x15\x00\x00\x00\x00"; // lea rdx, [rip]
    const source: u64 = 0x100000000;
    const original_target = source + x86.RIP_LEA_SIZE;
    var bytes = (lea ++ lea).*;
    const saved = bytes;
    try std.testing.expectError(
        error.InvalidStringReference,
        redirectRipLea(
            &bytes,
            bytes[x86.RIP_LEA_SIZE..],
            source,
            0,
            original_target,
            original_target + 1,
        ),
    );
    try std.testing.expectEqualSlices(u8, &saved, &bytes);
    try std.testing.expectError(
        error.InvalidStringReference,
        redirectRipLea(
            &bytes,
            &bytes,
            source,
            0,
            original_target + 1,
            original_target + 2,
        ),
    );
    try std.testing.expectEqualSlices(u8, &saved, &bytes);

    const out_of_range = [_]u64{
        original_target - (@as(u64, std.math.maxInt(i32)) + 2),
        original_target + (@as(u64, std.math.maxInt(i32)) + 1),
    };
    for (out_of_range) |target| {
        try std.testing.expectError(
            error.StringReferenceOutOfRange,
            redirectRipLea(
                &bytes,
                &bytes,
                source,
                0,
                original_target,
                target,
            ),
        );
        try std.testing.expectEqualSlices(u8, &saved, &bytes);
    }
}

test "x86_encoder: writes near jumps only within signed rel32 limits" {
    const source: u64 = 0x100000000;
    const next = source + x86.NEAR_JUMP_SIZE;
    const limits = [_]i32{ std.math.minInt(i32), std.math.maxInt(i32) };
    for (limits) |limit| {
        const target: u64 = @intCast(@as(i64, next) + limit);
        var code: [x86.NEAR_JUMP_SIZE]u8 = @splat(x86.NOP_OPCODE);
        try writeNearJump(&code, source, target);
        try std.testing.expectEqual(@as(?u64, target), (try decoder.decode(&code, source)).branch_target);
    }
    var code: [x86.NEAR_JUMP_SIZE]u8 = @splat(x86.NOP_OPCODE);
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

test "x86_encoder: encodes LEA prefixes with explicit displacement widths and no-index SIB" {
    try std.testing.expectEqualSlices(u8, "\x4d\x8d\x7d", leaBasePrefix(.r15, .r13, i8));
    try std.testing.expectEqualSlices(u8, "\x4d\x8d\xbd", leaBasePrefix(.r15, .r13, i32));
    try std.testing.expectEqualSlices(u8, "\x4c\x8d\x44\x24", leaBasePrefix(.r8, .rsp, i8));
}

test "x86_encoder: writes the displacement in a complete base-relative LEA" {
    const stack = leaBase(.rdx, .rsp, @as(i8, 0x70));
    const object = leaBase(.rcx, .rbp, @as(i32, -0x150));
    try std.testing.expectEqualSlices(u8, "\x48\x8d\x54\x24\x70", &stack);
    try std.testing.expectEqualSlices(u8, "\x48\x8d\x8d\xb0\xfe\xff\xff", &object);
}

test "x86_encoder: encodes immediate byte stores at signed displacement boundaries" {
    const short = movByteImmediate(.rax, @as(i8, 127), 'a');
    const wide = movByteImmediate(.rax, @as(i32, 128), 'b');
    const extended = movByteImmediate(.r12, @as(i8, -128), 'c');
    try std.testing.expectEqualSlices(u8, "\xc6\x40\x7f" ++ "a", &short);
    try std.testing.expectEqualSlices(u8, "\xc6\x80\x80\x00\x00\x00" ++ "b", &wide);
    try std.testing.expectEqualSlices(u8, "\x41\xc6\x44\x24\x80" ++ "c", &extended);

    const decoded = try decoder.decode(&extended, 0);
    try std.testing.expectEqual(Gpr.r12.slot(), decoded.effects.memory_base);
    try std.testing.expectEqual(@as(i64, -128), decoded.effects.displacement);
    try std.testing.expect(decoded.effects.immediate_source);
}

test "x86_encoder: emits RIP-relative LEA for extended registers and checks the range" {
    const source: u64 = 0x100000000;
    var code: [x86.RIP_LEA_SIZE]u8 = undefined;
    try writeRipLea(.r10, &code, source, source + 6);
    try std.testing.expectEqualSlices(u8, "\x4c\x8d\x15\xff\xff\xff\xff", &code);
    try std.testing.expectEqual(@as(?u64, source + 6), (try decoder.decode(&code, source)).rip_relative_address);
    const saved = code;
    try std.testing.expectError(error.StringReferenceOutOfRange, writeRipLea(.rdx, &code, source, 0));
    try std.testing.expectEqual(saved, code);
}

test "x86_encoder: preserves word and dword store addressing forms" {
    const word = movImmediate(.r12, @as(i8, 0), @as(u16, 0x1234));
    const dword = movImmediate(.rbx, {}, @as(u32, 0x12345678));
    try std.testing.expectEqualSlices(u8, "\x66\x41\xc7\x44\x24\x00\x34\x12", &word);
    try std.testing.expectEqualSlices(u8, "\xc7\x03\x78\x56\x34\x12", &dword);
}

test "x86_encoder: writes conditional near jumps and rejects unreachable targets" {
    const source: u64 = 0x100000000;
    var code: [x86.NEAR_CONDITIONAL_JUMP_SIZE]u8 = undefined;
    try writeNearConditionalJump(.not_equal, &code, source, source);
    try std.testing.expectEqualSlices(u8, "\x0f\x85\xfa\xff\xff\xff", &code);
    try std.testing.expectEqual(@as(?u64, source), (try decoder.decode(&code, source)).branch_target);
    const saved = code;
    try std.testing.expectError(error.InvalidStringReference, writeNearConditionalJump(.above, &code, source, 0));
    try std.testing.expectEqual(saved, code);
}
