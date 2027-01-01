//! Checked x86-64 instruction encoding for executable patches.

const std = @import("std");
const executable_layout = @import("../common/executable_layout.zig");
const x86 = @import("x86_constants.zig");
const decoder = @import("x86_decoder.zig");

const registers = @import("x86_registers.zig");
const Gpr = registers.Gpr;
const Xmm = registers.Xmm;

/// Encodes an x86-64 REX prefix byte.
pub fn rexByte(comptime w: bool, comptime r: bool, comptime x: bool, comptime b: bool) u8 {
    return 0x40 |
        (@as(u8, @intFromBool(w)) << 3) |
        (@as(u8, @intFromBool(r)) << 2) |
        (@as(u8, @intFromBool(x)) << 1) |
        @intFromBool(b);
}

/// Encodes an x86-64 ModR/M byte.
pub fn modRmByte(comptime mod: u2, comptime reg: u3, comptime rm: u3) u8 {
    return (@as(u8, mod) << 6) | (@as(u8, reg) << 3) | @as(u8, rm);
}

/// Encodes a 64-bit `lea reg, [rip + disp32]` prefix.
pub fn leaRipPrefix(comptime reg: Gpr) *const [3]u8 {
    return comptime &.{
        rexByte(true, reg.encoding() >= 8, false, false),
        x86.LEA_OPCODE,
        modRmByte(0, @truncate(reg.encoding()), 5),
    };
}

/// Encodes a `mov r32, imm32` prefix.
pub fn movImm32Prefix(comptime reg: Gpr) *const [if (reg.encoding() >= 8) 2 else 1]u8 {
    return comptime blk: {
        const opcode: u8 = 0xb8 + (reg.encoding() & 7);
        if (reg.encoding() >= 8) break :blk &.{ rexByte(false, false, false, true), opcode };
        break :blk &.{opcode};
    };
}

/// Encodes a `mov r64, imm64` prefix.
pub fn movImm64Prefix(comptime reg: Gpr) *const [2]u8 {
    return comptime &.{
        rexByte(true, false, false, reg.encoding() >= 8),
        0xb8 + (reg.encoding() & 7),
    };
}

/// Encodes a 64-bit register-to-register `mov dst, src` using opcode `0x89` (r/m64 <- r64).
pub fn movRegToRm(comptime dst: Gpr, comptime src: Gpr) *const [3]u8 {
    return comptime &.{
        rexByte(true, src.encoding() >= 8, false, dst.encoding() >= 8),
        x86.MOV_REG_TO_RM_OPCODE,
        modRmByte(3, @truncate(src.encoding()), @truncate(dst.encoding())),
    };
}

/// Encodes a 64-bit register-to-register `mov dst, src` using opcode `0x8b` (r64 <- r/m64).
pub fn movRmToReg(comptime dst: Gpr, comptime src: Gpr) *const [3]u8 {
    return comptime &.{
        rexByte(true, dst.encoding() >= 8, false, src.encoding() >= 8),
        x86.MOV_RM_TO_REG_OPCODE,
        modRmByte(3, @truncate(dst.encoding()), @truncate(src.encoding())),
    };
}

/// Encodes a 64-bit register-to-register `add dst, src` using opcode `0x01` (r/m64 += r64).
pub fn addReg(comptime dst: Gpr, comptime src: Gpr) *const [3]u8 {
    return comptime &.{
        rexByte(true, src.encoding() >= 8, false, dst.encoding() >= 8),
        0x01,
        modRmByte(3, @truncate(src.encoding()), @truncate(dst.encoding())),
    };
}

/// Encodes a 64-bit register-to-register `cmp lhs, rhs` using opcode `0x39` (r/m64 vs r64).
pub fn cmpReg(comptime lhs: Gpr, comptime rhs: Gpr) *const [3]u8 {
    return comptime &.{
        rexByte(true, rhs.encoding() >= 8, false, lhs.encoding() >= 8),
        x86.CMP_REG_TO_RM_OPCODE,
        modRmByte(3, @truncate(rhs.encoding()), @truncate(lhs.encoding())),
    };
}

/// Encodes a zero-extending RIP-relative load (`movzx dst, byte/word ptr [rip + disp32]`).
pub fn movzxRipPrefix(comptime dst: Gpr, comptime byte_width: u8) *const [3]u8 {
    const opcode: u8 = switch (byte_width) {
        1 => 0xb6,
        2 => 0xb7,
        else => @compileError("movzxRipPrefix supports only 1- or 2-byte loads"),
    };
    return comptime &.{
        x86.TWO_BYTE_OPCODE_ESCAPE,
        opcode,
        modRmByte(0, @truncate(dst.encoding()), 5),
    };
}

/// Encodes an XMM RIP-relative load (`movups`/`movaps xmm, [rip + disp32]`).
pub fn movXmmRipPrefix(comptime dst: Xmm, comptime aligned: bool) *const [3]u8 {
    return comptime &.{
        x86.TWO_BYTE_OPCODE_ESCAPE,
        if (aligned) 0x28 else 0x10,
        modRmByte(0, @truncate(dst.slot() - 1), 5),
    };
}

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

/// Builds a MOV immediate store prefix, including the operand-size override or REX.W when needed.
fn movImmediatePrefix(
    comptime base: Gpr,
    comptime Displacement: type,
    comptime Immediate: type,
    comptime qword: bool,
) []const u8 {
    return comptime blk: {
        const size_override: []const u8 = switch (Immediate) {
            u8, u32 => &.{},
            i32 => if (qword) &.{} else @compileError("i32 immediate is only valid for qword stores"),
            u16 => x86.OPERAND_SIZE_OVERRIDE_PREFIX,
            else => @compileError("expected u8, u16, u32, or i32 x86 immediate"),
        };
        const rex: []const u8 = if (qword)
            (if (base.encoding() >= 8) &.{0x49} else &.{0x48})
        else if (base.encoding() >= 8)
            &.{0x41}
        else
            &.{};
        const opcode = if (Immediate == u8) x86.MOV_IMM8_TO_RM8_OPCODE else x86.MOV_IMM_TO_RM_OPCODE;
        const operand = baseOperand(base, 0, Displacement);
        break :blk &(size_override[0..size_override.len].* ++ rex[0..rex.len].* ++
            [_]u8{opcode} ++ operand[0..operand.len].*);
    };
}

/// Returns the length of a MOV immediate store for the exact operand form.
fn movImmediateSize(
    comptime base: Gpr,
    comptime Displacement: type,
    comptime Immediate: type,
    comptime qword: bool,
) usize {
    return movImmediatePrefix(base, Displacement, Immediate, qword).len + @sizeOf(Displacement) + @sizeOf(Immediate);
}

fn movImmediateImpl(
    comptime base: Gpr,
    displacement: anytype,
    immediate: anytype,
    comptime qword: bool,
) [movImmediateSize(base, @TypeOf(displacement), @TypeOf(immediate), qword)]u8 {
    const Displacement = @TypeOf(displacement);
    const Immediate = @TypeOf(immediate);
    const prefix = comptime movImmediatePrefix(base, Displacement, Immediate, qword);
    var instruction: [movImmediateSize(base, Displacement, Immediate, qword)]u8 = undefined;
    @memcpy(instruction[0..prefix.len], prefix);
    if (Displacement != void)
        std.mem.writeInt(Displacement, instruction[prefix.len..][0..@sizeOf(Displacement)], displacement, .little);
    std.mem.writeInt(Immediate, instruction[prefix.len + @sizeOf(Displacement) ..], immediate, .little);
    return instruction;
}

/// Encodes MOV [base + displacement], imm. Pass void to omit the displacement.
pub fn movImmediate(
    comptime base: Gpr,
    displacement: anytype,
    immediate: anytype,
) [movImmediateSize(base, @TypeOf(displacement), @TypeOf(immediate), false)]u8 {
    return movImmediateImpl(base, displacement, immediate, false);
}

/// Encodes MOV qword ptr [base + displacement], sign_ext(imm32). Pass void to omit the displacement.
pub fn movQwordImmediate(
    comptime base: Gpr,
    displacement: anytype,
    immediate: i32,
) [movImmediateSize(base, @TypeOf(displacement), i32, true)]u8 {
    return movImmediateImpl(base, displacement, immediate, true);
}

/// Returns the byte length of a MOV immediate byte store with the given operand form.
pub fn movByteImmediateSize(comptime base: Gpr, comptime Displacement: type) usize {
    return movImmediateSize(base, Displacement, u8, false);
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

/// Condition code nibble for x86 conditional jump (`Jcc`) instructions.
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
pub fn rel32(source: u64, target: u64, instruction_length: usize) ?i32 {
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
    const qword = movQwordImmediate(.rbp, @as(i8, -0x48), 0x0f);
    try std.testing.expectEqualSlices(u8, "\x48\xc7\x45\xb8\x0f\x00\x00\x00", &qword);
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

test "x86_encoder: comptime instruction builders match encodings" {
    try std.testing.expectEqualStrings("\x48\x8d\x05", leaRipPrefix(.rax));
    try std.testing.expectEqualStrings("\x4c\x8d\x0d", leaRipPrefix(.r9));
    try std.testing.expectEqualStrings("\xb9", movImm32Prefix(.rcx));
    try std.testing.expectEqualStrings("\x41\xbe", movImm32Prefix(.r14));
    try std.testing.expectEqualStrings("\x48\xbf", movImm64Prefix(.rdi));
    try std.testing.expectEqualStrings("\x48\x8b\xc8", movRmToReg(.rcx, .rax));
    try std.testing.expectEqualStrings("\x4d\x8b\xc7", movRmToReg(.r8, .r15));
    try std.testing.expectEqualStrings("\x48\x89\xc7", movRegToRm(.rdi, .rax));
    try std.testing.expectEqualStrings("\x4c\x89\x65", x86.MOV_RBP_DISP8_R12_PREFIX);
    try std.testing.expectEqualStrings("\x4c\x01\xea", addReg(.rdx, .r13));
    try std.testing.expectEqualStrings("\x4c\x39\xde", cmpReg(.rsi, .r11));
    try std.testing.expectEqualStrings("\x0f\xb6\x0d", movzxRipPrefix(.rcx, 1));
    try std.testing.expectEqualStrings("\x0f\xb7\x05", movzxRipPrefix(.rax, 2));
    try std.testing.expectEqualStrings("\x0f\x10\x05", movXmmRipPrefix(.xmm0, false));
    try std.testing.expectEqualStrings("\x0f\x28\x0d", movXmmRipPrefix(.xmm1, true));
}
