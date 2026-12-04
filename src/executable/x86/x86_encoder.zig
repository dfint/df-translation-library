//! Checked x86-64 instruction encoding for executable patches.

const std = @import("std");
const decoder = @import("x86_decoder.zig");
const encoding = @import("x86_encoding_common.zig");
const x86 = @import("x86_constants.zig");
const executable_layout = @import("../common/executable_layout.zig");

/// Encodes a near jump after verifying that the destination fits in a signed rel32.
pub fn writeNearJump(code: *[encoding.NEAR_JUMP_SIZE]u8, address: u64, target: u64) !void {
    const displacement = encoding.rel32(address, target, encoding.NEAR_JUMP_SIZE) orelse
        return error.InvalidStringReference;
    code[0] = x86.JMP_REL32_OPCODE;
    std.mem.writeInt(i32, code[1..], displacement, .little);
}

/// Encodes a direct near call after checking its signed displacement.
pub fn writeNearCall(code: *[encoding.NEAR_JUMP_SIZE]u8, address: u64, target: u64) !void {
    const displacement = encoding.rel32(address, target, encoding.NEAR_JUMP_SIZE) orelse
        return error.InvalidStringReference;
    code[0] = x86.CALL_REL32_OPCODE;
    std.mem.writeInt(i32, code[1..], displacement, .little);
}

/// Returns the signed displacement between addresses in the same coordinate system.
pub fn ripLeaDisplacement(source: u64, target: u64) ?i32 {
    return encoding.rel32(source, target, encoding.RIP_LEA_SIZE);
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
    const instruction = try executable_layout.region(bytes, offset, encoding.RIP_LEA_SIZE);
    if (mapped.len < encoding.RIP_LEA_SIZE or mapped.ptr != instruction.ptr) return error.InvalidStringReference;
    if (!encoding.isRipLea(instruction)) return error.UnsupportedStringReference;
    const decoded = try decoder.decode(instruction, source);
    if (decoded.length != encoding.RIP_LEA_SIZE or decoded.rip_relative_address != original_target)
        return error.InvalidStringReference;

    const displacement = ripLeaDisplacement(source, target) orelse return error.StringReferenceOutOfRange;
    std.mem.writeInt(i32, bytes[offset + encoding.RIP_LEA_DISPLACEMENT_OFFSET ..][0..4], displacement, .little);
}

test "x86_encoder: redirects RIP-relative LEA at both signed displacement limits" {
    const lea = "\x48\x8d\x15\x00\x00\x00\x00"; // lea rdx, [rip]
    const source: u64 = 0x100000000;
    const original_target = source + encoding.RIP_LEA_SIZE;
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
        const field = bytes[encoding.RIP_LEA_DISPLACEMENT_OFFSET..][0..4];
        try std.testing.expectEqual(limit, std.mem.readInt(i32, field, .little));
        try std.testing.expectEqual(@as(?u64, target), (try decoder.decode(&bytes, source)).rip_relative_address);
    }
}

test "x86_encoder: rejects unsafe RIP-relative LEA redirects without changing bytes" {
    const lea = "\x48\x8d\x15\x00\x00\x00\x00"; // lea rdx, [rip]
    const source: u64 = 0x100000000;
    const original_target = source + encoding.RIP_LEA_SIZE;
    var bytes = (lea ++ lea).*;
    const saved = bytes;
    try std.testing.expectError(
        error.InvalidStringReference,
        redirectRipLea(
            &bytes,
            bytes[encoding.RIP_LEA_SIZE..],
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
    const next = source + encoding.NEAR_JUMP_SIZE;
    const limits = [_]i32{ std.math.minInt(i32), std.math.maxInt(i32) };
    for (limits) |limit| {
        const target: u64 = @intCast(@as(i64, next) + limit);
        var code: [encoding.NEAR_JUMP_SIZE]u8 = @splat(x86.NOP_OPCODE);
        try writeNearJump(&code, source, target);
        try std.testing.expectEqual(@as(?u64, target), (try decoder.decode(&code, source)).branch_target);
    }
    var code: [encoding.NEAR_JUMP_SIZE]u8 = @splat(x86.NOP_OPCODE);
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
