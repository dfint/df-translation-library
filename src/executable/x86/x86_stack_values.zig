//! Byte-level constant and provenance tracking for one traced stack buffer.

const std = @import("std");
const trace = @import("x86_trace.zig");

/// One-based base register slot in Zydis general-purpose register order.
pub const StackBase = enum(u8) { rsp = 5, rbp = 6 };

/// Recovered byte value on the stack together with its store and immediate origin addresses.
pub const Byte = struct {
    value: u8,
    store_address: ?u64 = null,
    immediate_address: ?u64 = null,
};

const Register = [8]?Byte;
const unknown: Register = @splat(null);

/// Reconstructs known bytes at the path endpoint. A null byte is unknown.
/// The caller supplies the output buffer and owns its storage.
pub fn recover(path: trace.Path, base: StackBase, displacement: i64, output: []?Byte) !void {
    @memset(output, null);
    const end = std.math.add(i64, displacement, std.math.cast(i64, output.len) orelse
        return error.InvalidBufferRange) catch return error.InvalidBufferRange;
    const base_slot = @backingInt(base);
    var registers: [16]Register = @splat(unknown);
    for (path.steps) |step| {
        const instruction = step.instruction;
        if (instruction.flow == .call or instruction.flow == .ret or instruction.flow == .stop) break;
        const effects = instruction.effects;
        var source: Register = unknown;
        if (effects.immediate_source) {
            if (instruction.immediates[0]) |immediate| {
                for (source[0..effects.move_width], 0..) |*cell, index| {
                    cell.* = .{
                        .value = @truncate(immediate.value >> @intCast(index * 8)),
                        .immediate_address = if (index * 8 < immediate.bit_size)
                            step.address + immediate.byte_offset + index
                        else
                            null,
                    };
                }
            }
        } else if (effects.zero_source) {
            @memset(source[0..effects.move_width], .{ .value = 0 });
        } else if (effects.source_register != 0) {
            const count = @min(effects.move_width, effects.source_size);
            @memcpy(source[0..count], registers[effects.source_register - 1][0..count]);
        }

        const base_changed = effects.registers_written & (@as(u16, 1) << @intCast(base_slot - 1)) != 0;
        for (&registers, 0..) |*register, index| {
            if (effects.registers_written & (@as(u16, 1) << @intCast(index)) != 0) register.* = unknown;
        }
        if (effects.destination_register != 0 and
            (effects.immediate_source or effects.zero_source or effects.source_register != 0))
        {
            const destination = &registers[effects.destination_register - 1];
            @memcpy(destination[0..effects.move_width], source[0..effects.move_width]);
            if (effects.move_width == 4) @memset(destination[4..], .{ .value = 0 });
        }
        if (base_changed or (effects.writes_memory and effects.memory_base != base_slot)) {
            @memset(output, null);
            if (base_changed) return;
        } else if (effects.writes_memory) {
            const write_end = std.math.add(i64, effects.displacement, effects.memory_width) catch {
                @memset(output, null);
                continue;
            };
            var position = @max(displacement, effects.displacement);
            const stop = @min(end, write_end);
            while (position < stop) : (position += 1) {
                const output_index: usize = @intCast(position - displacement);
                const source_index: usize = @intCast(position - effects.displacement);
                output[output_index] = null;
                if (source_index < effects.move_width) {
                    if (source[source_index]) |byte| {
                        var written = byte;
                        written.store_address = step.address;
                        output[output_index] = written;
                    }
                }
            }
        }
    }
}

test "x86_stack_values: recovers different bytes per path and the latest overlapping write" {
    const allocator = std.testing.allocator;
    // Write ABC and NUL, then replace B with X or Y before the shared call.
    const code =
        "\xc7\x04$ABC\x00" ++ // mov    DWORD PTR [rsp],0x434241
        "t\x07" ++ // je     0x10
        "\xc6D$\x01X" ++ // mov    BYTE PTR [rsp+0x1],0x58
        "\xeb\x05" ++ // jmp    0x15
        "\xc6D$\x01Y" ++ // mov    BYTE PTR [rsp+0x1],0x59
        "\xe8\x00\x00\x00\x00"; // call   0x1a
    const result = try trace.trace(
        allocator,
        code,
        0x1000,
        0x1000,
        .{},
    );
    defer result.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 2), result.paths.len);
    for (result.paths, [_]u8{ 'X', 'Y' }, [_]u64{ 0x100d, 0x1014 }) |path, expected, origin| {
        try std.testing.expectEqual(trace.End.call, path.end);
        var bytes: [4]?Byte = undefined;
        try recover(path, .rsp, 0, &bytes);
        try std.testing.expectEqualSlices(u8, &.{ 'A', expected, 'C', 0 }, &.{
            bytes[0].?.value, bytes[1].?.value, bytes[2].?.value, bytes[3].?.value,
        });
        try std.testing.expectEqual(@as(?u64, origin), bytes[1].?.immediate_address);
    }
}

test "x86_stack_values: invalidates bytes overwritten by an unknown register" {
    const allocator = std.testing.allocator;
    const code =
        "\xc7\x04$ABC\x00" ++ // mov    DWORD PTR [rsp],0x434241
        "\x88D$\x01" ++ // mov    BYTE PTR [rsp+0x1],al
        "\xc3"; // ret
    const result = try trace.trace(
        allocator,
        code,
        0,
        0,
        .{},
    );
    defer result.deinit(allocator);
    var bytes: [4]?Byte = undefined;
    try recover(result.paths[0], .rsp, 0, &bytes);
    try std.testing.expectEqual(@as(?Byte, null), bytes[1]);
    try std.testing.expectEqual(@as(u8, 'C'), bytes[2].?.value);
}
