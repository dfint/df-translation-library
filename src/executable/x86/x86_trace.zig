//! Bounded local control-flow traversal for x86-64 executable code.

const std = @import("std");
const decoder = @import("x86_decoder.zig");

/// Single instruction step recorded along a traced execution path.
pub const Step = struct {
    address: u64,
    instruction: decoder.Instruction,
};

/// Reason a traced execution path terminated.
pub const End = enum {
    call,
    ret,
    indirect_jump,
    outside_code,
    invalid_instruction,
    loop,
    instruction_limit,
    stop,
};

/// Sequence of decoded instructions from a start address to a termination point.
pub const Path = struct {
    steps: []const Step,
    end: End,
    end_address: u64,
};

/// Limits controlling bounded control-flow tracing.
pub const Options = struct {
    max_instructions_per_path: usize = 256,
    max_paths: usize = 64,
};

/// Collection of execution paths produced by bounded control-flow tracing.
pub const Trace = struct {
    paths: []const Path,

    /// Releases all paths and their instruction lists.
    pub fn deinit(self: Trace, allocator: std.mem.Allocator) void {
        for (self.paths) |path| allocator.free(path.steps);
        allocator.free(self.paths);
    }
};

const Pending = struct {
    address: u64,
    prefix_len: usize,
};

/// Traces from a known instruction boundary within one contiguous code range.
/// Keeps separate instruction histories at joins. Call and return instructions
/// are recorded as the last step, without following the call or evaluating it.
pub fn trace(
    allocator: std.mem.Allocator,
    code: []const u8,
    base: u64,
    start: u64,
    options: Options,
) !Trace {
    const limit = std.math.add(u64, base, code.len) catch return error.InvalidCodeRange;
    if (start < base or start >= limit) return error.InvalidStartAddress;

    var steps: std.ArrayList(Step) = .empty;
    defer steps.deinit(allocator);
    var pending: std.ArrayList(Pending) = .empty;
    defer pending.deinit(allocator);
    var paths: std.ArrayList(Path) = .empty;
    defer paths.deinit(allocator);
    errdefer {
        for (paths.items) |path| allocator.free(path.steps);
    }

    try pending.append(allocator, .{ .address = start, .prefix_len = 0 });
    while (pending.pop()) |next| {
        if (paths.items.len >= options.max_paths) return error.PathLimitExceeded;
        steps.shrinkRetainingCapacity(next.prefix_len);
        var address = next.address;
        const end: End = walk: while (true) {
            if (address < base or address >= limit) break :walk .outside_code;
            if (steps.items.len >= options.max_instructions_per_path) break :walk .instruction_limit;
            for (steps.items) |step| {
                if (step.address == address) break :walk .loop;
            }

            const instruction = decoder.decode(
                code[@intCast(address - base)..],
                address,
            ) catch break :walk .invalid_instruction;
            try steps.append(allocator, .{ .address = address, .instruction = instruction });
            const next_address = address + instruction.length;
            switch (instruction.flow) {
                .next => address = next_address,
                .call => break :walk .call,
                .ret => break :walk .ret,
                .stop => break :walk .stop,
                .jump => address = instruction.branch_target orelse break :walk .indirect_jump,
                .conditional => {
                    const target = instruction.branch_target orelse break :walk .indirect_jump;
                    if (target != next_address) {
                        if (pending.items.len + paths.items.len + 1 >= options.max_paths)
                            return error.PathLimitExceeded;
                        try pending.append(allocator, .{ .address = target, .prefix_len = steps.items.len });
                    }
                    address = next_address;
                },
            }
        };
        const recorded = try allocator.dupe(Step, steps.items);
        errdefer allocator.free(recorded);
        try paths.append(allocator, .{ .steps = recorded, .end = end, .end_address = address });
    }
    return .{ .paths = try paths.toOwnedSlice(allocator) };
}

test "x86_trace: keeps both immediate stores before the shared call" {
    const allocator = std.testing.allocator;
    // jz second; mov byte [rsp], 'A'; jmp join; second: mov byte [rsp], 'B'; join: call.
    const code =
        "t\x06" ++ // je     0x8
        "\xc6\x04$A" ++ // mov    BYTE PTR [rsp],0x41
        "\xeb\x04" ++ // jmp    0xc
        "\xc6\x04$B" ++ // mov    BYTE PTR [rsp],0x42
        "\xe8\x00\x00\x00\x00" ++ // call   0x11
        "\xc3"; // ret
    const result = try trace(
        allocator,
        code,
        0x1000,
        0x1000,
        .{},
    );
    defer result.deinit(allocator);
    try std.testing.expectEqual(@as(usize, 2), result.paths.len);
    for (result.paths, [_]u8{ 'A', 'B' }, [_]u64{ 0x1002, 0x1008 }) |path, value, address| {
        try std.testing.expectEqual(End.call, path.end);
        try std.testing.expectEqual(@as(u64, 0x100c), path.end_address);
        try std.testing.expectEqual(address, path.steps[1].address);
        try std.testing.expectEqual(@as(u64, value), path.steps[1].instruction.immediates[0].?.value);
        try std.testing.expectEqual(@as(?u64, 0x1011), path.steps[path.steps.len - 1].instruction.branch_target);
    }
}

test "x86_trace: stops at returns, loops and indirect jumps" {
    const allocator = std.testing.allocator;
    const code =
        "\xc3" ++ // ret
        "\xeb\xfe" ++ // jmp    0x1
        "\xff\xe0"; // jmp    rax
    for ([_]u64{ 0, 1, 3 }, [_]End{ .ret, .loop, .indirect_jump }) |start, expected| {
        const result = try trace(
            allocator,
            code,
            0,
            start,
            .{},
        );
        defer result.deinit(allocator);
        try std.testing.expectEqual(@as(usize, 1), result.paths.len);
        try std.testing.expectEqual(expected, result.paths[0].end);
    }
}

test "x86_trace: releases completed paths when a later branch exceeds the limit" {
    const code =
        "t\x01" ++ // je     0x3
        "\xc3" ++ // ret
        "t\x01" ++ // je     0x6
        "\xc3" ++ // ret
        "\xc3"; // ret
    try std.testing.expectError(error.PathLimitExceeded, trace(
        std.testing.allocator,
        code,
        0,
        0,
        .{ .max_paths = 2 },
    ));
}
