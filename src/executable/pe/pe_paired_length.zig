//! Recognizes two literal choices with a common explicit length on Win64.

const x86_constants = @import("../x86/x86_constants.zig");
const std = @import("std");
const decoder = @import("../x86/x86_decoder.zig");
const padding = @import("../common/padding_patch.zig");
const pe = @import("pe.zig");
const executable_layout = @import("../common/executable_layout.zig");

const JUMP_OVER_SECOND_LEA = "\xeb\x07";

const TEST_SIZE = 2;
const SHORT_BRANCH_SIZE = 2;
const RIP_LEA_SIZE = decoder.RIP_LEA_SIZE;
const CONDITIONAL_BRANCH_OFFSET = RIP_LEA_SIZE + TEST_SIZE;
const CONDITIONAL_SECOND_LEA_OFFSET = CONDITIONAL_BRANCH_OFFSET + SHORT_BRANCH_SIZE;
const DIRECT_SECOND_LEA_OFFSET = RIP_LEA_SIZE + SHORT_BRANCH_SIZE;
const NEAR_JUMP_SIZE = 5;
const STUB_ARM_SIZE = RIP_LEA_SIZE + pe.R8D_LOAD_SIZE + NEAR_JUMP_SIZE;
pub const STUB_SIZE = TEST_SIZE + SHORT_BRANCH_SIZE + 2 * STUB_ARM_SIZE;

pub const Candidate = struct {
    first: padding.Reference,
    second: padding.Reference,
    operand: padding.Edit,
    blocked: bool = false,

    /// Allows entry at either pointer but only the verified conditional at the shared length.
    pub fn blocksBranch(self: Candidate, source: u64, target: u64) bool {
        const length = self.second.source + RIP_LEA_SIZE;
        if (target <= self.first.source or target == self.second.source or target >= length +
            pe.R8D_LOAD_SIZE) return false;
        return source != self.second.source - SHORT_BRANCH_SIZE or target != length;
    }
};

/// Finds the alternate source selected by the local test and short branch.
pub fn alternate(executable: []const u8, first: padding.Reference) ?struct { source: u64, target: u64 } {
    if (first.kind != .rip_relative or first.instruction_length != RIP_LEA_SIZE) return null;
    const code = executable[first.file_offset..][0..first.code_remaining];
    if (!std.mem.startsWith(u8, code, x86_constants.LEA_RDX_RIP_PREFIX) or
        code.len < DIRECT_SECOND_LEA_OFFSET) return null;
    const direct = std.mem.eql(u8, code[RIP_LEA_SIZE..DIRECT_SECOND_LEA_OFFSET], JUMP_OVER_SECOND_LEA);
    const alternate_offset: usize = if (direct) DIRECT_SECOND_LEA_OFFSET else CONDITIONAL_SECOND_LEA_OFFSET;
    const length_offset = alternate_offset + RIP_LEA_SIZE;
    if (code.len < length_offset + pe.R8D_LOAD_SIZE or !std.mem.startsWith(
        u8,
        code[alternate_offset..],
        x86_constants.LEA_RDX_RIP_PREFIX,
    ) or
        !std.mem.startsWith(u8, code[length_offset..], pe.R8D_LOAD_PREFIX)) return null;
    if (!direct) {
        const test_bytes = code[RIP_LEA_SIZE..][0..TEST_SIZE];
        if (!std.mem.eql(u8, test_bytes, x86_constants.TEST_AL_AL) and
            !std.mem.eql(u8, test_bytes, x86_constants.TEST_EAX_EAX)) return null;
        const jump = decoder.decode(code[CONDITIONAL_BRANCH_OFFSET..], first.source +
            CONDITIONAL_BRANCH_OFFSET) catch return null;
        if (jump.flow != .conditional or jump.length != SHORT_BRANCH_SIZE or
            jump.branch_target != first.source + length_offset) return null;
    }
    const source = first.source + alternate_offset;
    const pointer = decoder.decode(code[alternate_offset..], source) catch return null;
    const target = pointer.rip_relative_address orelse return null;
    if (target == first.target) return null;
    return .{ .source = source, .target = target };
}

/// Verifies the common immediate and recognized consumer for both references.
pub fn verify(
    executable: []const u8,
    first: padding.Reference,
    second: padding.Reference,
    original_length: usize,
) !?Candidate {
    const choice = alternate(executable, first) orelse return null;
    if (choice.source != second.source or choice.target != second.target or
        first.pointer_table or second.pointer_table or second.file_offset != first.file_offset +
        (choice.source - first.source))
        return null;
    var probe = second;
    // Both pointer loads and the intentional entry to the length are validated together.
    probe.preceding_r8d_distance = 0;
    probe.next_entry_distance = std.math.maxInt(u8);
    const operand = (try padding.peLengthOperand(executable, probe, original_length)) orelse return null;
    if (operand.file_offset != second.file_offset + RIP_LEA_SIZE + pe.R8D_LOAD_PREFIX.len) return null;
    return .{ .first = first, .second = second, .operand = operand };
}

/// Replaces the setup with two register-only paths that each set the matching byte count.
pub fn writeStub(
    executable: []u8,
    candidate: Candidate,
    targets: [2]u64,
    lengths: [2]u32,
    stub: executable_layout.Section,
) !void {
    const alternate_offset = candidate.second.file_offset - candidate.first.file_offset;
    const setup = executable[candidate.first.file_offset..][0 .. alternate_offset + RIP_LEA_SIZE + pe.R8D_LOAD_SIZE];
    const code = executable[stub.offset..][0..STUB_SIZE];
    const second_arm = stub.address + TEST_SIZE + SHORT_BRANCH_SIZE;
    var first_entry = second_arm + STUB_ARM_SIZE;
    if (alternate_offset == CONDITIONAL_SECOND_LEA_OFFSET) {
        @memcpy(code[0..TEST_SIZE], setup[RIP_LEA_SIZE..][0..TEST_SIZE]);
        code[TEST_SIZE] = setup[CONDITIONAL_BRANCH_OFFSET];
        code[TEST_SIZE + 1] = STUB_ARM_SIZE;
        first_entry = stub.address;
    } else {
        @memset(code[0 .. TEST_SIZE + SHORT_BRANCH_SIZE], x86_constants.NOP_OPCODE);
    }
    const continuation = candidate.first.source + setup.len;
    // The taken branch uses the first pointer. Fallthrough uses the second.
    for ([_]usize{ 1, 0 }, 0..) |arm, index| {
        const start = TEST_SIZE + SHORT_BRANCH_SIZE + index * STUB_ARM_SIZE;
        const path = code[start..][0..STUB_ARM_SIZE];
        const address = stub.address + start;
        @memcpy(path[0..x86_constants.LEA_RDX_RIP_PREFIX.len], x86_constants.LEA_RDX_RIP_PREFIX);
        const displacement = decoder.ripLeaDisplacement(address, targets[arm]) orelse
            return error.InvalidStringReference;
        std.mem.writeInt(i32, path[x86_constants.LEA_RDX_RIP_PREFIX.len..][0..4], displacement, .little);
        @memcpy(path[RIP_LEA_SIZE..][0..pe.R8D_LOAD_PREFIX.len], pe.R8D_LOAD_PREFIX);
        std.mem.writeInt(u32, path[RIP_LEA_SIZE + pe.R8D_LOAD_PREFIX.len ..][0..4], lengths[arm], .little);
        try writeJump(path[STUB_ARM_SIZE - NEAR_JUMP_SIZE ..][0..NEAR_JUMP_SIZE], address +
            STUB_ARM_SIZE - NEAR_JUMP_SIZE, continuation);
    }
    try writeJump(setup[0..NEAR_JUMP_SIZE], candidate.first.source, first_entry);
    @memset(setup[NEAR_JUMP_SIZE..], x86_constants.NOP_OPCODE);
    // Other branches may enter the second pointer directly, without executing the test.
    try writeJump(setup[alternate_offset..][0..NEAR_JUMP_SIZE], candidate.second.source, second_arm);
}

/// Emits a near jump without changing Win64 argument registers or flags.
fn writeJump(code: *[NEAR_JUMP_SIZE]u8, address: u64, target: u64) !void {
    const displacement = std.math.cast(i32, @as(i128, target) - address - NEAR_JUMP_SIZE) orelse
        return error.InvalidStringReference;
    code[0] = x86_constants.JMP_REL32_OPCODE;
    std.mem.writeInt(i32, code[1..][0..4], displacement, .little);
}
