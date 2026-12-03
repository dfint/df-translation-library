//! Rewrites conditional Win64 string selections with independent translated lengths.

const std = @import("std");
const decoder = @import("../x86/x86_decoder.zig");
const x86 = @import("../x86/x86_constants.zig");
const padding = @import("../common/padding_patch.zig");
const layout = @import("../common/executable_layout.zig");
const pe = @import("pe.zig");

const TEST_EAX = "\x85\xc0";
const TEST_AL = "\x84\xc0";
const MOV_ECX_IMM32 = "\xb9";
const CMOV_R8D_ECX_PREFIX = "\x44\x0f";
const CMOV_R8D_ECX_MODRM: u8 = 0xc1;
const CMOV_RDX_RCX_PREFIX = "\x48\x0f";
const CMOV_RDX_RCX_MODRM: u8 = 0xd1;
const CMOV_SIZE = 4;
const TEST_OFFSET = decoder.RIP_LEA_SIZE;
const ALTERNATE_LENGTH = TEST_OFFSET + TEST_EAX.len;
const SELECT_LENGTH = ALTERNATE_LENGTH + MOV_ECX_IMM32.len + @sizeOf(u32);
const ALTERNATE_POINTER = SELECT_LENGTH + CMOV_SIZE;
const SELECT_POINTER = ALTERNATE_POINTER + decoder.RIP_LEA_SIZE;
const SELECTION_SIZE = SELECT_POINTER + CMOV_SIZE;
const NEAR_JUMP_SIZE = 5;
pub const STUB_SIZE = pe.R8D_LOAD_SIZE + SELECTION_SIZE + NEAR_JUMP_SIZE;

const COMPARE_DEFAULT = "\x41\x39\xaf";
const JNZ_SHORT: u8 = 0x75;
const LOAD_TEST_VALUE = "\x41\x8b\x87";
const COMPARE_OFFSET = pe.R8D_LOAD_SIZE;
const GUARD_OFFSET = COMPARE_OFFSET + COMPARE_DEFAULT.len + @sizeOf(i32);
const TEST_VALUE_OFFSET = GUARD_OFFSET + 2;
const GUARDED_PRELUDE_SIZE = TEST_VALUE_OFFSET + LOAD_TEST_VALUE.len + @sizeOf(i32);
const ARGUMENT_RCX_MASK: u16 = 1 << 1;

pub const Candidate = struct {
    first: padding.Reference,
    alternate_source: u64,
    alternate_target: u64,
    alternate_length: u32,
    prelude: u64,
    blocked: bool = false,

    /// Rejects incoming edges that bypass the verified default length load.
    pub fn blocksBranch(self: Candidate, _: u64, target: u64) bool {
        return target > self.prelude and target < self.first.source + SELECTION_SIZE;
    }
};

/// Finds a guarded default immediate without editing the length inherited by other arms.
fn defaultPrelude(executable: []const u8, ref: padding.Reference, length: usize) ?u64 {
    for ([_]usize{ pe.R8D_LOAD_SIZE, GUARDED_PRELUDE_SIZE }) |size| {
        if (ref.file_offset < size or ref.source < size) continue;
        const before = executable[ref.file_offset - size .. ref.file_offset];
        const source = ref.source - size;
        if (!std.mem.startsWith(u8, before, pe.R8D_LOAD_PREFIX) or
            std.mem.readInt(u32, before[pe.R8D_LOAD_PREFIX.len..][0..4], .little) != length) continue;
        if (size == pe.R8D_LOAD_SIZE) return source;
        if (!std.mem.startsWith(u8, before[COMPARE_OFFSET..], COMPARE_DEFAULT) or before[GUARD_OFFSET] != JNZ_SHORT or
            !std.mem.startsWith(u8, before[TEST_VALUE_OFFSET..], LOAD_TEST_VALUE)) continue;
        const guard = decoder.decode(before[GUARD_OFFSET..], source + GUARD_OFFSET) catch continue;
        if ((guard.branch_target orelse continue) >= ref.source + SELECTION_SIZE) return source;
    }
    return null;
}

/// Confirms that both selected arguments reach a known consumer and RCX is replaced.
fn reachesConsumer(executable: []const u8, code: []const u8, source: u64) !bool {
    var cursor: usize = SELECTION_SIZE;
    var branch_followed = false;
    var object_set = false;
    for (0..6) |_| {
        if (cursor >= code.len) return false;
        const step = decoder.decode(code[cursor..], source + cursor) catch return false;
        switch (step.flow) {
            .call => {
                if (!object_set) return false;
                const target = step.branch_target orelse return false;
                return padding.isPeLengthConsumer((try pe.codeAt(executable, target)) orelse return false);
            },
            .jump => {
                if (branch_followed) return false;
                const target = step.branch_target orelse return false;
                const mapped = (try pe.codeAt(executable, target)) orelse return false;
                cursor = pe.forwardCodeOffset(
                    source,
                    code,
                    cursor,
                    target,
                    mapped,
                ) orelse return false;
                branch_followed = true;
                continue;
            },
            .next => {
                if (step.effects.registers_accessed & pe.LENGTH_REGISTERS != 0) return false;
                if (!object_set and step.effects.registers_read & ARGUMENT_RCX_MASK != 0) return false;
                object_set = object_set or step.effects.registers_fully_written & ARGUMENT_RCX_MASK != 0;
            },
            else => return false,
        }
        cursor += step.length;
    }
    return false;
}

/// Recognizes two same-condition CMOVs selecting a pointer and its byte count.
pub fn recognize(executable: []const u8, ref: padding.Reference, original_length: usize) !?Candidate {
    if (ref.code_remaining < SELECTION_SIZE or ref.instruction_length != decoder.RIP_LEA_SIZE) return null;
    const code = executable[ref.file_offset..][0..ref.code_remaining];
    if (!std.mem.startsWith(u8, code, x86.LEA_RDX_RIP_PREFIX) or
        !(std.mem.startsWith(u8, code[TEST_OFFSET..], TEST_EAX) or
            std.mem.startsWith(u8, code[TEST_OFFSET..], TEST_AL)) or
        !std.mem.startsWith(u8, code[ALTERNATE_LENGTH..], MOV_ECX_IMM32) or
        !std.mem.startsWith(u8, code[SELECT_LENGTH..], CMOV_R8D_ECX_PREFIX) or
        code[SELECT_LENGTH + CMOV_SIZE - 1] != CMOV_R8D_ECX_MODRM or
        !std.mem.startsWith(u8, code[ALTERNATE_POINTER..], x86.LEA_RCX_RIP_PREFIX) or
        !std.mem.startsWith(u8, code[SELECT_POINTER..], CMOV_RDX_RCX_PREFIX) or
        code[SELECT_POINTER + CMOV_SIZE - 1] != CMOV_RDX_RCX_MODRM) return null;
    const condition = code[SELECT_LENGTH + CMOV_R8D_ECX_PREFIX.len];
    if (condition & 0xf0 != 0x40 or code[SELECT_POINTER + CMOV_RDX_RCX_PREFIX.len] != condition) return null;
    const prelude = defaultPrelude(executable, ref, original_length) orelse return null;
    if (!try reachesConsumer(executable, code, ref.source)) return null;
    const pointer = decoder.decode(code[ALTERNATE_POINTER..], ref.source + ALTERNATE_POINTER) catch return null;
    return .{
        .first = ref,
        .alternate_source = ref.source + ALTERNATE_POINTER,
        .alternate_target = pointer.rip_relative_address orelse return null,
        .alternate_length = std.mem.readInt(u32, code[ALTERNATE_LENGTH + MOV_ECX_IMM32.len ..][0..4], .little),
        .prelude = prelude,
    };
}

/// Emits the original conditional selection with two translated pointer/length pairs.
pub fn writeStub(
    bytes: []u8,
    candidate: Candidate,
    targets: [2]u64,
    lengths: [2]u32,
    stub: layout.Section,
) !void {
    const original = bytes[candidate.first.file_offset..][0..SELECTION_SIZE];
    const block = bytes[stub.offset..][0..STUB_SIZE];
    @memcpy(block[0..pe.R8D_LOAD_PREFIX.len], pe.R8D_LOAD_PREFIX);
    std.mem.writeInt(u32, block[pe.R8D_LOAD_PREFIX.len..][0..4], lengths[0], .little);
    const body = block[pe.R8D_LOAD_SIZE..];
    @memcpy(body[0..SELECTION_SIZE], original);
    std.mem.writeInt(u32, body[ALTERNATE_LENGTH + MOV_ECX_IMM32.len ..][0..4], lengths[1], .little);
    for ([_]usize{ 0, ALTERNATE_POINTER }, targets) |offset, target| {
        const displacement = decoder.ripLeaDisplacement(stub.address + pe.R8D_LOAD_SIZE +
            offset, target) orelse return error.InvalidStringReference;
        std.mem.writeInt(i32, body[offset + x86.LEA_RDX_RIP_PREFIX.len ..][0..4], displacement, .little);
    }
    try writeJump(block[STUB_SIZE - NEAR_JUMP_SIZE ..][0..NEAR_JUMP_SIZE], stub.address +
        STUB_SIZE - NEAR_JUMP_SIZE, candidate.first.source + SELECTION_SIZE);
    try writeJump(original[0..NEAR_JUMP_SIZE], candidate.first.source, stub.address);
    @memset(original[NEAR_JUMP_SIZE..], 0x90);
}

/// Writes a direct jump between the original code and its translation block.
fn writeJump(code: *[NEAR_JUMP_SIZE]u8, address: u64, target: u64) !void {
    const displacement = std.math.cast(i32, @as(i128, target) - address - NEAR_JUMP_SIZE) orelse
        return error.InvalidStringReference;
    code[0] = 0xe9;
    std.mem.writeInt(i32, code[1..5], displacement, .little);
}

test "pe_cmov_length: preserves the shared default and translates both selected arguments" {
    const fixture = @import("pe_fixture.zig");
    const patch_executable = @import("../../patch_executable.zig");
    const allocator = std.testing.allocator;
    var original: [768]u8 = undefined;
    try fixture.buildCmovLengthCall(&original, pe.STRING_APPEND_PREFIX);
    const csv = "Hello,A longer greeting\nElse,A different answer";
    const result = try patch_executable.patchWithRelocation(allocator, &original, csv);
    try std.testing.expectEqual(@as(usize, 2), result.stats.relocated);
    const output = result.expanded_image.?;
    defer allocator.free(output);
    const entry_offset = 640 + GUARDED_PRELUDE_SIZE;
    const entry_rva = 0x1000 + GUARDED_PRELUDE_SIZE;
    try std.testing.expectEqualSlices(u8, original[640..entry_offset], output[640..entry_offset]);
    const entry = try decoder.decode(output[entry_offset..], entry_rva);
    const stub_rva = entry.branch_target.?;
    const stub = (try pe.codeAt(output, stub_rva)).?;
    const relocated = stub[pe.R8D_LOAD_SIZE..];
    try std.testing.expectEqual(
        @as(u32, "A longer greeting".len),
        std.mem.readInt(u32, stub[pe.R8D_LOAD_PREFIX.len..][0..4], .little),
    );
    try std.testing.expectEqual(@as(u32, "A different answer".len), std.mem.readInt(u32, relocated[ALTERNATE_LENGTH +
        MOV_ECX_IMM32.len ..][0..4], .little));
    try std.testing.expectEqualSlices(u8, original[entry_offset +
        SELECT_LENGTH ..][0..CMOV_SIZE], relocated[SELECT_LENGTH..][0..CMOV_SIZE]);
    try std.testing.expectEqualSlices(u8, original[entry_offset +
        SELECT_POINTER ..][0..CMOV_SIZE], relocated[SELECT_POINTER..][0..CMOV_SIZE]);
    const continuation = try decoder.decode(stub[STUB_SIZE - NEAR_JUMP_SIZE ..], stub_rva + STUB_SIZE - NEAR_JUMP_SIZE);
    try std.testing.expectEqual(@as(?u64, entry_rva + SELECTION_SIZE), continuation.branch_target);

    original[entry_offset + SELECT_POINTER + CMOV_RDX_RCX_PREFIX.len] ^= 1;
    const blocked = try patch_executable.patchWithRelocation(allocator, &original, csv);
    defer if (blocked.expanded_image) |image| allocator.free(image);
    try std.testing.expectEqual(@as(usize, 0), blocked.stats.relocated);
}
