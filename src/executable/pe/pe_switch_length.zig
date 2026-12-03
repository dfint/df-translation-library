//! Rewrites switch arms that inherit a constant string length in Win64 RBX.
const x86_constants = @import("../x86/x86_constants.zig");
const std = @import("std");
const pe = @import("pe.zig");
const decoder = @import("../x86/x86_decoder.zig");
const padding = @import("../common/padding_patch.zig");

const LOAD_RCX_FROM_RSI_AND_CALL_PREFIX = "\x48\x8b\xce\xe8";
const SIGN_EXTEND_INDEX_AND_LOAD_IMAGE_BASE_PREFIX = "\x48\x98" ++ x86_constants.LEA_RCX_RIP_PREFIX;

const arm_prefix = "\x4c\x8b\xc3" ++ x86_constants.LEA_RDX_RIP_PREFIX;
const table_load = "\x8b\x84\x81";
const dispatch_end = "\x48\x03\xc1\xff\xe0";
const arm_size = 15;

pub const Candidate = struct {
    ref: padding.Reference,
    init: u64,
    dispatch_end: u64,
    relay: i8,
    blocked: bool = false,

    /// Rejects bypasses of the length initialization or entries inside the rewritten arm.
    pub fn blocksBranch(self: Candidate, source: u64, target: u64) bool {
        if (target > self.init and target < self.dispatch_end and (source < self.init or source >= self.dispatch_end)) return true;
        const arm = self.ref.source - 3;
        return target >= arm and target < arm + arm_size;
    }

    /// Emits an independent immediate length, relocated address and short jump to the shared exit.
    pub fn write(self: Candidate, bytes: []u8, target: u64, length: u32) !void {
        const code = bytes[self.ref.file_offset - 3 ..][0..arm_size];
        const displacement = decoder.ripLeaDisplacement(self.ref.source + 3, target) orelse return error.InvalidStringReference;
        @memcpy(code[0..2], pe.R8D_LOAD_PREFIX);
        std.mem.writeInt(u32, code[2..6], length, .little);
        @memcpy(code[6..9], arm_prefix[3..]);
        std.mem.writeInt(i32, code[9..13], displacement, .little);
        code[13] = 0xeb;
        code[14] = @bitCast(self.relay);
    }
};

/// Checks a bounded prelude for RBX writes, unknown calls and jumps into instruction interiors.
fn preservesLength(code: []const u8, address: u64, consumer: u64) bool {
    var starts = std.StaticBitSet(256).empty;
    var targets = std.StaticBitSet(256).empty;
    if (code.len > starts.capacity()) return false;
    var i: usize = 0;
    while (i < code.len) {
        starts.set(i);
        const step = decoder.decode(code[i..], address + i) catch return false;
        if (step.effects.registers_written & (1 << 3) != 0) return false;
        switch (step.flow) {
            .next => {},
            .call => if (step.branch_target != consumer) return false,
            .conditional, .jump => {
                const target = step.branch_target orelse return false;
                if (target <= address + i or target > address + code.len) return false;
                if (target < address + code.len) targets.set(@intCast(target - address));
            },
            else => return false,
        }
        i += step.length;
    }
    return targets.subsetOf(starts);
}

/// Finds the bounded image-relative switch and a neighboring arm with an unchanged near jump.
pub fn recognize(bytes: []const u8, ref: padding.Reference, length: usize) !?Candidate {
    if (ref.file_offset < 8 or ref.source < 8 or ref.code_remaining < 12) return null;
    const arm = ref.source - 3;
    const offset = ref.file_offset - 3;
    const code = bytes[offset..][0..arm_size];
    if (!std.mem.startsWith(u8, code, arm_prefix) or code[10] != 0xe9) return null;
    const exit = (decoder.decode(code[10..], arm + 10) catch return null).branch_target orelse return null;
    const previous = bytes[offset - 5 .. offset];
    if (previous[0] != 0xe9 or (decoder.decode(previous, arm - 5) catch return null).branch_target != exit) return null;
    const tail = (try pe.codeAt(bytes, exit)) orelse return null;
    if (!std.mem.startsWith(u8, tail, LOAD_RCX_FROM_RSI_AND_CALL_PREFIX)) return null;
    const consumer = (decoder.decode(tail[3..], exit + 3) catch return null).branch_target orelse return null;
    const body = (try pe.codeAt(bytes, consumer)) orelse return null;
    if (!padding.isPeLengthConsumer(body)) return null;

    const window = @min(@min(offset, arm), 8192);
    const before = bytes[offset - window .. offset];
    const end = std.mem.lastIndexOf(u8, before, dispatch_end) orelse return null;
    if (end < 27) return null;
    const dispatch = before[end - 27 ..][0..27];
    const start = arm - window + end - 27;
    if (dispatch[0] != 0x3d or !std.mem.eql(u8, dispatch[5..7], x86_constants.JA_REL32_PREFIX) or
        !std.mem.eql(u8, dispatch[11..16], SIGN_EXTEND_INDEX_AND_LOAD_IMAGE_BASE_PREFIX) or
        !std.mem.eql(u8, dispatch[20..23], table_load)) return null;
    const base = decoder.decode(dispatch[13..], start + 13) catch return null;
    if (base.rip_relative_address != 0) return null;
    const bound = std.mem.readInt(u32, dispatch[1..5], .little);
    if (bound > 1023) return null;
    const table = (try pe.codeAt(bytes, std.mem.readInt(u32, dispatch[23..27], .little))) orelse return null;
    const count = @as(usize, bound) + 1;
    if (table.len < count * 4) return null;

    var found = false;
    var relay: ?i8 = null;
    for (0..count) |i| {
        const entry: u64 = std.mem.readInt(u32, table[i * 4 ..][0..4], .little);
        if (entry == arm) found = true;
        if (entry > arm and entry < arm + arm_size) return null;
        const distance = std.math.cast(i8, @as(i128, entry) + 13 - (arm + arm_size)) orelse continue;
        const other = (try pe.codeAt(bytes, entry)) orelse continue;
        if (other.len < 18 or !std.mem.startsWith(u8, other, pe.R8D_LOAD_PREFIX) or
            !std.mem.startsWith(u8, other[6..], arm_prefix[3..]) or other[13] != 0xe9) continue;
        const jump = decoder.decode(other[13..], entry + 13) catch continue;
        if (jump.branch_target == exit) relay = distance;
    }
    if (!found or relay == null) return null;
    var load = [5]u8{ 0xbb, 0, 0, 0, 0 };
    std.mem.writeInt(u32, load[1..5], std.math.cast(u32, length) orelse return null, .little);
    const prelude = before[0 .. end - 27];
    const init = std.mem.lastIndexOf(u8, prelude, &load) orelse return null;
    const init_address = arm - window + init;
    const mapped = (try pe.codeAt(bytes, init_address)) orelse return null;
    if (mapped.ptr != prelude[init..].ptr or !preservesLength(prelude[init + 5 ..], init_address + 5, consumer)) return null;
    for (0..count) |i| {
        const entry = std.mem.readInt(u32, table[i * 4 ..][0..4], .little);
        if (entry > init_address and entry < start + 32) return null;
    }
    return .{ .ref = ref, .init = init_address, .dispatch_end = start + 32, .relay = relay.? };
}

test "pe_switch_length: prelude preserves RBX on all local paths" {
    try std.testing.expect(preservesLength("\x74\x02\x85\xc0", 100, 200));
    try std.testing.expect(!preservesLength("\x74\x01\x85\xc0", 100, 200));
    try std.testing.expect(!preservesLength("\x31\xdb", 100, 200));
}
