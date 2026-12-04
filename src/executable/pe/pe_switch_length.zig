//! Rewrites Win64 branches that inherit a constant string length.
const x86_constants = @import("../x86/x86_constants.zig");
const std = @import("std");
const pe = @import("pe.zig");
const decoder = @import("../x86/x86_decoder.zig");
const Gpr = decoder.Gpr;
const executable_layout = @import("../common/executable_layout.zig");
const padding = @import("../common/padding_patch.zig");

const LOAD_RCX_FROM_RSI_AND_CALL_PREFIX =
    "\x48\x8b\xce" ++ // mov rcx, rsi
    x86_constants.CALL_REL32_PREFIX; // call rel32
const SIGN_EXTEND_INDEX_AND_LOAD_IMAGE_BASE_PREFIX =
    "\x48\x98" ++ // cdqe
    x86_constants.LEA_RCX_RIP_PREFIX; // lea rcx, [rip + disp32] (operand follows)

const arm_prefix =
    "\x4c\x8b\xc3" ++ // mov r8, rbx
    x86_constants.LEA_RDX_RIP_PREFIX; // lea rdx, [rip + disp32] (operand follows)
const dispatch_end =
    "\x48\x03\xc1" ++ // add rax, rcx
    "\xff\xe0"; // jmp rax
const arm_size = 15;
const NEAR_JUMP_SIZE = 5;
const SHORT_JUMP_SIZE = 2;
const TEMPORARY_LENGTH_LOAD_SIZE = x86_constants.MOV_R15D_IMM32_PREFIX.len + @sizeOf(u32);
const OBJECT_MOVE_SIZE = 3;
const CMP_EDX_IMM8_SIZE = x86_constants.CMP_EDX_IMM8_PREFIX.len + 1;
const NEAR_CONDITIONAL_SIZE = 6;
const CHOICE_PRELUDE_SIZE = pe.R8D_LOAD_SIZE + CMP_EDX_IMM8_SIZE + decoder.RIP_LEA_SIZE + NEAR_CONDITIONAL_SIZE;
const PreservedLength = struct {
    length_load: [TEMPORARY_LENGTH_LOAD_SIZE]u8,
    join_load: ?[TEMPORARY_LENGTH_LOAD_SIZE]u8,
    object_move: ?[OBJECT_MOVE_SIZE]u8,
};

pub const SHARED_LENGTH_STUB_SIZE = decoder.RIP_LEA_SIZE + pe.R8D_LOAD_SIZE + NEAR_JUMP_SIZE;

const ChoiceGuard = struct { start: u64, overwritten_owner: u64 };

pub const Candidate = struct {
    ref: padding.Reference,
    init: u64,
    dispatch_end: u64,
    relay: i8,
    continuation: ?u64 = null,
    shared_arm_size: u8 = 0,
    prefix_size: u8 = 0,
    preserved_length: ?PreservedLength = null,
    choice_guard: ?ChoiceGuard = null,
    blocked: bool = false,

    /// Rejects bypasses of the length initialization or entries inside the rewritten arm.
    pub fn blocksBranch(self: Candidate, source: u64, target: u64) bool {
        if (self.continuation != null) {
            if (self.choice_guard) |guard|
                return target > guard.start and target < self.ref.source + self.shared_arm_size;
            const start = self.ref.source - self.prefix_size;
            return target > start and target - start < self.shared_arm_size;
        }
        if (target > self.init and target < self.dispatch_end and (source < self.init or
            source >= self.dispatch_end)) return true;
        const arm = self.ref.source - 3;
        return target >= arm and target < arm + arm_size;
    }

    /// Returns the executable space for this arm's independent setup.
    pub fn sharedStubSize(self: Candidate) usize {
        const preserved = self.preserved_length orelse return SHARED_LENGTH_STUB_SIZE;
        const join_size: usize = if (preserved.join_load != null) TEMPORARY_LENGTH_LOAD_SIZE else 0;
        const object_size: usize = if (preserved.object_move != null) OBJECT_MOVE_SIZE else 0;
        return SHARED_LENGTH_STUB_SIZE + TEMPORARY_LENGTH_LOAD_SIZE + join_size + object_size;
    }

    /// Replaces one pointer-and-jump arm with a jump to its own argument setup.
    pub fn writeSharedLengthStub(
        self: Candidate,
        bytes: []u8,
        target: u64,
        length: u32,
        stub: executable_layout.Section,
    ) !void {
        const continuation = self.continuation orelse return error.InvalidStringReference;
        const code = bytes[stub.offset..][0..self.sharedStubSize()];
        const lea = code[0..decoder.RIP_LEA_SIZE];
        @memcpy(lea[0..x86_constants.LEA_RDX_RIP_PREFIX.len], x86_constants.LEA_RDX_RIP_PREFIX);
        const displacement = decoder.ripLeaDisplacement(stub.address, target) orelse
            return error.InvalidStringReference;
        std.mem.writeInt(i32, lea[x86_constants.LEA_RDX_RIP_PREFIX.len..][0..4], displacement, .little);
        const load = code[decoder.RIP_LEA_SIZE..][0..pe.R8D_LOAD_SIZE];
        @memcpy(load[0..pe.R8D_LOAD_PREFIX.len], pe.R8D_LOAD_PREFIX);
        std.mem.writeInt(u32, load[pe.R8D_LOAD_PREFIX.len..][0..4], length, .little);
        if (self.preserved_length) |preserved| {
            var cursor: usize = decoder.RIP_LEA_SIZE + pe.R8D_LOAD_SIZE;
            @memcpy(code[cursor..][0..TEMPORARY_LENGTH_LOAD_SIZE], &preserved.length_load);
            cursor += TEMPORARY_LENGTH_LOAD_SIZE;
            if (preserved.join_load) |load_at_join| {
                @memcpy(code[cursor..][0..TEMPORARY_LENGTH_LOAD_SIZE], &load_at_join);
                cursor += TEMPORARY_LENGTH_LOAD_SIZE;
            }
            if (preserved.object_move) |move|
                @memcpy(code[cursor..][0..OBJECT_MOVE_SIZE], &move);
        }
        const jump_offset = code.len - NEAR_JUMP_SIZE;
        try writeNearJump(code[jump_offset..][0..NEAR_JUMP_SIZE], stub.address + jump_offset, continuation);

        const arm = bytes[self.ref.file_offset - self.prefix_size ..][0..self.shared_arm_size];
        try writeNearJump(arm[0..NEAR_JUMP_SIZE], self.ref.source - self.prefix_size, stub.address);
        @memset(arm[NEAR_JUMP_SIZE..], x86_constants.NOP_OPCODE);
    }

    /// Emits an independent immediate length, relocated address and short jump to the shared exit.
    pub fn write(self: Candidate, bytes: []u8, target: u64, length: u32) !void {
        const code = bytes[self.ref.file_offset - 3 ..][0..arm_size];
        const displacement = decoder.ripLeaDisplacement(self.ref.source + 3, target) orelse
            return error.InvalidStringReference;
        @memcpy(code[0..2], pe.R8D_LOAD_PREFIX);
        std.mem.writeInt(u32, code[2..6], length, .little);
        @memcpy(code[6..9], arm_prefix[3..]);
        std.mem.writeInt(i32, code[9..13], displacement, .little);
        code[13] = x86_constants.JMP_REL8_OPCODE;
        code[14] = @bitCast(self.relay);
    }
};

/// Emits a rel32 jump while preserving argument registers and flags.
fn writeNearJump(code: *[NEAR_JUMP_SIZE]u8, address: u64, target: u64) !void {
    const rel = std.math.cast(i32, @as(i128, target) - address - NEAR_JUMP_SIZE) orelse
        return error.InvalidStringReference;
    code[0] = x86_constants.JMP_REL32_OPCODE;
    std.mem.writeInt(i32, code[1..5], rel, .little);
}

/// Recognizes an arm that loads its pointer and jumps to a shared immediate length.
pub fn recognizeSharedLength(bytes: []const u8, ref: padding.Reference, length: usize) !?Candidate {
    if (ref.code_remaining < decoder.RIP_LEA_SIZE + SHORT_JUMP_SIZE) return null;
    const code = bytes[ref.file_offset..][0..ref.code_remaining];
    if (!std.mem.startsWith(u8, code, x86_constants.LEA_RDX_RIP_PREFIX)) return null;
    const jump_size: u8 = switch (code[decoder.RIP_LEA_SIZE]) {
        x86_constants.JMP_REL32_OPCODE => NEAR_JUMP_SIZE,
        x86_constants.JMP_REL8_OPCODE => SHORT_JUMP_SIZE,
        else => return null,
    };
    const span = decoder.RIP_LEA_SIZE + jump_size;
    if (code.len < span) return null;
    const jump = decoder.decode(code[decoder.RIP_LEA_SIZE..span], ref.source + decoder.RIP_LEA_SIZE) catch return null;
    const target = jump.branch_target orelse return null;
    if (target < ref.source + span) return null;
    const continuation = (try sharedLengthContinuation(bytes, target, length)) orelse return null;
    return .{
        .ref = ref,
        .init = 0,
        .dispatch_end = 0,
        .relay = 0,
        .continuation = continuation,
        .shared_arm_size = span,
    };
}

/// Recognizes the fallthrough arm whose immediate length is also a direct branch target.
pub fn recognizeFallthroughSharedLength(bytes: []const u8, ref: padding.Reference, length: usize) !?Candidate {
    const span = decoder.RIP_LEA_SIZE;
    if (ref.code_remaining < span or ref.next_entry_distance != span or
        !std.mem.startsWith(u8, bytes[ref.file_offset..][0..span], x86_constants.LEA_RDX_RIP_PREFIX)) return null;
    const continuation = (try sharedLengthContinuation(bytes, ref.source + span, length)) orelse return null;
    return .{
        .ref = ref,
        .init = 0,
        .dispatch_end = 0,
        .relay = 0,
        .continuation = continuation,
        .shared_arm_size = span,
    };
}

/// Separates a preceding length load from shared append paths without editing the common code.
pub fn recognizeBeforeLength(bytes: []const u8, ref: padding.Reference, length: usize) !?Candidate {
    const prefix = pe.R8D_LOAD_SIZE;
    if (ref.preceding_r8d_distance != prefix or ref.file_offset < prefix or ref.source < prefix or
        ref.code_remaining <= decoder.RIP_LEA_SIZE) return null;
    const load = bytes[ref.file_offset - prefix .. ref.file_offset];
    if (!std.mem.startsWith(u8, load, pe.R8D_LOAD_PREFIX) or
        std.mem.readInt(u32, load[pe.R8D_LOAD_PREFIX.len..][0..4], .little) != length) return null;
    const code = bytes[ref.file_offset..][0..ref.code_remaining];
    if (!std.mem.startsWith(u8, code, x86_constants.LEA_RDX_RIP_PREFIX)) return null;

    const continuation = ref.source + decoder.RIP_LEA_SIZE;
    const tail = code[decoder.RIP_LEA_SIZE..];
    const next = decoder.decode(tail, continuation) catch return null;
    const reaches_consumer = if (next.flow == .jump) blk: {
        const join = next.branch_target orelse return null;
        if (join <= continuation) return null;
        const shared = (try pe.codeAt(bytes, join)) orelse return null;
        break :blk try reachesStringConsumer(bytes, shared, join, 0);
    } else try reachesStringConsumer(bytes, tail, continuation, 0);
    if (!reaches_consumer) return null;
    return .{
        .ref = ref,
        .init = 0,
        .dispatch_end = 0,
        .relay = 0,
        .continuation = continuation,
        .shared_arm_size = prefix + decoder.RIP_LEA_SIZE,
        .prefix_size = prefix,
    };
}

/// Splits a local pointer and length pair from other references to the same literal.
pub fn recognizeAfterLength(bytes: []const u8, ref: padding.Reference, length: usize) !?Candidate {
    const span = decoder.RIP_LEA_SIZE + pe.R8D_LOAD_SIZE;
    if (ref.code_remaining <= span) return null;
    const code = bytes[ref.file_offset..][0..ref.code_remaining];
    if (!std.mem.startsWith(u8, code, x86_constants.LEA_RDX_RIP_PREFIX) or
        !std.mem.startsWith(u8, code[decoder.RIP_LEA_SIZE..], pe.R8D_LOAD_PREFIX) or
        std.mem.readInt(u32, code[decoder.RIP_LEA_SIZE + pe.R8D_LOAD_PREFIX.len ..][0..4], .little) != length)
        return null;
    if (!try reachesStringConsumer(bytes, code, ref.source, span)) return null;
    return .{
        .ref = ref,
        .init = 0,
        .dispatch_end = 0,
        .relay = 0,
        .continuation = ref.source + span,
        .shared_arm_size = span,
    };
}

/// Finds a fallthrough literal in a conditional choice that inherits one immediate length.
pub fn recognizeChoiceFallthrough(bytes: []const u8, ref: padding.Reference, length: usize) !?Candidate {
    const join_jump = decoder.RIP_LEA_SIZE;
    if (ref.source < CHOICE_PRELUDE_SIZE or ref.file_offset < CHOICE_PRELUDE_SIZE or
        ref.code_remaining < join_jump + NEAR_JUMP_SIZE) return null;
    const start = ref.source - CHOICE_PRELUDE_SIZE;
    const mapped = (try pe.codeAt(bytes, start)) orelse return null;
    const position = ref.file_offset - CHOICE_PRELUDE_SIZE;
    if (mapped.len < CHOICE_PRELUDE_SIZE or mapped.ptr != bytes[position..].ptr) return null;
    const code = mapped[0..CHOICE_PRELUDE_SIZE];
    if (!hasChoicePrelude(code, length)) return null;
    const branch_offset = CHOICE_PRELUDE_SIZE - NEAR_CONDITIONAL_SIZE;
    const first_offset = branch_offset - decoder.RIP_LEA_SIZE;
    const first = decoder.decode(code[first_offset..], start + first_offset) catch return null;
    const overwritten_owner = first.rip_relative_address orelse return null;
    if (overwritten_owner == ref.target) return null;
    const branch = decoder.decode(code[branch_offset..], start + branch_offset) catch return null;
    const tail = bytes[ref.file_offset..][0..ref.code_remaining];
    if (branch.flow != .conditional or branch.length != NEAR_CONDITIONAL_SIZE or
        !std.mem.startsWith(u8, tail, x86_constants.LEA_RDX_RIP_PREFIX)) return null;
    const jump = decoder.decode(tail[join_jump..], ref.source + join_jump) catch return null;
    const join = jump.branch_target orelse return null;
    if (jump.flow != .jump or jump.length != NEAR_JUMP_SIZE or branch.branch_target != join or
        join < ref.source + join_jump + jump.length) return null;
    const continuation = (try pe.codeAt(bytes, join)) orelse return null;
    if (!try reachesStringConsumer(bytes, continuation, join, 0)) return null;
    return .{
        .ref = ref,
        .init = 0,
        .dispatch_end = 0,
        .relay = 0,
        .continuation = join,
        .shared_arm_size = decoder.RIP_LEA_SIZE,
        .choice_guard = .{ .start = start, .overwritten_owner = overwritten_owner },
    };
}

/// Checks the shared length and the first literal's load before the conditional branch.
fn hasChoicePrelude(code: []const u8, length: usize) bool {
    return std.mem.startsWith(u8, code, pe.R8D_LOAD_PREFIX) and
        std.mem.readInt(u32, code[pe.R8D_LOAD_PREFIX.len..][0..4], .little) == length and
        std.mem.startsWith(u8, code[pe.R8D_LOAD_SIZE..], x86_constants.CMP_EDX_IMM8_PREFIX) and
        std.mem.startsWith(u8, code[pe.R8D_LOAD_SIZE + CMP_EDX_IMM8_SIZE ..], x86_constants.LEA_RDX_RIP_PREFIX);
}

/// Recognizes branches that preserve their original length register while overriding the outgoing R8 length.
pub fn recognizeTemporaryLength(bytes: []const u8, ref: padding.Reference, length: usize) !?Candidate {
    const setup = decoder.RIP_LEA_SIZE + TEMPORARY_LENGTH_LOAD_SIZE;
    const code = bytes[ref.file_offset..][0..ref.code_remaining];
    if (code.len <= setup or !std.mem.startsWith(u8, code, x86_constants.LEA_RDX_RIP_PREFIX)) return null;
    const length_load = code[decoder.RIP_LEA_SIZE..][0..TEMPORARY_LENGTH_LOAD_SIZE];
    const uses_r13 = std.mem.startsWith(u8, length_load, x86_constants.MOV_R13D_IMM32_PREFIX);
    if (!uses_r13 and !std.mem.startsWith(u8, length_load, x86_constants.MOV_R15D_IMM32_PREFIX)) return null;
    const original = std.mem.readInt(u32, length_load[x86_constants.MOV_R15D_IMM32_PREFIX.len..][0..4], .little);
    if (original != length) return null;

    var span = setup;
    var join = ref.source + setup;
    const next = decoder.decode(code[setup..], join) catch return null;
    if (next.flow == .jump) {
        join = next.branch_target orelse return null;
        span += next.length;
        if (join < ref.source + span) return null;
    }
    const tail = (try pe.codeAt(bytes, join)) orelse return null;
    const join_load = if (uses_r13 and tail.len >= TEMPORARY_LENGTH_LOAD_SIZE and
        std.mem.startsWith(u8, tail, x86_constants.MOV_R12D_IMM32_PREFIX))
        tail[0..TEMPORARY_LENGTH_LOAD_SIZE].*
    else
        null;
    const object_offset: usize = if (join_load != null) TEMPORARY_LENGTH_LOAD_SIZE else 0;
    const object_code = tail[object_offset..];
    const transfer_prefix = if (uses_r13) x86_constants.MOV_R8_R13 else x86_constants.MOV_R8_R15;
    const object_move = if (std.mem.startsWith(u8, object_code, transfer_prefix))
        null
    else
        recognizeObjectMove(object_code, join + object_offset) orelse return null;
    const move_size: usize = if (object_move != null) OBJECT_MOVE_SIZE else 0;
    if (object_code.len < move_size or !std.mem.startsWith(u8, object_code[move_size..], transfer_prefix)) return null;
    const transfer = object_offset + move_size + transfer_prefix.len;
    if (!try reachesStringConsumer(bytes, tail, join, transfer)) return null;
    return .{
        .ref = ref,
        .init = 0,
        .dispatch_end = 0,
        .relay = 0,
        .continuation = join + transfer,
        .shared_arm_size = @intCast(span),
        .preserved_length = .{
            .length_load = length_load.*,
            .join_load = join_load,
            .object_move = object_move,
        },
    };
}

/// Recognizes a register-to-register setup of the string object in RCX.
fn recognizeObjectMove(code: []const u8, address: u64) ?[OBJECT_MOVE_SIZE]u8 {
    const object = decoder.decode(code, address) catch return null;
    const source_register = object.effects.source_register;
    if (object.length != OBJECT_MOVE_SIZE or object.effects.destination_register != Gpr.rcx.slot() or
        object.effects.move_width != 8 or object.effects.source_size != 8 or
        source_register == 0 or source_register == Gpr.rdx.slot() or source_register == Gpr.r8.slot()) return null;
    return code[0..OBJECT_MOVE_SIZE].*;
}

/// Validates the common length load and its straight-line path to a string consumer.
fn sharedLengthContinuation(bytes: []const u8, target: u64, length: usize) !?u64 {
    const tail = (try pe.codeAt(bytes, target)) orelse return null;
    if (tail.len < pe.R8D_LOAD_SIZE or !std.mem.startsWith(u8, tail, pe.R8D_LOAD_PREFIX) or
        std.mem.readInt(u32, tail[pe.R8D_LOAD_PREFIX.len..][0..4], .little) != length) return null;
    return if (try reachesStringConsumer(bytes, tail, target, pe.R8D_LOAD_SIZE)) target + pe.R8D_LOAD_SIZE else null;
}

/// Checks that the selected pointer and length are untouched up to the consumer.
fn reachesStringConsumer(bytes: []const u8, tail: []const u8, target: u64, arguments_end: usize) !bool {
    var cursor = arguments_end;
    for (0..4) |_| {
        if (cursor >= tail.len) return false;
        const step = decoder.decode(tail[cursor..], target + cursor) catch return false;
        if (step.flow == .call) {
            const consumer = (try pe.codeAt(bytes, step.branch_target orelse return false)) orelse return false;
            return padding.isPeLengthConsumer(consumer);
        }
        if (step.flow != .next or step.effects.registers_accessed & pe.LENGTH_REGISTERS != 0) return false;
        cursor += step.length;
    }
    return false;
}

/// Checks a bounded prelude for RBX writes, unknown calls and jumps into instruction interiors.
fn preservesLength(code: []const u8, address: u64, consumer: u64) bool {
    var starts = std.StaticBitSet(256).empty;
    var targets = std.StaticBitSet(256).empty;
    if (code.len > starts.capacity()) return false;
    var i: usize = 0;
    while (i < code.len) {
        starts.set(i);
        const step = decoder.decode(code[i..], address + i) catch return false;
        if (step.effects.registers_written & Gpr.rbx.mask() != 0) return false;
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
    if (!std.mem.startsWith(u8, code, arm_prefix) or code[10] != x86_constants.JMP_REL32_OPCODE) return null;
    const exit = (decoder.decode(code[10..], arm + 10) catch return null).branch_target orelse return null;
    const previous = bytes[offset - 5 .. offset];
    if (previous[0] != x86_constants.JMP_REL32_OPCODE or
        (decoder.decode(previous, arm - 5) catch return null).branch_target != exit) return null;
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
        !std.mem.eql(u8, dispatch[20..23], x86_constants.MOV_EAX_RCX_RAX_SCALE4_DISP32_PREFIX)) return null;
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
            !std.mem.startsWith(u8, other[6..], arm_prefix[3..]) or
            other[13] != x86_constants.JMP_REL32_OPCODE) continue;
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
    if (mapped.ptr != prelude[init..].ptr or !preservesLength(prelude[init + 5 ..], init_address +
        5, consumer)) return null;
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

test "pe_switch_length: shared length arm sets its own pointer and length" {
    for ([_]u8{ SHORT_JUMP_SIZE, NEAR_JUMP_SIZE }) |jump_size| {
        const span = decoder.RIP_LEA_SIZE + jump_size;
        const candidate: Candidate = .{
            .ref = .{
                .kind = .rip_relative,
                .source = 0x1000,
                .file_offset = 0,
                .target = 0,
                .instruction_length = 7,
                .code_remaining = span,
            },
            .init = 0,
            .dispatch_end = 0,
            .relay = 0,
            .continuation = 0x2006,
            .shared_arm_size = span,
        };
        try std.testing.expect(!candidate.blocksBranch(0x900, 0x1000));
        try std.testing.expect(candidate.blocksBranch(0x900, 0x1007));
        var bytes: [decoder.RIP_LEA_SIZE + NEAR_JUMP_SIZE + SHARED_LENGTH_STUB_SIZE]u8 = @splat(0);
        try candidate.writeSharedLengthStub(&bytes, 0x4000, 22, .{
            .address = 0x3000,
            .offset = span,
            .size = SHARED_LENGTH_STUB_SIZE,
        });
        const entry = try decoder.decode(&bytes, 0x1000);
        try std.testing.expectEqual(@as(?u64, 0x3000), entry.branch_target);
        const stub = bytes[span..];
        const lea = try decoder.decode(stub, 0x3000);
        try std.testing.expectEqual(@as(?u64, 0x4000), lea.rip_relative_address);
        const load = try decoder.decode(stub[lea.length..], 0x3000 + @as(u64, lea.length));
        try std.testing.expectEqual(@as(u64, 22), load.immediates[0].?.value);
        const jump_offset = SHARED_LENGTH_STUB_SIZE - NEAR_JUMP_SIZE;
        const exit = try decoder.decode(stub[jump_offset..], 0x3000 + jump_offset);
        try std.testing.expectEqual(candidate.continuation, exit.branch_target);
    }
}

test "pe_switch_length: shared R15 arms keep the original temporary and set the translated length" {
    const fixture = @import("pe_fixture.zig");
    const patch_executable = @import("../../patch_executable.zig");
    const allocator = std.testing.allocator;
    var original: [768]u8 = undefined;
    try fixture.buildSharedR15LengthArms(&original, pe.STRING_APPEND_PREFIX, true);
    const result = try patch_executable.patchWithRelocation(
        allocator,
        &original,
        "Hello,Hello long\nOther,Other much longer",
    );
    try std.testing.expectEqual(@as(usize, 2), result.stats.relocated);
    const output = result.expanded_image.?;
    defer allocator.free(output);
    try std.testing.expectEqualSlices(u8, original[672..678], output[672..678]);
    for ([_]usize{ 644, 659 }, [_]u32{ 10, 17 }) |offset, length| {
        const entry = try decoder.decode(output[offset..], 0x1000 + offset - 640);
        const address = entry.branch_target.?;
        const stub = (try pe.codeAt(output, address)).?;
        try std.testing.expectEqual(length, std.mem.readInt(u32, stub[9..13], .little));
        try std.testing.expectEqualSlices(u8, "\x41\xbf\x05\x00\x00\x00\x48\x8b\xce", stub[13..22]);
        const continuation = try decoder.decode(stub[22..], address + 22);
        try std.testing.expectEqual(@as(?u64, 0x1026), continuation.branch_target);
    }
}

test "pe_switch_length: shared R13 arms preserve the R12 join load" {
    const fixture = @import("pe_fixture.zig");
    const patch_executable = @import("../../patch_executable.zig");
    const allocator = std.testing.allocator;
    var original: [768]u8 = undefined;
    try fixture.buildSharedR13LengthArms(&original, pe.STRING_APPEND_PREFIX);
    const result = try patch_executable.patchWithRelocation(
        allocator,
        &original,
        "Hello,Hello long\nOther,Other much longer",
    );
    try std.testing.expectEqual(@as(usize, 2), result.stats.relocated);
    const output = result.expanded_image.?;
    defer allocator.free(output);
    const join_bytes = "\x41\xbc\x12\x00\x00\x00\x48\x8b\xce\x4d\x8b\xc5";
    try std.testing.expectEqualSlices(u8, join_bytes, output[672..][0..join_bytes.len]);
    const preserved = "\x41\xbd\x05\x00\x00\x00\x41\xbc\x12\x00\x00\x00\x48\x8b\xce";
    for ([_]usize{ 644, 659 }, [_]u32{ 10, 17 }) |offset, length| {
        const entry = try decoder.decode(output[offset..], 0x1000 + offset - 640);
        const address = entry.branch_target.?;
        const stub = (try pe.codeAt(output, address)).?;
        const setup_size = decoder.RIP_LEA_SIZE + pe.R8D_LOAD_SIZE;
        try std.testing.expectEqual(length, std.mem.readInt(u32, stub[9..13], .little));
        try std.testing.expectEqualSlices(u8, preserved, stub[setup_size..][0..preserved.len]);
        const exit_offset = setup_size + preserved.len;
        const continuation = try decoder.decode(stub[exit_offset..], address + exit_offset);
        try std.testing.expectEqual(@as(?u64, 0x102c), continuation.branch_target);
    }
}

test "pe_switch_length: shared R15 transfer keeps the existing RCX argument" {
    const fixture = @import("pe_fixture.zig");
    const patch_executable = @import("../../patch_executable.zig");
    const allocator = std.testing.allocator;
    var original: [768]u8 = undefined;
    try fixture.buildSharedR15LengthArms(&original, pe.STRING_APPEND_PREFIX, false);
    const result = try patch_executable.patchWithRelocation(
        allocator,
        &original,
        "Hello,Hello long\nOther,Other much longer",
    );
    try std.testing.expectEqual(@as(usize, 2), result.stats.relocated);
    const output = result.expanded_image.?;
    defer allocator.free(output);
    try std.testing.expectEqualSlices(u8, x86_constants.MOV_R8_R15, output[672..675]);
    const entry = try decoder.decode(output[644..], 0x1004);
    const address = entry.branch_target.?;
    const stub = (try pe.codeAt(output, address)).?;
    try std.testing.expectEqual(@as(u32, 10), std.mem.readInt(u32, stub[9..13], .little));
    try std.testing.expectEqualSlices(u8, "\x41\xbf\x05\x00\x00\x00", stub[13..19]);
    const continuation = try decoder.decode(stub[19..], address + 19);
    try std.testing.expectEqual(@as(?u64, 0x1023), continuation.branch_target);
}

test "pe_switch_length: preceding length patch guards entries that bypass the load" {
    const fixture = @import("pe_fixture.zig");
    var bytes: [768]u8 = undefined;
    try fixture.buildDirectStringCall(&bytes, pe.STRING_APPEND_PREFIX, true, false);
    // One multibyte NOP keeps the call within the bounded instruction scan.
    const nop = x86_constants.NOP_6_BYTES;
    @memcpy(bytes[659..][0..nop.len], nop);
    const ref: padding.Reference = .{
        .kind = .rip_relative,
        .source = 0x100c,
        .file_offset = 652,
        .target = 0x2000,
        .instruction_length = decoder.RIP_LEA_SIZE,
        .code_remaining = 30,
        .preceding_r8d_distance = pe.R8D_LOAD_SIZE,
    };
    const candidate = (try recognizeBeforeLength(&bytes, ref, 5)).?;
    try std.testing.expectEqual(@as(?u64, 0x1013), candidate.continuation);
    try std.testing.expect(!candidate.blocksBranch(0x1200, 0x1006));
    try std.testing.expect(candidate.blocksBranch(0x1200, 0x100c));
    try std.testing.expect(!candidate.blocksBranch(0x1200, 0x1013));
    try std.testing.expect((try recognizeBeforeLength(&bytes, ref, 6)) == null);
}

test "pe_switch_length: translates a shared-length arm while preserving the other reference" {
    const fixture = @import("pe_fixture.zig");
    const patch_executable = @import("../../patch_executable.zig");
    const allocator = std.testing.allocator;
    var bytes: [768]u8 = undefined;
    try fixture.buildSharedImmediateLengthArms(&bytes, pe.STRING_APPEND_PREFIX, true);
    const result = try patch_executable.patchWithRelocation(allocator, &bytes, "Hello,Hello long");
    try std.testing.expectEqual(@as(usize, 1), result.stats.relocated);
    const patched = result.expanded_image.?;
    defer allocator.free(patched);
    try std.testing.expectEqualSlices(u8, "Hello\x00", patched[512..518]);
    try std.testing.expectEqualSlices(u8, bytes[671..679], patched[671..679]);
    try std.testing.expectEqual(@as(u8, x86_constants.JMP_REL32_OPCODE), patched[644]);
}

test "pe_switch_length: a following length load stays in the same guarded block" {
    const fixture = @import("pe_fixture.zig");
    var bytes: [768]u8 = undefined;
    try fixture.buildDirectStringCall(&bytes, pe.STRING_APPEND_PREFIX, false, false);
    const ref: padding.Reference = .{
        .kind = .rip_relative,
        .source = 0x100c,
        .file_offset = 652,
        .target = 0x2000,
        .instruction_length = decoder.RIP_LEA_SIZE,
        .code_remaining = 30,
    };
    const candidate = (try recognizeAfterLength(&bytes, ref, 5)).?;
    try std.testing.expectEqual(@as(?u64, 0x1019), candidate.continuation);
    try std.testing.expect(!candidate.blocksBranch(0x1200, ref.source));
    try std.testing.expect(candidate.blocksBranch(0x1200, ref.source + decoder.RIP_LEA_SIZE));
    try std.testing.expect(!candidate.blocksBranch(0x1200, candidate.continuation.?));
    try std.testing.expect((try recognizeAfterLength(&bytes, ref, 6)) == null);
}

test "pe_switch_length: fallthrough choice preserves the taken path and guards entries" {
    const fixture = @import("pe_fixture.zig");
    const gap: [48]u8 = @splat(x86_constants.NOP_OPCODE);
    const consumer = gap ++ pe.STRING_APPEND_PREFIX;
    var bytes: [896]u8 = undefined;
    const consumer_offset = try fixture.buildPaddingCandidate(&bytes, consumer, false);
    const start = 640;
    const address = 0x1000;
    const block = "\x41\xb8\x05\x00\x00\x00\x83\xfa\x19" ++
        "\x48\x8d\x15\xfc\x0f\x00\x00\x0f\x8d\x0e\x00\x00\x00" ++
        "\x48\x8d\x15\xe3\x0f\x00\x00\xe9\x02\x00\x00\x00";
    @memcpy(bytes[start..][0..block.len], block);
    const join_offset = 36;
    const call = start + join_offset;
    bytes[call] = x86_constants.CALL_REL32_OPCODE;
    std.mem.writeInt(i32, bytes[call + 1 ..][0..4], @intCast(consumer_offset + 48 - call - 5), .little);
    const ref: padding.Reference = .{
        .kind = .rip_relative,
        .source = address + CHOICE_PRELUDE_SIZE,
        .file_offset = start + CHOICE_PRELUDE_SIZE,
        .target = 0x2000,
        .instruction_length = decoder.RIP_LEA_SIZE,
        .code_remaining = 28,
    };
    const candidate = (try recognizeChoiceFallthrough(&bytes, ref, 5)).?;
    try std.testing.expectEqual(@as(?u64, address + join_offset), candidate.continuation);
    try std.testing.expect(!candidate.blocksBranch(0x1200, address));
    try std.testing.expect(candidate.blocksBranch(0x1200, ref.source));
    try std.testing.expect(!candidate.blocksBranch(0x1200, address + join_offset));
    try std.testing.expect((try recognizeChoiceFallthrough(&bytes, ref, 6)) == null);
    bytes[start + CHOICE_PRELUDE_SIZE - 4] += 1;
    try std.testing.expect((try recognizeChoiceFallthrough(&bytes, ref, 5)) == null);
}
