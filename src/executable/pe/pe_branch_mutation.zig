//! Redirects merged Win64 string branches to out-of-line stubs with independent lengths.

const std = @import("std");
const branch_index = @import("../common/branch_index.zig");
const layout = @import("../common/executable_layout.zig");
const padding = @import("../common/padding_patch.zig");
const intersections = @import("../common/trace_intersections.zig");
const x86 = @import("../x86/x86_constants.zig");
const decoder = @import("../x86/x86_decoder.zig");
const encoder = @import("../x86/x86_encoder.zig");
const registers = @import("../x86/x86_registers.zig");
const pe = @import("pe.zig");

const Gpr = registers.Gpr;
const MAX_REPLAY_BYTES = 64;
const MAX_SCAN_STEPS = 16;

/// Verified merged-branch PE site whose `lea` can jump to an out-of-line `.dfcp` stub.
pub const Candidate = struct {
    source: u64,
    file_offset: usize,
    tail_address: u64,
    replay_len: u8,
    replay_bytes: [MAX_REPLAY_BYTES]u8,

    /// Returns the `.dfcp` stub byte size for this candidate.
    pub fn stubSize(self: Candidate) usize {
        return x86.RIP_LEA_SIZE + pe.R8D_LOAD_SIZE + self.replay_len + x86.NEAR_JUMP_SIZE;
    }
};

/// Returns true if `step` only loads `r8` without reading `r8` or touching memory.
fn isR8LengthOverwrite(step: decoder.Instruction) bool {
    if (step.flow != .next or step.effects.writes_memory or step.effects.reads_memory) return false;
    if (step.effects.registers_written != Gpr.r8.mask()) return false;
    return (step.effects.registers_read & Gpr.r8.mask()) == 0;
}

/// Returns true if `step` is a plain register-to-register `mov rdx, <ptr_slot>`.
fn isMovRdxFromSlot(step: decoder.Instruction, ptr_slot: u8) bool {
    return step.flow == .next and
        !step.effects.writes_memory and
        !step.effects.reads_memory and
        step.effects.move_width == 8 and
        step.effects.destination_register == Gpr.rdx.slot() and
        step.effects.source_register == ptr_slot;
}

/// Recognizes a merged Win64 `assign`/`append` branch that can be split via a `.dfcp` stub.
pub fn recognize(
    bytes: []const u8,
    ref: padding.Reference,
    branches: []const branch_index.DirectBranch,
    index: *const intersections.Index,
) !?Candidate {
    if (ref.kind != .rip_relative or
        ref.instruction_length != x86.RIP_LEA_SIZE or
        ref.code_remaining < x86.RIP_LEA_SIZE) return null;
    if (index.touchesDifferentInstruction(ref.source, x86.RIP_LEA_SIZE)) return null;
    if (branch_index.hasInteriorEntry(branches, ref.source, ref.source + x86.RIP_LEA_SIZE)) return null;

    var code = bytes[ref.file_offset..][0..ref.code_remaining];
    if (!decoder.isRipLea(code)) return null;
    const lea = decoder.decode(code, ref.source) catch return null;
    var ptr_slot = lea.effects.destination_register;
    if (ptr_slot == 0 or ptr_slot == Gpr.r8.slot() or ptr_slot == Gpr.rsp.slot()) return null;
    var ptr_mask = registers.registerBit(ptr_slot);
    const orig_ptr_slot = ptr_slot;
    const orig_ptr_mask = ptr_mask;
    var orig_ptr_dead = ptr_slot == Gpr.rdx.slot();

    var pc: u64 = ref.source + x86.RIP_LEA_SIZE;
    var file_off: usize = ref.file_offset + x86.RIP_LEA_SIZE;
    var cursor: usize = x86.RIP_LEA_SIZE;
    var followed_jump = false;
    var replay_bytes: [MAX_REPLAY_BYTES]u8 = @splat(0);
    var replay_len: usize = 0;

    for (0..MAX_SCAN_STEPS) |_| {
        if (cursor >= code.len) return null;
        const step = decoder.decode(code[cursor..], pc) catch return null;
        if (step.flow == .call) {
            if (ptr_slot != Gpr.rdx.slot()) return null;
            if (!orig_ptr_dead and orig_ptr_slot != Gpr.rax.slot() and orig_ptr_slot != Gpr.rcx.slot()) {
                return null;
            }
            const target = step.branch_target orelse return null;
            const body = (try pe.codeAt(bytes, target)) orelse return null;
            if (!padding.isPeLengthConsumer(body)) return null;
            return .{
                .source = ref.source,
                .file_offset = ref.file_offset,
                .tail_address = pc,
                .replay_len = @intCast(replay_len),
                .replay_bytes = replay_bytes,
            };
        }
        if (step.flow == .jump) {
            if (followed_jump) return null;
            const target = step.branch_target orelse return null;
            const body = (try pe.codeAt(bytes, target)) orelse return null;
            code = body;
            pc = target;
            file_off = @intFromPtr(body.ptr) - @intFromPtr(bytes.ptr);
            cursor = 0;
            followed_jump = true;
            continue;
        }
        if (step.flow != .next) return null;
        if (step.rip_relative_address != null) return null;
        if ((step.effects.registers_written & Gpr.rsp.mask()) != 0) return null;

        if (ptr_slot != Gpr.rdx.slot() and isMovRdxFromSlot(step, ptr_slot)) {
            ptr_slot = Gpr.rdx.slot();
            ptr_mask = Gpr.rdx.mask();
            pc += step.length;
            file_off += step.length;
            cursor += step.length;
            continue;
        }
        if (isR8LengthOverwrite(step)) {
            pc += step.length;
            file_off += step.length;
            cursor += step.length;
            continue;
        }
        if ((step.effects.registers_read & (ptr_mask | Gpr.rdx.mask() | Gpr.r8.mask())) != 0) return null;
        if ((step.effects.registers_written & (Gpr.rdx.mask() | Gpr.r8.mask())) != 0) return null;
        if (!orig_ptr_dead and (step.effects.registers_fully_written & orig_ptr_mask) != 0) {
            orig_ptr_dead = true;
        }
        if (replay_len + step.length > MAX_REPLAY_BYTES) return null;
        @memcpy(replay_bytes[replay_len..][0..step.length], bytes[file_off..][0..step.length]);
        replay_len += step.length;
        pc += step.length;
        file_off += step.length;
        cursor += step.length;
    }
    return null;
}

/// Emits the `.dfcp` branch stub and redirects the original `lea` to it.
pub fn writeStub(
    bytes: []u8,
    candidate: Candidate,
    target: u64,
    new_length: u32,
    stub: layout.Section,
) !void {
    const stub_size = candidate.stubSize();
    const block = bytes[stub.offset..][0..stub_size];

    // lea rdx, [rip + disp32]
    const lea_disp = encoder.ripLeaDisplacement(stub.address, target) orelse
        return error.InvalidStringReference;
    @memcpy(block[0..encoder.leaRipPrefix(.rdx).len], encoder.leaRipPrefix(.rdx));
    std.mem.writeInt(i32, block[encoder.leaRipPrefix(.rdx).len..][0..4], lea_disp, .little);

    // mov r8d, new_length
    const r8d_off = x86.RIP_LEA_SIZE;
    @memcpy(block[r8d_off..][0..pe.R8D_LOAD_PREFIX.len], pe.R8D_LOAD_PREFIX);
    std.mem.writeInt(u32, block[r8d_off + pe.R8D_LOAD_PREFIX.len ..][0..4], new_length, .little);

    // Replayed non-RIP-relative setup instructions.
    const replay_off = r8d_off + pe.R8D_LOAD_SIZE;
    @memcpy(block[replay_off..][0..candidate.replay_len], candidate.replay_bytes[0..candidate.replay_len]);

    // jmp tail_address
    const jmp_off = replay_off + candidate.replay_len;
    try encoder.writeNearJump(
        block[jmp_off..][0..x86.NEAR_JUMP_SIZE],
        stub.address + jmp_off,
        candidate.tail_address,
    );

    // Patch original 7-byte `lea` with `jmp stub.address; nop; nop`.
    const original = bytes[candidate.file_offset..][0..x86.RIP_LEA_SIZE];
    try encoder.writeNearJump(original[0..x86.NEAR_JUMP_SIZE], candidate.source, stub.address);
    @memset(original[x86.NEAR_JUMP_SIZE..], x86.NOP_OPCODE);
}

test "pe_branch_mutation: splits a merged assign/append branch via .dfcp stub" {
    const pe_fixture = @import("pe_fixture.zig");
    var bytes: [768]u8 = undefined;
    const consumer_offset = try pe_fixture.buildPaddingCandidate(&bytes, pe.STRING_APPEND_PREFIX, false);
    const consumer_addr: u64 = 0x1000 + (consumer_offset - 640);

    // Arm at 0x1000 (offset 640): lea rdx, [rip+0] (7); mov rax, rbx (3); jmp 0x1010 (2)
    // Shared tail at 0x1010 (offset 656): mov r8, rax (3); lea rcx, [rbp+0x0] (4); call consumer (5)
    @memset(bytes[640..consumer_offset], x86.NOP_OPCODE);
    const arm =
        encoder.leaRipPrefix(.rdx) ++ "\x00\x00\x00\x00" ++ // lea rdx, [rip+0]
        "\x48\x89\xd8" ++ // mov rax, rbx
        "\xeb\x04"; // jmp +4 (0x1010)
    @memcpy(bytes[640..][0..arm.len], arm);

    const call_disp: i32 = @intCast(@as(i64, @intCast(consumer_addr)) - @as(i64, 0x1010 + 12));
    var call_disp_bytes: [4]u8 = undefined;
    std.mem.writeInt(i32, &call_disp_bytes, call_disp, .little);
    const tail =
        "\x4c\x8b\xc0" ++ // mov r8, rax
        "\x48\x8d\x4d\x00" ++ // lea rcx, [rbp+0x0]
        "\xe8" ++ call_disp_bytes; // call consumer
    @memcpy(bytes[656..][0..tail.len], tail);

    const ref: padding.Reference = .{
        .kind = .rip_relative,
        .source = 0x1000,
        .file_offset = 640,
        .target = 0,
        .instruction_length = 7,
        .code_remaining = bytes.len - 640,
    };
    const index: intersections.Index = .{};
    const candidate = (try recognize(&bytes, ref, &.{}, &index)).?;
    try std.testing.expectEqual(@as(u64, 0x1017), candidate.tail_address);
    try std.testing.expectEqual(@as(u8, 7), candidate.replay_len);

    // End-to-end writeStub verification: patches the 7-byte `lea` to `jmp stub` and emits `lea rdx` + `mov r8d, 12`.
    try writeStub(&bytes, candidate, 0x2000, 12, .{
        .address = 0x3000,
        .offset = 700,
        .size = candidate.stubSize(),
    });
    const patched_lea = try decoder.decode(bytes[640..], 0x1000);
    try std.testing.expectEqual(decoder.Flow.jump, patched_lea.flow);
    try std.testing.expectEqual(@as(?u64, 0x3000), patched_lea.branch_target);
    try std.testing.expectEqual(x86.NOP_OPCODE, bytes[645]);
    try std.testing.expectEqual(x86.NOP_OPCODE, bytes[646]);
    try std.testing.expectEqual(@as(u32, 12), std.mem.readInt(u32, bytes[700 + x86.RIP_LEA_SIZE + 2 ..][0..4], .little));
}
