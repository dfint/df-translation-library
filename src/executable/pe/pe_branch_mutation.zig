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
/// Saved candidate for a merged Win64 `assign`/`append` branch.
pub const Candidate = struct {
    source: u64,
    file_offset: usize,
    tail_address: u64,
    replay_len: u8,
    may_fault: bool = false,
    replay_bytes: [MAX_REPLAY_BYTES]u8,

    /// Returns the `.dfcp` stub byte size for this candidate.
    pub fn stubSize(self: Candidate) usize {
        return x86.RIP_LEA_SIZE + pe.R8D_LOAD_SIZE + self.replay_len + x86.NEAR_JUMP_SIZE;
    }
};

/// Returns true if `step` is a pure full-register immediate `mov` loading `dst_slot` with `old_length`.
fn isImmediateLengthLoad(step: decoder.Instruction, dst_slot: u8, old_length: usize) bool {
    return step.flow == .next and !step.effects.writes_memory and !step.effects.reads_memory and step.effects.alu == null and step.effects.registers_read == 0 and step.effects.immediate_source and step.effects.destination_register == dst_slot and (step.effects.registers_fully_written & registers.registerBit(dst_slot)) != 0 and step.immediates[0] != null and step.immediates[0].?.value == old_length;
}

/// Returns true if `step` is a pure `mov` loading `r8` from `src_slot`.
fn isR8MoveFromSlot(step: decoder.Instruction, src_slot: u8) bool {
    return step.flow == .next and !step.effects.writes_memory and !step.effects.reads_memory and step.effects.alu == null and !step.effects.immediate_source and (step.effects.move_width == 4 or step.effects.move_width == 8) and step.effects.registers_written == Gpr.r8.mask() and step.effects.source_register == src_slot and (step.effects.registers_read & ~registers.registerBit(src_slot)) == 0;
}

/// Returns true if `step` is a non-faulting register move, zeroing idiom, or `lea`.
fn isNonFaultingReplay(step: decoder.Instruction) bool {
    if (step.effects.reads_memory or step.effects.writes_memory) return false;
    return step.effects.move_width != 0 or step.effects.zero_source or step.effects.base_address != null or step.effects.immediate_source;
}

/// Returns true if `step` is a plain register-to-register `mov rdx, <ptr_slot>`.
fn isMovRdxFromSlot(step: decoder.Instruction, ptr_slot: u8) bool {
    return step.flow == .next and !step.effects.writes_memory and !step.effects.reads_memory and step.effects.move_width == 8 and step.effects.destination_register == Gpr.rdx.slot() and step.effects.source_register == ptr_slot;
}

/// Finds a verified `old_length` immediate loaded into `r8` or a temporary register before `ref.source`.
fn precedingLengthState(
    bytes: []const u8,
    ref: padding.Reference,
    old_length: usize,
    branches: []const branch_index.DirectBranch,
) !struct { r8_verified: bool, len_slot: u8 } {
    if (ref.preceding_r8d_distance != 0 and ref.source >= ref.preceding_r8d_distance and ref.file_offset >= ref.preceding_r8d_distance) {
        const load_rva = ref.source - ref.preceding_r8d_distance;
        const load_off = ref.file_offset - ref.preceding_r8d_distance;
        const step = decoder.decode(bytes[load_off..], load_rva) catch null;
        if (step) |loaded| {
            if (isImmediateLengthLoad(loaded, Gpr.r8.slot(), old_length) and !branch_index.hasInteriorEntry(branches, load_rva, ref.source)) {
                return .{ .r8_verified = true, .len_slot = 0 };
            }
        }
    }
    const bounds = (try pe.runtimeFunctionBounds(bytes, ref.source)) orelse
        return .{ .r8_verified = false, .len_slot = 0 };
    if (ref.source <= bounds.begin or ref.source - bounds.begin > 4096) {
        return .{ .r8_verified = false, .len_slot = 0 };
    }
    const span = ref.source - bounds.begin;
    if (ref.file_offset < span) return .{ .r8_verified = false, .len_slot = 0 };

    var pc = bounds.begin;
    var off = ref.file_offset - span;
    var len_slot: u8 = 0;
    var len_mask: u16 = 0;
    var r8_verified = false;
    while (pc < ref.source) {
        if (branch_index.hasInteriorEntry(branches, pc - 1, pc + 1)) {
            len_slot = 0;
            len_mask = 0;
            r8_verified = false;
        }
        const step = decoder.decode(bytes[off..], pc) catch {
            len_slot = 0;
            len_mask = 0;
            r8_verified = false;
            pc += 1;
            off += 1;
            continue;
        };
        if (step.flow != .next) {
            len_slot = 0;
            len_mask = 0;
            r8_verified = false;
        } else {
            if ((step.effects.registers_written & Gpr.r8.mask()) != 0) r8_verified = false;
            if (len_mask != 0 and (step.effects.registers_written & len_mask) != 0) {
                len_slot = 0;
                len_mask = 0;
            }
            const dst = step.effects.destination_register;
            if (dst != 0 and dst != Gpr.rdx.slot() and dst != Gpr.rsp.slot() and isImmediateLengthLoad(step, dst, old_length)) {
                if (dst == Gpr.r8.slot()) {
                    r8_verified = true;
                } else {
                    len_slot = dst;
                    len_mask = registers.registerBit(dst);
                }
            }
        }
        pc += step.length;
        off += step.length;
    }
    if (pc != ref.source or branch_index.hasInteriorEntry(branches, ref.source - 1, ref.source + 1)) {
        return .{ .r8_verified = false, .len_slot = 0 };
    }
    return .{ .r8_verified = r8_verified, .len_slot = len_slot };
}

/// Recognizes a merged Win64 `assign`/`append` branch that can be split via a `.dfcp` stub.
pub fn recognize(
    bytes: []const u8,
    ref: padding.Reference,
    old_length: usize,
    branches: []const branch_index.DirectBranch,
    index: *const intersections.Index,
) !?Candidate {
    if (ref.kind != .rip_relative or ref.instruction_length != x86.RIP_LEA_SIZE or ref.code_remaining < x86.RIP_LEA_SIZE) return null;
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

    const pre_len = try precedingLengthState(bytes, ref, old_length, branches);
    var pc: u64 = ref.source + x86.RIP_LEA_SIZE;
    var file_off: usize = ref.file_offset + x86.RIP_LEA_SIZE;
    var cursor: usize = x86.RIP_LEA_SIZE;
    var followed_jump = false;
    var verified_r8_length = pre_len.r8_verified;
    var len_reg_slot: u8 = pre_len.len_slot;
    var len_reg_mask: u16 = if (pre_len.len_slot != 0) registers.registerBit(pre_len.len_slot) else 0;
    var may_fault = false;
    var replay_bytes: [MAX_REPLAY_BYTES]u8 = @splat(0);
    var replay_len: usize = 0;

    for (0..MAX_SCAN_STEPS) |_| {
        if (cursor >= code.len) return null;
        const step = decoder.decode(code[cursor..], pc) catch return null;
        if (step.flow == .call) {
            if (ptr_slot != Gpr.rdx.slot() or !verified_r8_length) return null;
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
                .may_fault = may_fault,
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
        for (step.immediates) |imm| if (imm != null and imm.?.bit_size == 64) return null;
        if ((step.effects.registers_written & Gpr.rsp.mask()) != 0) return null;

        if (ptr_slot != Gpr.rdx.slot() and isMovRdxFromSlot(step, ptr_slot)) {
            ptr_slot = Gpr.rdx.slot();
            ptr_mask = Gpr.rdx.mask();
            pc += step.length;
            file_off += step.length;
            cursor += step.length;
            continue;
        }
        if (isImmediateLengthLoad(step, Gpr.r8.slot(), old_length)) {
            verified_r8_length = true;
            pc += step.length;
            file_off += step.length;
            cursor += step.length;
            continue;
        }
        if (len_reg_slot != 0 and isR8MoveFromSlot(step, len_reg_slot)) {
            verified_r8_length = true;
            pc += step.length;
            file_off += step.length;
            cursor += step.length;
            continue;
        }
        const live_ptr_mask = ptr_mask | (if (!orig_ptr_dead) orig_ptr_mask else 0);
        if ((step.effects.registers_read & (live_ptr_mask | Gpr.rdx.mask() | Gpr.r8.mask())) != 0) return null;
        if ((step.effects.registers_written & (ptr_mask | Gpr.rdx.mask() | Gpr.r8.mask())) != 0) return null;
        if (!isNonFaultingReplay(step)) may_fault = true;
        if (len_reg_mask != 0 and (step.effects.registers_written & len_reg_mask) != 0) {
            len_reg_slot = 0;
            len_reg_mask = 0;
        }
        if (!orig_ptr_dead and (step.effects.registers_fully_written & orig_ptr_mask) != 0) {
            orig_ptr_dead = true;
        }
        if (step.effects.destination_register != 0 and step.effects.destination_register != Gpr.rdx.slot() and step.effects.destination_register != Gpr.r8.slot() and step.effects.destination_register != Gpr.rsp.slot() and isImmediateLengthLoad(step, step.effects.destination_register, old_length)) {
            len_reg_slot = step.effects.destination_register;
            len_reg_mask = registers.registerBit(len_reg_slot);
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
    const consumer_offset = try pe_fixture.buildPaddingCandidate(&bytes, pe.STRING_APPEND_PREFIX, true);
    const consumer_addr: u64 = 0x1000 + (consumer_offset - 640);

    // Arm at 0x1000 (offset 640): lea rdx, [rip+0] (7); mov eax, 5 (5); jmp 0x1010 (2)
    // Shared tail at 0x1010 (offset 656): mov r8, rax (3); lea rcx, [rbp+0x0] (4); call consumer (5)
    @memset(bytes[640..consumer_offset], x86.NOP_OPCODE);
    const arm =
        encoder.leaRipPrefix(.rdx) ++ "\x00\x00\x00\x00" ++ // lea rdx, [rip+0]
        "\xb8\x05\x00\x00\x00" ++ // mov eax, 5
        "\xeb\x02"; // jmp +2 (0x1010)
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
    const candidate = (try recognize(
        &bytes,
        ref,
        5,
        &.{},
        &index,
    )).?;
    try std.testing.expectEqual(@as(u64, 0x1017), candidate.tail_address);
    try std.testing.expectEqual(@as(u8, 9), candidate.replay_len);

    // Partial count (mov eax, 2 for a 5-byte literal) must be rejected.
    bytes[648] = 2;
    try std.testing.expect((try recognize(
        &bytes,
        ref,
        5,
        &.{},
        &index,
    )) == null);
    bytes[648] = 5;

    // Reading the original pointer register after transfer (`mov rdx, rcx; mov [rbp+0x40], rcx`) must be rejected.
    var alias_call_disp: [4]u8 = undefined;
    std.mem.writeInt(i32, &alias_call_disp, @intCast(@as(i64, @intCast(consumer_addr)) - @as(i64, 0x101d)), .little);
    const alias_arm =
        encoder.leaRipPrefix(.rcx) ++ "\x00\x00\x00\x00" ++ // lea rcx, [rip+0]
        "\x48\x89\xca" ++ // mov rdx, rcx
        "\x48\x89\x4d\x40" ++ // mov [rbp+0x40], rcx
        "\x41\xb8\x05\x00\x00\x00" ++ // mov r8d, 5
        "\x48\x8d\x4d\x00" ++ // lea rcx, [rbp+0x0]
        "\xe8" ++ alias_call_disp; // call consumer
    var alias_bytes = bytes;
    @memcpy(alias_bytes[640..][0..alias_arm.len], alias_arm);
    try std.testing.expect((try recognize(
        &alias_bytes,
        ref,
        5,
        &.{},
        &index,
    )) == null);

    // Overwriting the tracked pointer register before transfer (`lea rcx, [rbp+0x40]`) must be rejected.
    const overwrite_arm =
        encoder.leaRipPrefix(.rcx) ++ "\x00\x00\x00\x00" ++ // lea rcx, [rip+0]
        "\x48\x8d\x4d\x40" ++ // lea rcx, [rbp+0x40]
        "\x48\x89\xca" ++ // mov rdx, rcx
        "\x41\xb8\x05\x00\x00\x00" ++ // mov r8d, 5
        "\x48\x8d\x4d\x00" ++ // lea rcx, [rbp+0x0]
        "\xe8" ++ alias_call_disp; // call consumer
    var overwrite_bytes = bytes;
    @memcpy(overwrite_bytes[640..][0..overwrite_arm.len], overwrite_arm);
    try std.testing.expect((try recognize(
        &overwrite_bytes,
        ref,
        5,
        &.{},
        &index,
    )) == null);

    // Partial-register immediate load (`mov r8b, 5`) must not establish the full length.
    var partial_call_disp: [4]u8 = undefined;
    std.mem.writeInt(i32, &partial_call_disp, @intCast(@as(i64, @intCast(consumer_addr)) - @as(i64, 0x1013)), .little);
    const partial_r8_arm =
        encoder.leaRipPrefix(.rdx) ++ "\x00\x00\x00\x00" ++ // lea rdx, [rip+0]
        "\x41\xb0\x05" ++ // mov r8b, 5
        "\x48\x8d\x4d\x00" ++ // lea rcx, [rbp+0x0]
        "\xe8" ++ partial_call_disp; // call consumer
    var partial_r8_bytes = bytes;
    @memcpy(partial_r8_bytes[640..][0..partial_r8_arm.len], partial_r8_arm);
    try std.testing.expect((try recognize(
        &partial_r8_bytes,
        ref,
        5,
        &.{},
        &index,
    )) == null);

    // 64-bit immediate (`movabs rcx, imm64`) that could carry a DIR64 base relocation must be rejected.
    const movabs_arm =
        encoder.leaRipPrefix(.rdx) ++ "\x00\x00\x00\x00" ++ // lea rdx, [rip+0]
        "\x41\xb8\x05\x00\x00\x00" ++ // mov r8d, 5
        "\x48\xb9\x00\x20\x00\x40\x01\x00\x00\x00" ++ // movabs rcx, 0x140002000
        "\xe8" ++ call_disp_bytes; // call consumer
    var movabs_bytes = bytes;
    @memcpy(movabs_bytes[640..][0..movabs_arm.len], movabs_arm);
    try std.testing.expect((try recognize(
        &movabs_bytes,
        ref,
        5,
        &.{},
        &index,
    )) == null);

    // Pre-LEA `mov r8d, 5` (`preceding_r8d_distance = 6`) followed by `lea rdx` and `call` is accepted.
    var pre_r8_call_disp: [4]u8 = undefined;
    std.mem.writeInt(i32, &pre_r8_call_disp, @intCast(@as(i64, @intCast(consumer_addr)) - @as(i64, 0x1000 + 22)), .little);
    const pre_r8_arm =
        pe.R8D_LOAD_PREFIX ++ "\x05\x00\x00\x00" ++ // mov r8d, 5 (6)
        encoder.leaRipPrefix(.rdx) ++ "\x00\x00\x00\x00" ++ // lea rdx, [rip+0] (7)
        "\x48\x8d\x4d\x00" ++ // lea rcx, [rbp+0x0] (4)
        "\xe8" ++ pre_r8_call_disp; // call consumer (5)
    var pre_r8_bytes = bytes;
    @memcpy(pre_r8_bytes[640..][0..pre_r8_arm.len], pre_r8_arm);
    const pre_r8_ref: padding.Reference = .{
        .kind = .rip_relative,
        .source = 0x1006,
        .file_offset = 646,
        .target = 0,
        .instruction_length = 7,
        .preceding_r8d_distance = 6,
        .code_remaining = pre_r8_bytes.len - 646,
    };
    const pre_r8_candidate = (try recognize(
        &pre_r8_bytes,
        pre_r8_ref,
        5,
        &.{},
        &index,
    )).?;
    try std.testing.expectEqual(@as(u64, 0x1011), pre_r8_candidate.tail_address);

    // End-to-end writeStub verification: patches the 7-byte `lea` to `jmp stub` and emits `lea rdx` + `mov r8d, 12`.
    try writeStub(
        &bytes,
        candidate,
        0x2000,
        12,
        .{
            .address = 0x3000,
            .offset = 700,
            .size = candidate.stubSize(),
        },
    );
    const patched_lea = try decoder.decode(bytes[640..], 0x1000);
    try std.testing.expectEqual(decoder.Flow.jump, patched_lea.flow);
    try std.testing.expectEqual(@as(?u64, 0x3000), patched_lea.branch_target);
    try std.testing.expectEqual(x86.NOP_OPCODE, bytes[645]);
    try std.testing.expectEqual(x86.NOP_OPCODE, bytes[646]);
    try std.testing.expectEqual(@as(u32, 12), std.mem.readInt(u32, bytes[700 + x86.RIP_LEA_SIZE + 2 ..][0..4], .little));
}

test "pe_branch_mutation: PreparedPlan and analysis report record the split redirect" {
    const load_csv_dictionary = @import("../../dictionary/load_csv_dictionary.zig");
    const patch_planning = @import("../patch_planning.zig");
    const pe_fixture = @import("pe_fixture.zig");
    const allocator = std.testing.allocator;

    var bytes: [768]u8 = undefined;
    try pe_fixture.buildPairedLengthCall(&bytes, pe.STRING_APPEND_PREFIX);
    const consumer_offset = std.mem.indexOf(u8, bytes[640..], pe.STRING_APPEND_PREFIX).? + 640;
    const consumer_addr: u64 = 0x1000 + (consumer_offset - 640);

    // Arm at 0x1000 (offset 640): lea rdx, [rip -> 0x2000] (7); mov eax, 5 (5); jmp 0x1010 (2)
    // Tail at 0x1010 (offset 656): mov r8, rax (3); lea rcx, [rbp+0x0] (4); call consumer (5)
    @memset(bytes[640..consumer_offset], x86.NOP_OPCODE);
    const lea_disp: i32 = @intCast(@as(i64, 0x2000) - @as(i64, 0x1007));
    var lea_disp_bytes: [4]u8 = undefined;
    std.mem.writeInt(i32, &lea_disp_bytes, lea_disp, .little);
    const arm =
        encoder.leaRipPrefix(.rdx) ++ lea_disp_bytes ++ // lea rdx, [rip+...] -> "Hello"
        "\xb8\x05\x00\x00\x00" ++ // mov eax, 5
        "\xeb\x02"; // jmp +2 (0x1010)
    @memcpy(bytes[640..][0..arm.len], arm);

    var call_disp_bytes: [4]u8 = undefined;
    std.mem.writeInt(i32, &call_disp_bytes, @intCast(@as(i64, @intCast(consumer_addr)) - @as(i64, 0x101c)), .little);
    const tail =
        "\x4c\x8b\xc0" ++ // mov r8, rax
        "\x48\x8d\x4d\x00" ++ // lea rcx, [rbp+0x0]
        "\xe8" ++ call_disp_bytes; // call consumer
    @memcpy(bytes[656..][0..tail.len], tail);

    var dictionary = try load_csv_dictionary.loadFromBytes(allocator, "Hello,Hello much longer\n", .context_free);
    defer dictionary.deinit();

    const section = try pe.stringSection(&bytes);
    var analysis = patch_planning.AnalysisData{};
    defer analysis.deinit(allocator);
    var plan = try patch_planning.PreparedPlan.initWithAnalysis(
        allocator,
        &bytes,
        section,
        &dictionary,
        true,
        null,
        null,
        &analysis,
    );
    defer plan.deinit();

    const stats = plan.stats();
    try std.testing.expectEqual(@as(usize, 1), stats.patched);
    try std.testing.expectEqual(@as(usize, 1), stats.relocated);

    var redirects: std.AutoHashMap(u64, void) = .init(allocator);
    defer redirects.deinit();
    var allocated_originals: std.AutoHashMap(u64, []const u8) = .init(allocator);
    defer allocated_originals.deinit();
    try plan.relocation_plan.collectAnalysisRedirects(&bytes, &redirects, &allocated_originals);
    try std.testing.expect(redirects.contains(0x1000));
}

test "pe_branch_mutation: splits remaining merged branch when another reference was already relocated" {
    const load_csv_dictionary = @import("../../dictionary/load_csv_dictionary.zig");
    const patch_planning = @import("../patch_planning.zig");
    const pe_fixture = @import("pe_fixture.zig");
    const allocator = std.testing.allocator;

    var bytes: [1024]u8 = undefined;
    try pe_fixture.buildPairedLengthCall(&bytes, pe.STRING_APPEND_PREFIX);
    const coff = std.coff;
    const executable_layout = @import("../common/executable_layout.zig");
    const optional_offset = 64 + coff.pe_signature.len + @sizeOf(coff.Header);
    const text_offset = optional_offset + @sizeOf(coff.OptionalHeader.@"PE32+") + 6 *
        @sizeOf(coff.ImageDataDirectory) + @sizeOf(coff.SectionHeader);
    var text = try executable_layout.read(coff.SectionHeader, &bytes, text_offset);
    text.virtual_size = @intCast(bytes.len - text.pointer_to_raw_data);
    text.size_of_raw_data = text.virtual_size;
    executable_layout.writeFixture(coff.SectionHeader, &bytes, text_offset, text);

    const append_offset: usize = 700;
    const append_addr: u64 = 0x1000 + (append_offset - 640);
    @memcpy(bytes[append_offset..][0..pe.STRING_APPEND_PREFIX.len], pe.STRING_APPEND_PREFIX);

    const cstring_offset = append_offset + pe.STRING_APPEND_PREFIX.len + 16;
    const cstring_addr: u64 = 0x1000 + (cstring_offset - 640);
    const cstring_body = pe.C_STRING_LENGTH_LOOP ++ "\x00\x00\x00\x00" ++ pe.STRING_ASSIGN_PREFIX;
    @memcpy(bytes[cstring_offset..][0..cstring_body.len], cstring_body);

    // Arm 1 at 0x1000 (offset 640): lea rdx, [rip -> 0x2000] (7); call cstring_addr (5)
    // Arm 2 at 0x100c (offset 652): lea rdx, [rip -> 0x2000] (7); jmp 0x1018 (2)
    // Tail  at 0x1018 (offset 664): mov r8d, 5 (6); mov rcx, rbx (3); call append_addr (5)
    @memset(bytes[640..append_offset], x86.NOP_OPCODE);
    var disp1: [4]u8 = undefined;
    std.mem.writeInt(i32, &disp1, @intCast(@as(i64, 0x2000) - @as(i64, 0x1007)), .little);
    var cstring_call: [4]u8 = undefined;
    std.mem.writeInt(i32, &cstring_call, @intCast(@as(i64, @intCast(cstring_addr)) - @as(i64, 0x100c)), .little);
    const arm1 =
        encoder.leaRipPrefix(.rdx) ++ disp1 ++
        "\xe8" ++ cstring_call;
    @memcpy(bytes[640..][0..arm1.len], arm1);

    var disp2: [4]u8 = undefined;
    std.mem.writeInt(i32, &disp2, @intCast(@as(i64, 0x2000) - @as(i64, 0x1013)), .little);
    const arm2 =
        encoder.leaRipPrefix(.rdx) ++ disp2 ++
        "\xeb\x03"; // jmp 0x1018
    @memcpy(bytes[652..][0..arm2.len], arm2);

    var append_call: [4]u8 = undefined;
    std.mem.writeInt(i32, &append_call, @intCast(@as(i64, @intCast(append_addr)) - @as(i64, 0x1026)), .little);
    const tail =
        "\x41\xb8\x05\x00\x00\x00" ++ // mov r8d, 5
        "\x48\x8b\xcb" ++ // mov rcx, rbx
        "\xe8" ++ append_call;
    @memcpy(bytes[664..][0..tail.len], tail);

    var dictionary = try load_csv_dictionary.loadFromBytes(allocator, "Hello,Hello much longer\n", .context_free);
    defer dictionary.deinit();

    const section = try pe.stringSection(&bytes);
    var analysis = patch_planning.AnalysisData{};
    defer analysis.deinit(allocator);
    var plan = try patch_planning.PreparedPlan.initWithAnalysis(
        allocator,
        &bytes,
        section,
        &dictionary,
        true,
        null,
        null,
        &analysis,
    );
    defer plan.deinit();

    const stats = plan.stats();
    try std.testing.expectEqual(@as(usize, 1), stats.patched);
    try std.testing.expectEqual(@as(usize, 1), stats.relocated);

    var redirects: std.AutoHashMap(u64, void) = .init(allocator);
    defer redirects.deinit();
    var allocated_originals: std.AutoHashMap(u64, []const u8) = .init(allocator);
    defer allocated_originals.deinit();
    try plan.relocation_plan.collectAnalysisRedirects(&bytes, &redirects, &allocated_originals);
    try std.testing.expect(redirects.contains(0x1000));
    try std.testing.expect(redirects.contains(0x100c));

    const output = (try plan.relocation_plan.apply(&bytes)).?;
    defer allocator.free(output);
    const arm1_lea = try decoder.decode(output[640..], 0x1000);
    const target0 = arm1_lea.rip_relative_address.?;
    const arm2_jmp = try decoder.decode(output[652..], 0x100c);
    const stub_addr = arm2_jmp.branch_target.?;
    const stub_code = (try pe.codeAt(output, stub_addr)).?;
    const stub_lea = try decoder.decode(stub_code, stub_addr);
    try std.testing.expectEqual(target0, stub_lea.rip_relative_address.?);
    try std.testing.expectEqual(
        @as(u32, @intCast("Hello much longer".len)),
        std.mem.readInt(u32, stub_code[x86.RIP_LEA_SIZE + pe.R8D_LOAD_PREFIX.len ..][0..4], .little),
    );

    // Also verify nonzero payload_offset reuse in recordRemainingPeBranchMutations.
    const padding_patch = @import("../common/padding_patch.zig");
    const relocation_patch = @import("../common/relocation_patch.zig");
    const trace_intersections = @import("../common/trace_intersections.zig");
    const refs = try padding_patch.collectReferences(allocator, &bytes, section, false);
    defer allocator.free(refs);
    var trace_index: trace_intersections.Index = .{};
    defer trace_index.deinit(allocator);
    const pe_layout = try pe.translationLayout(&bytes);
    var nonzero_plan: relocation_patch.Plan = .{
        .allocator = allocator,
        .pe_layout = pe_layout,
    };
    defer nonzero_plan.deinit();
    try nonzero_plan.payload.appendSlice(allocator, "Seed!\x00Hello much longer\x00");
    try std.testing.expect(try nonzero_plan.recordRemainingPeBranchMutations(
        &bytes,
        refs,
        &trace_index,
        0x2000,
        5,
        6,
        "Hello much longer".len,
    ));
    const nonzero_out = (try nonzero_plan.apply(&bytes)).?;
    defer allocator.free(nonzero_out);
    const nz_jmp = try decoder.decode(nonzero_out[652..], 0x100c);
    const nz_stub_addr = nz_jmp.branch_target.?;
    const nz_stub_code = (try pe.codeAt(nonzero_out, nz_stub_addr)).?;
    const nz_stub_lea = try decoder.decode(nz_stub_code, nz_stub_addr);
    try std.testing.expectEqual(pe_layout.?.address + 6, nz_stub_lea.rip_relative_address.?);
    try std.testing.expectEqual(
        @as(u32, @intCast("Hello much longer".len)),
        std.mem.readInt(u32, nz_stub_code[x86.RIP_LEA_SIZE + pe.R8D_LOAD_PREFIX.len ..][0..4], .little),
    );
}
