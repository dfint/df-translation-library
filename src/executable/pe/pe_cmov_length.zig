//! Rewrites conditional Win64 string selections with independent translated lengths.

const std = @import("std");
const decoder = @import("../x86/x86_decoder.zig");
const encoder = @import("../x86/x86_encoder.zig");
const registers = @import("../x86/x86_registers.zig");
const Gpr = registers.Gpr;
const layout = @import("../common/executable_layout.zig");
const padding = @import("../common/padding_patch.zig");
const x86 = @import("../x86/x86_constants.zig");
const pe = @import("pe.zig");

const CMOV_SIZE = 4;
const TEST_OFFSET = x86.RIP_LEA_SIZE;
const ALTERNATE_LENGTH = TEST_OFFSET + x86.TEST_EAX_EAX.len;
const SELECT_LENGTH = ALTERNATE_LENGTH + x86.MOV_ECX_IMM32_PREFIX.len + @sizeOf(u32);
const ALTERNATE_POINTER = SELECT_LENGTH + CMOV_SIZE;
const SELECT_POINTER = ALTERNATE_POINTER + x86.RIP_LEA_SIZE;
const SELECTION_SIZE = SELECT_POINTER + CMOV_SIZE;
const NEAR_JUMP_SIZE = x86.NEAR_JUMP_SIZE;
pub const STUB_SIZE = pe.R8D_LOAD_SIZE + SELECTION_SIZE + NEAR_JUMP_SIZE;

const COMPARE_OFFSET = pe.R8D_LOAD_SIZE;
const GUARD_OFFSET = COMPARE_OFFSET + x86.CMP_R15_DISP32_EBP_PREFIX.len + @sizeOf(i32);
const TEST_VALUE_OFFSET = GUARD_OFFSET + 2;
const GUARDED_PRELUDE_SIZE = TEST_VALUE_OFFSET + x86.MOV_EAX_R15_DISP32_PREFIX.len + @sizeOf(i32);
const ARGUMENT_RCX_MASK = Gpr.rcx.mask();

const SETCC_VALUE = x86.RIP_LEA_SIZE + x86.MOV_EAX_RSP_DISP8_PREFIX.len + 1;
const SETCC_ALT_POINTER = SETCC_VALUE + x86.TEST_AL_AL.len;
const SETCC_POINTER = SETCC_ALT_POINTER + x86.RIP_LEA_SIZE;
const SETCC_ARITHMETIC = SETCC_POINTER + x86.CMOVE_RDX_RCX.len;
const ORIGINAL_SETCC_LENGTH_PREFIX =
    "\x45\x33\xc0" ++ // xor r8d, r8d
    x86.TEST_AL_AL ++ // test al, al
    "\x41\x0f\x95\xc0" ++ // setne r8b
    "\x49\x83\xc0"; // add r8, imm8 (operand follows)
const SETCC_SPAN = SETCC_ARITHMETIC + ORIGINAL_SETCC_LENGTH_PREFIX.len + 1;
const TRANSLATED_SETCC_SETUP_SIZE = x86.MOV_ECX_IMM32_PREFIX.len + @sizeOf(u32) +
    pe.R8D_LOAD_SIZE + x86.CMOVE_ECX_R8D.len;
const SETCC_STUB_SIZE = SETCC_SPAN + TRANSLATED_SETCC_SETUP_SIZE + x86.MOV_R8D_ECX.len + NEAR_JUMP_SIZE;

const PRE_CMOV_PREFIX = CMOV_SIZE + x86.RIP_LEA_SIZE;
const PRE_CMOV_AFTER_RDX = x86.RIP_LEA_SIZE + CMOV_SIZE;
const PRE_CMOV_SPAN = PRE_CMOV_PREFIX + PRE_CMOV_AFTER_RDX;
const MOV_REG_IMM32_SIZE = 1 + @sizeOf(u32);
const PRE_CMOV_STUB_SIZE = pe.R8D_LOAD_SIZE + MOV_REG_IMM32_SIZE + PRE_CMOV_SPAN + NEAR_JUMP_SIZE;

const EARLY_RDX_LEN_CMOV_OFFSET = x86.RIP_LEA_SIZE + MOV_REG_IMM32_SIZE + pe.R8D_LOAD_SIZE;
const EARLY_RDX_ALT_PTR_OFFSET = EARLY_RDX_LEN_CMOV_OFFSET + CMOV_SIZE;
const EARLY_RDX_PTR_CMOV_OFFSET = EARLY_RDX_ALT_PTR_OFFSET + x86.RIP_LEA_SIZE;
const EARLY_RDX_SPAN = EARLY_RDX_PTR_CMOV_OFFSET + CMOV_SIZE;
const EARLY_RDX_STUB_SIZE = pe.R8D_LOAD_SIZE + MOV_REG_IMM32_SIZE + CMOV_SIZE +
    x86.RIP_LEA_SIZE + x86.RIP_LEA_SIZE + CMOV_SIZE + NEAR_JUMP_SIZE;

const SETCC_LEA_R8_AFTER_RDX = x86.RIP_LEA_SIZE + CMOV_SIZE;
const SETCC_LEA_R8_SPAN = x86.RIP_LEA_SIZE + SETCC_LEA_R8_AFTER_RDX;
const SETCC_LEA_R8_STUB_SIZE = pe.R8D_LOAD_SIZE + MOV_REG_IMM32_SIZE + CMOV_SIZE +
    SETCC_LEA_R8_SPAN + NEAR_JUMP_SIZE;

/// Recognized `cmov`/`setcc` conditional length-selection pattern in PE code.
pub const Kind = enum {
    paired,
    setcc,
    pre_cmov,
    early_rdx,
    setcc_lea_r8,
};

/// Recognized conditional-length PE string candidate eligible for stub redirection.
pub const Candidate = struct {
    first: padding.Reference,
    alternate_source: u64,
    alternate_target: u64,
    alternate_length: u32,
    prelude: u64,
    blocked: bool = false,
    kind: Kind = .paired,
    alt_len_opcode: u8 = x86.MOV_EAX_IMM32_OPCODE,

    /// Returns the half-open `[start, end)` target range checked by `blocksBranch`.
    pub fn branchTargetRange(self: Candidate) struct { start: u64, end: u64 } {
        return .{ .start = self.prelude + 1, .end = self.selectionEnd() };
    }

    /// Rejects incoming edges that bypass the verified default length load.
    pub fn blocksBranch(self: Candidate, _: u64, target: u64) bool {
        return target > self.prelude and target < self.selectionEnd();
    }

    /// Returns the end RVA of the conditional selection sequence.
    fn selectionEnd(self: Candidate) u64 {
        return switch (self.kind) {
            .paired => self.first.source + SELECTION_SIZE,
            .setcc => self.first.source + SETCC_SPAN,
            .pre_cmov => self.first.source + PRE_CMOV_AFTER_RDX,
            .early_rdx => self.first.source + EARLY_RDX_SPAN,
            .setcc_lea_r8 => self.first.source + SETCC_LEA_R8_AFTER_RDX,
        };
    }

    /// Returns the executable space reserved for this selection.
    pub fn stubSize(self: Candidate) usize {
        return switch (self.kind) {
            .paired => STUB_SIZE,
            .setcc => SETCC_STUB_SIZE,
            .pre_cmov => PRE_CMOV_STUB_SIZE,
            .early_rdx => EARLY_RDX_STUB_SIZE,
            .setcc_lea_r8 => SETCC_LEA_R8_STUB_SIZE,
        };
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
        if (!std.mem.startsWith(u8, before[COMPARE_OFFSET..], x86.CMP_R15_DISP32_EBP_PREFIX) or
            before[GUARD_OFFSET] != x86.JNZ_REL8_OPCODE or
            !std.mem.startsWith(u8, before[TEST_VALUE_OFFSET..], x86.MOV_EAX_R15_DISP32_PREFIX)) continue;
        const guard = decoder.decode(before[GUARD_OFFSET..], source + GUARD_OFFSET) catch continue;
        if ((guard.branch_target orelse continue) >= ref.source + SELECTION_SIZE) return source;
    }
    return null;
}

/// Confirms that both selected arguments reach a known consumer and RCX is replaced when clobbered.
fn reachesConsumer(
    executable: []const u8,
    original: []const u8,
    source: u64,
    kind: Kind,
    requires_rcx_overwrite: bool,
    clobbered_len_mask: u16,
) !bool {
    var code = original;
    var address = source;
    const start: usize = switch (kind) {
        .paired => SELECTION_SIZE,
        .setcc => SETCC_SPAN,
        .pre_cmov => PRE_CMOV_AFTER_RDX,
        .early_rdx => EARLY_RDX_SPAN,
        .setcc_lea_r8 => SETCC_LEA_R8_AFTER_RDX,
    };
    var cursor: usize = start;
    var branch_followed = false;
    var object_set = false;
    var live_len_mask = clobbered_len_mask;
    for (0..6) |_| {
        if (cursor >= code.len) return false;
        const step = decoder.decode(code[cursor..], address + cursor) catch return false;
        switch (step.flow) {
            .call => {
                if (requires_rcx_overwrite and !object_set) return false;
                const target = step.branch_target orelse return false;
                return padding.isPeLengthConsumer((try pe.codeAt(executable, target)) orelse return false);
            },
            .jump => {
                if (branch_followed) return false;
                const target = step.branch_target orelse return false;
                const mapped = (try pe.codeAt(executable, target)) orelse return false;
                if (kind == .paired) {
                    cursor = pe.forwardCodeOffset(
                        source,
                        code,
                        cursor,
                        target,
                        mapped,
                    ) orelse return false;
                } else {
                    if (target >= source and target - source < start) return false;
                    code = mapped;
                    address = target;
                    cursor = 0;
                }
                branch_followed = true;
                continue;
            },
            .next => {
                if (step.effects.registers_accessed & pe.LENGTH_REGISTERS != 0) return false;
                if (live_len_mask != 0) {
                    if (step.effects.registers_read & live_len_mask != 0) return false;
                    if (step.effects.registers_fully_written & live_len_mask != 0) live_len_mask = 0;
                }
                if (requires_rcx_overwrite and !object_set and step.effects.registers_read & ARGUMENT_RCX_MASK != 0) return false;
                object_set = object_set or step.effects.registers_fully_written & ARGUMENT_RCX_MASK != 0;
            },
            else => return false,
        }
        cursor += step.length;
    }
    return false;
}

const PreCmovPrelude = struct {
    prelude: u64,
    alternate_length: u32,
};

/// Checks that a short straight-line prelude before span_start sets both immediate lengths.
fn preCmovPrelude(
    executable: []const u8,
    span_start: usize,
    span_source: u64,
    original_length: usize,
    alt_len_opcode: u8,
    alt_len_mask: u16,
) ?PreCmovPrelude {
    const max_back = @min(span_start, 24);
    if (max_back < pe.R8D_LOAD_SIZE + MOV_REG_IMM32_SIZE) return null;
    for (pe.R8D_LOAD_SIZE + MOV_REG_IMM32_SIZE..max_back + 1) |back| {
        const start = span_start - back;
        const addr = span_source - back;
        const window = executable[start..span_start];
        const first_is_r8d = std.mem.startsWith(u8, window, pe.R8D_LOAD_PREFIX);
        const first_is_alt = window[0] == alt_len_opcode;
        if (!first_is_r8d and !first_is_alt) continue;

        var r8d_len: ?u32 = null;
        var alt_len: ?u32 = null;
        var cursor: usize = 0;
        var valid = true;
        while (cursor < window.len) {
            const step = decoder.decode(window[cursor..], addr + cursor) catch {
                valid = false;
                break;
            };
            if (step.flow != .next) {
                valid = false;
                break;
            }
            if (step.length == pe.R8D_LOAD_SIZE and
                std.mem.startsWith(u8, window[cursor..], pe.R8D_LOAD_PREFIX))
            {
                r8d_len = std.mem.readInt(u32, window[cursor + pe.R8D_LOAD_PREFIX.len ..][0..4], .little);
            } else if (step.length == MOV_REG_IMM32_SIZE and window[cursor] == alt_len_opcode) {
                alt_len = std.mem.readInt(u32, window[cursor + 1 ..][0..4], .little);
            } else {
                if (step.effects.registers_written & Gpr.r8.mask() != 0) r8d_len = null;
                if (step.effects.registers_written & alt_len_mask != 0) alt_len = null;
            }
            cursor += step.length;
        }
        if (!valid or cursor != window.len) continue;
        if ((r8d_len orelse continue) != original_length) continue;
        return .{
            .prelude = addr,
            .alternate_length = alt_len orelse continue,
        };
    }
    return null;
}

/// Recognizes pre-selected CMOVcc lengths followed by CMOVcc pointer selection.
fn recognizePreCmov(executable: []const u8, ref: padding.Reference, original_length: usize) !?Candidate {
    if (ref.file_offset < PRE_CMOV_PREFIX or
        ref.source < PRE_CMOV_PREFIX or
        ref.code_remaining < PRE_CMOV_AFTER_RDX or
        ref.instruction_length != x86.RIP_LEA_SIZE) return null;
    const span_start = ref.file_offset - PRE_CMOV_PREFIX;
    const span_source = ref.source - PRE_CMOV_PREFIX;
    const block = executable[span_start..][0..PRE_CMOV_SPAN];
    if (!std.mem.startsWith(u8, block, x86.REX_R_0F_PREFIX)) return null;
    const condition = block[x86.REX_R_0F_PREFIX.len];
    if (condition & 0xf0 != 0x40) return null;
    const alt_len_modrm = block[CMOV_SIZE - 1];
    const LenMapping = struct { opcode: u8, mask: u16 };
    const len_mapping: LenMapping = switch (alt_len_modrm) {
        x86.CMOV_R8D_EAX_MODRM => .{ .opcode = x86.MOV_EAX_IMM32_OPCODE, .mask = Gpr.rax.mask() },
        x86.CMOV_R8D_ECX_MODRM => .{ .opcode = x86.MOV_ECX_IMM32_OPCODE, .mask = Gpr.rcx.mask() },
        x86.CMOV_R8D_EDX_MODRM => .{ .opcode = x86.MOV_EDX_IMM32_OPCODE, .mask = Gpr.rdx.mask() },
        else => return null,
    };
    const lea_alt = block[CMOV_SIZE..];
    const PtrMapping = struct {
        mask: u16,
        lea_prefix: []const u8,
        cmov_prefix: []const u8,
        ptr_modrm: u8,
        is_rcx: bool,
    };
    const ptr_mapping: PtrMapping = if (std.mem.startsWith(u8, lea_alt, encoder.leaRipPrefix(.rax)))
        .{
            .mask = Gpr.rax.mask(),
            .lea_prefix = encoder.leaRipPrefix(.rax),
            .cmov_prefix = x86.REX_W_0F_PREFIX,
            .ptr_modrm = x86.CMOV_RDX_RAX_MODRM,
            .is_rcx = false,
        }
    else if (std.mem.startsWith(u8, lea_alt, encoder.leaRipPrefix(.rcx)))
        .{
            .mask = Gpr.rcx.mask(),
            .lea_prefix = encoder.leaRipPrefix(.rcx),
            .cmov_prefix = x86.REX_W_0F_PREFIX,
            .ptr_modrm = x86.CMOV_RDX_RCX_MODRM,
            .is_rcx = true,
        }
    else if (std.mem.startsWith(u8, lea_alt, encoder.leaRipPrefix(.r9)))
        .{
            .mask = Gpr.r9.mask(),
            .lea_prefix = encoder.leaRipPrefix(.r9),
            .cmov_prefix = x86.REX_WB_0F_PREFIX,
            .ptr_modrm = x86.CMOV_RDX_R9_MODRM,
            .is_rcx = false,
        }
    else
        return null;
    const rdx_cmov = block[PRE_CMOV_PREFIX + x86.RIP_LEA_SIZE ..];
    if (!std.mem.startsWith(u8, block[PRE_CMOV_PREFIX..], encoder.leaRipPrefix(.rdx)) or
        !std.mem.startsWith(u8, rdx_cmov, ptr_mapping.cmov_prefix) or
        rdx_cmov[ptr_mapping.cmov_prefix.len] != condition or
        rdx_cmov[CMOV_SIZE - 1] != ptr_mapping.ptr_modrm) return null;

    const pre = preCmovPrelude(
        executable,
        span_start,
        span_source,
        original_length,
        len_mapping.opcode,
        len_mapping.mask,
    ) orelse return null;
    const after_rdx = executable[ref.file_offset..][0..ref.code_remaining];
    const clobbered_len_mask = if (len_mapping.mask != ptr_mapping.mask) len_mapping.mask else 0;
    if (!try reachesConsumer(
        executable,
        after_rdx,
        ref.source,
        .pre_cmov,
        ptr_mapping.is_rcx,
        clobbered_len_mask,
    )) return null;
    const pointer = decoder.decode(lea_alt, span_source + CMOV_SIZE) catch return null;
    return .{
        .first = ref,
        .alternate_source = span_source + CMOV_SIZE,
        .alternate_target = pointer.rip_relative_address orelse return null,
        .alternate_length = pre.alternate_length,
        .prelude = pre.prelude,
        .kind = .pre_cmov,
        .alt_len_opcode = len_mapping.opcode,
    };
}

/// Recognizes `lea rdx` followed by immediate length loads, `cmovCC r8d`, `lea alt`, and `cmovCC rdx`.
fn recognizeEarlyRdx(executable: []const u8, ref: padding.Reference, original_length: usize) !?Candidate {
    if (ref.code_remaining < EARLY_RDX_SPAN or ref.instruction_length != x86.RIP_LEA_SIZE) return null;
    const code = executable[ref.file_offset..][0..ref.code_remaining];
    if (!std.mem.startsWith(u8, code, encoder.leaRipPrefix(.rdx))) return null;

    const len_cmov = code[EARLY_RDX_LEN_CMOV_OFFSET..];
    if (!std.mem.startsWith(u8, len_cmov, x86.REX_R_0F_PREFIX)) return null;
    const condition = len_cmov[x86.REX_R_0F_PREFIX.len];
    if (condition & 0xf0 != 0x40) return null;
    const alt_len_modrm = len_cmov[CMOV_SIZE - 1];
    const alt_len_opcode: u8 = switch (alt_len_modrm) {
        x86.CMOV_R8D_EAX_MODRM => x86.MOV_EAX_IMM32_OPCODE,
        x86.CMOV_R8D_ECX_MODRM => x86.MOV_ECX_IMM32_OPCODE,
        else => return null,
    };
    const expected_lea_prefix = if (alt_len_modrm == x86.CMOV_R8D_EAX_MODRM)
        encoder.leaRipPrefix(.rax)
    else
        encoder.leaRipPrefix(.rcx);
    const ptr_modrm: u8 = if (alt_len_modrm == x86.CMOV_R8D_EAX_MODRM)
        x86.CMOV_RDX_RAX_MODRM
    else
        x86.CMOV_RDX_RCX_MODRM;

    const lea_alt = code[EARLY_RDX_ALT_PTR_OFFSET..];
    const rdx_cmov = code[EARLY_RDX_PTR_CMOV_OFFSET..];
    if (!std.mem.startsWith(u8, lea_alt, expected_lea_prefix) or
        !std.mem.startsWith(u8, rdx_cmov, x86.REX_W_0F_PREFIX) or
        rdx_cmov[x86.REX_W_0F_PREFIX.len] != condition or
        rdx_cmov[CMOV_SIZE - 1] != ptr_modrm) return null;

    var r8d_len: ?u32 = null;
    var alt_len: ?u32 = null;
    var cursor: usize = x86.RIP_LEA_SIZE;
    while (cursor < EARLY_RDX_LEN_CMOV_OFFSET) {
        const step = decoder.decode(code[cursor..EARLY_RDX_LEN_CMOV_OFFSET], ref.source + cursor) catch return null;
        if (step.flow != .next) return null;
        if (step.length == pe.R8D_LOAD_SIZE and
            std.mem.startsWith(u8, code[cursor..], pe.R8D_LOAD_PREFIX))
        {
            r8d_len = std.mem.readInt(u32, code[cursor + pe.R8D_LOAD_PREFIX.len ..][0..4], .little);
        } else if (step.length == MOV_REG_IMM32_SIZE and code[cursor] == alt_len_opcode) {
            alt_len = std.mem.readInt(u32, code[cursor + 1 ..][0..4], .little);
        } else return null;
        cursor += step.length;
    }
    if (cursor != EARLY_RDX_LEN_CMOV_OFFSET) return null;
    if ((r8d_len orelse return null) != original_length) return null;
    const alternate_length = alt_len orelse return null;
    if (!try reachesConsumer(
        executable,
        code,
        ref.source,
        .early_rdx,
        alt_len_opcode == x86.MOV_ECX_IMM32_OPCODE,
        0,
    )) return null;
    const pointer = decoder.decode(lea_alt, ref.source + EARLY_RDX_ALT_PTR_OFFSET) catch return null;
    return .{
        .first = ref,
        .alternate_source = ref.source + EARLY_RDX_ALT_PTR_OFFSET,
        .alternate_target = pointer.rip_relative_address orelse return null,
        .alternate_length = alternate_length,
        .prelude = ref.source,
        .kind = .early_rdx,
        .alt_len_opcode = alt_len_opcode,
    };
}

/// Recognizes `setCC reg8; lea r8, [reg64+imm]; lea rax/rcx; lea rdx; cmovCC rdx, rax/rcx`.
fn recognizeSetccLeaR8(executable: []const u8, ref: padding.Reference, original_length: usize) !?Candidate {
    if (ref.file_offset < x86.RIP_LEA_SIZE + 8 or
        ref.source < x86.RIP_LEA_SIZE + 8 or
        ref.code_remaining < SETCC_LEA_R8_AFTER_RDX or
        ref.instruction_length != x86.RIP_LEA_SIZE) return null;

    const span_start = ref.file_offset - x86.RIP_LEA_SIZE;
    const span_source = ref.source - x86.RIP_LEA_SIZE;
    const block = executable[span_start..][0..SETCC_LEA_R8_SPAN];
    const alt_is_rax = std.mem.startsWith(u8, block, encoder.leaRipPrefix(.rax));
    const alt_is_rcx = !alt_is_rax and std.mem.startsWith(u8, block, encoder.leaRipPrefix(.rcx));
    if (!alt_is_rax and !alt_is_rcx) return null;
    if (!std.mem.startsWith(u8, block[x86.RIP_LEA_SIZE..], encoder.leaRipPrefix(.rdx))) return null;

    const rdx_cmov = block[x86.RIP_LEA_SIZE * 2 ..];
    if (!std.mem.startsWith(u8, rdx_cmov, x86.REX_W_0F_PREFIX)) return null;
    const condition = rdx_cmov[x86.REX_W_0F_PREFIX.len];
    if (condition & 0xf0 != 0x40) return null;
    const expected_modrm: u8 = if (alt_is_rax) x86.CMOV_RDX_RAX_MODRM else x86.CMOV_RDX_RCX_MODRM;
    if (rdx_cmov[CMOV_SIZE - 1] != expected_modrm) return null;

    // Match `setCC reg8; lea r8, [reg64 + disp8]` immediately preceding `lea rax/rcx`.
    const lea_r8_start = span_start - 4;
    const lea_r8 = executable[lea_r8_start..][0..4];
    // lea r8, [reg + disp8]: 4c 8d 40+rm disp8  or  4d 8d 40+rm disp8
    if ((lea_r8[0] != 0x4c and lea_r8[0] != 0x4d) or lea_r8[1] != 0x8d or (lea_r8[2] & 0xf8) != 0x40) {
        return null;
    }
    const lea_base_reg: u8 = ((lea_r8[0] & 0x01) << 3) | (lea_r8[2] & 0x07);
    const base_imm: i8 = @bitCast(lea_r8[3]);
    if (base_imm <= 0) return null;
    const base_len: u32 = @intCast(base_imm);

    // Match 3-byte (`0f 9x c0+rm`) or 4-byte (`40..4f 0f 9x c0+rm`) setCC targeting the same register.
    var set_cc: u8 = 0;
    var set_reg: u8 = 0;
    if (lea_r8_start >= 4 and (executable[lea_r8_start - 4] & 0xf0) == 0x40 and
        executable[lea_r8_start - 3] == 0x0f and (executable[lea_r8_start - 2] & 0xf0) == 0x90 and
        (executable[lea_r8_start - 1] & 0xf8) == 0xc0)
    {
        set_cc = executable[lea_r8_start - 2];
        set_reg = ((executable[lea_r8_start - 4] & 0x01) << 3) | (executable[lea_r8_start - 1] & 0x07);
    } else if (lea_r8_start >= 3 and executable[lea_r8_start - 3] == 0x0f and
        (executable[lea_r8_start - 2] & 0xf0) == 0x90 and
        (executable[lea_r8_start - 1] & 0xf8) == 0xc0)
    {
        set_cc = executable[lea_r8_start - 2];
        set_reg = executable[lea_r8_start - 1] & 0x07;
    } else return null;
    if (set_reg != lea_base_reg) return null;

    const same_polarity = (set_cc & 0x0f) == (condition & 0x0f);
    if (!same_polarity and ((set_cc ^ condition) & 0x0e) != 0) return null;
    const rdx_expected_len: u32 = if (same_polarity) base_len else base_len + 1;
    const alt_expected_len: u32 = if (same_polarity) base_len + 1 else base_len;
    if (original_length != rdx_expected_len) return null;

    const after_rdx = executable[ref.file_offset..][0..ref.code_remaining];
    if (!try reachesConsumer(
        executable,
        after_rdx,
        ref.source,
        .setcc_lea_r8,
        true,
        0,
    )) return null;
    const pointer = decoder.decode(block, span_source) catch return null;
    return .{
        .first = ref,
        .alternate_source = span_source,
        .alternate_target = pointer.rip_relative_address orelse return null,
        .alternate_length = alt_expected_len,
        .prelude = span_source,
        .kind = .setcc_lea_r8,
        .alt_len_opcode = x86.MOV_ECX_IMM32_OPCODE,
    };
}

/// Recognizes two same-condition CMOVs selecting a pointer and its byte count.
pub fn recognize(executable: []const u8, ref: padding.Reference, original_length: usize) !?Candidate {
    if (ref.code_remaining < SELECTION_SIZE or ref.instruction_length != x86.RIP_LEA_SIZE) {
        return (try recognizePreCmov(executable, ref, original_length)) orelse
            (try recognizeEarlyRdx(executable, ref, original_length)) orelse
            try recognizeSetccLeaR8(executable, ref, original_length);
    }
    const code = executable[ref.file_offset..][0..ref.code_remaining];
    if (!std.mem.startsWith(u8, code, encoder.leaRipPrefix(.rdx)) or
        !(std.mem.startsWith(u8, code[TEST_OFFSET..], x86.TEST_EAX_EAX) or
            std.mem.startsWith(u8, code[TEST_OFFSET..], x86.TEST_AL_AL)) or
        !std.mem.startsWith(u8, code[ALTERNATE_LENGTH..], x86.MOV_ECX_IMM32_PREFIX) or
        !std.mem.startsWith(u8, code[SELECT_LENGTH..], x86.REX_R_0F_PREFIX) or
        code[SELECT_LENGTH + CMOV_SIZE - 1] != x86.CMOV_R8D_ECX_MODRM or
        !std.mem.startsWith(u8, code[ALTERNATE_POINTER..], encoder.leaRipPrefix(.rcx)) or
        !std.mem.startsWith(u8, code[SELECT_POINTER..], x86.REX_W_0F_PREFIX) or
        code[SELECT_POINTER + CMOV_SIZE - 1] != x86.CMOV_RDX_RCX_MODRM)
    {
        return (try recognizePreCmov(executable, ref, original_length)) orelse
            (try recognizeEarlyRdx(executable, ref, original_length)) orelse
            try recognizeSetccLeaR8(executable, ref, original_length);
    }
    const condition = code[SELECT_LENGTH + x86.REX_R_0F_PREFIX.len];
    if (condition & 0xf0 != 0x40 or code[SELECT_POINTER + x86.REX_W_0F_PREFIX.len] != condition) {
        return (try recognizePreCmov(executable, ref, original_length)) orelse
            (try recognizeEarlyRdx(executable, ref, original_length)) orelse
            try recognizeSetccLeaR8(executable, ref, original_length);
    }
    const prelude = defaultPrelude(executable, ref, original_length) orelse return null;
    if (!try reachesConsumer(
        executable,
        code,
        ref.source,
        .paired,
        true,
        0,
    )) return null;
    const pointer = decoder.decode(code[ALTERNATE_POINTER..], ref.source + ALTERNATE_POINTER) catch return null;
    return .{
        .first = ref,
        .alternate_source = ref.source + ALTERNATE_POINTER,
        .alternate_target = pointer.rip_relative_address orelse return null,
        .alternate_length = std.mem.readInt(u32, code[SELECT_LENGTH - @sizeOf(u32) ..][0..4], .little),
        .prelude = prelude,
    };
}

/// Recognizes CMOVE selecting the pointer and SETNE plus an immediate selecting its length.
pub fn recognizeSetcc(executable: []const u8, ref: padding.Reference) !?Candidate {
    if (ref.code_remaining < SETCC_SPAN or ref.instruction_length != x86.RIP_LEA_SIZE) return null;
    const code = executable[ref.file_offset..][0..ref.code_remaining];
    if (!std.mem.startsWith(u8, code, encoder.leaRipPrefix(.rdx)) or
        !std.mem.startsWith(u8, code[x86.RIP_LEA_SIZE..], x86.MOV_EAX_RSP_DISP8_PREFIX) or
        !std.mem.startsWith(u8, code[SETCC_VALUE..], x86.TEST_AL_AL) or
        !std.mem.startsWith(u8, code[SETCC_ALT_POINTER..], encoder.leaRipPrefix(.rcx)) or
        !std.mem.startsWith(u8, code[SETCC_POINTER..], x86.CMOVE_RDX_RCX) or
        !std.mem.startsWith(u8, code[SETCC_ARITHMETIC..], ORIGINAL_SETCC_LENGTH_PREFIX)) return null;
    const alternate_length: u32 = code[SETCC_SPAN - 1];
    if (alternate_length == 0 or alternate_length >= 128) return null;
    if (!try reachesConsumer(
        executable,
        code,
        ref.source,
        .setcc,
        true,
        0,
    )) return null;
    const pointer = decoder.decode(code[SETCC_ALT_POINTER..], ref.source + SETCC_ALT_POINTER) catch return null;
    return .{
        .first = ref,
        .alternate_source = ref.source + SETCC_ALT_POINTER,
        .alternate_target = pointer.rip_relative_address orelse return null,
        .alternate_length = alternate_length,
        .prelude = ref.source,
        .kind = .setcc,
    };
}

/// Emits explicit length selection + pointer LEAs and `cmovCC rdx, alt` for a `setCC; lea r8` site.
fn writeSetccLeaR8Stub(
    bytes: []u8,
    candidate: Candidate,
    targets: [2]u64,
    lengths: [2]u32,
    stub: layout.Section,
) !void {
    const span_start = candidate.first.file_offset - x86.RIP_LEA_SIZE;
    const span_source = candidate.first.source - x86.RIP_LEA_SIZE;
    const original = bytes[span_start..][0..SETCC_LEA_R8_SPAN];
    const block = bytes[stub.offset..][0..SETCC_LEA_R8_STUB_SIZE];

    var pos: usize = 0;
    @memcpy(block[pos..][0..pe.R8D_LOAD_PREFIX.len], pe.R8D_LOAD_PREFIX);
    std.mem.writeInt(u32, block[pos + pe.R8D_LOAD_PREFIX.len ..][0..4], lengths[0], .little);
    pos += pe.R8D_LOAD_SIZE;

    block[pos] = x86.MOV_ECX_IMM32_OPCODE;
    std.mem.writeInt(u32, block[pos + 1 ..][0..4], lengths[1], .little);
    pos += MOV_REG_IMM32_SIZE;

    const condition = original[x86.RIP_LEA_SIZE * 2 + x86.REX_W_0F_PREFIX.len];
    @memcpy(block[pos..][0..x86.REX_R_0F_PREFIX.len], x86.REX_R_0F_PREFIX);
    block[pos + x86.REX_R_0F_PREFIX.len] = condition;
    block[pos + CMOV_SIZE - 1] = x86.CMOV_R8D_ECX_MODRM;
    pos += CMOV_SIZE;

    @memcpy(block[pos..][0..SETCC_LEA_R8_SPAN], original);
    for ([_]usize{ x86.RIP_LEA_SIZE, 0 }, targets) |offset, target| {
        const displacement = encoder.ripLeaDisplacement(stub.address + pos + offset, target) orelse
            return error.InvalidStringReference;
        std.mem.writeInt(i32, block[pos + offset + x86.RIP_LEA_DISPLACEMENT_OFFSET ..][0..4], displacement, .little);
    }
    pos += SETCC_LEA_R8_SPAN;

    try encoder.writeNearJump(
        block[pos..][0..NEAR_JUMP_SIZE],
        stub.address + pos,
        span_source + SETCC_LEA_R8_SPAN,
    );
    try encoder.writeNearJump(original[0..NEAR_JUMP_SIZE], span_source, stub.address);
    @memset(original[NEAR_JUMP_SIZE..], x86.NOP_OPCODE);
}

/// Emits length loads, `cmovCC r8d`, pointer LEAs, and `cmovCC rdx` for an early-`lea rdx` selection.
fn writeEarlyRdxStub(
    bytes: []u8,
    candidate: Candidate,
    targets: [2]u64,
    lengths: [2]u32,
    stub: layout.Section,
) !void {
    const original = bytes[candidate.first.file_offset..][0..EARLY_RDX_SPAN];
    const block = bytes[stub.offset..][0..EARLY_RDX_STUB_SIZE];

    var pos: usize = 0;
    @memcpy(block[pos..][0..pe.R8D_LOAD_PREFIX.len], pe.R8D_LOAD_PREFIX);
    std.mem.writeInt(u32, block[pos + pe.R8D_LOAD_PREFIX.len ..][0..4], lengths[0], .little);
    pos += pe.R8D_LOAD_SIZE;

    block[pos] = candidate.alt_len_opcode;
    std.mem.writeInt(u32, block[pos + 1 ..][0..4], lengths[1], .little);
    pos += MOV_REG_IMM32_SIZE;

    @memcpy(block[pos..][0..CMOV_SIZE], original[EARLY_RDX_LEN_CMOV_OFFSET..][0..CMOV_SIZE]);
    pos += CMOV_SIZE;

    const lea0_disp = encoder.ripLeaDisplacement(stub.address + pos, targets[0]) orelse
        return error.InvalidStringReference;
    @memcpy(block[pos..][0..x86.RIP_LEA_SIZE], original[0..x86.RIP_LEA_SIZE]);
    std.mem.writeInt(i32, block[pos + x86.RIP_LEA_DISPLACEMENT_OFFSET ..][0..4], lea0_disp, .little);
    pos += x86.RIP_LEA_SIZE;

    const lea1_disp = encoder.ripLeaDisplacement(stub.address + pos, targets[1]) orelse
        return error.InvalidStringReference;
    @memcpy(block[pos..][0..x86.RIP_LEA_SIZE], original[EARLY_RDX_ALT_PTR_OFFSET..][0..x86.RIP_LEA_SIZE]);
    std.mem.writeInt(i32, block[pos + x86.RIP_LEA_DISPLACEMENT_OFFSET ..][0..4], lea1_disp, .little);
    pos += x86.RIP_LEA_SIZE;

    @memcpy(block[pos..][0..CMOV_SIZE], original[EARLY_RDX_PTR_CMOV_OFFSET..][0..CMOV_SIZE]);
    pos += CMOV_SIZE;

    try encoder.writeNearJump(
        block[pos..][0..NEAR_JUMP_SIZE],
        stub.address + pos,
        candidate.first.source + EARLY_RDX_SPAN,
    );
    try encoder.writeNearJump(original[0..NEAR_JUMP_SIZE], candidate.first.source, stub.address);
    @memset(original[NEAR_JUMP_SIZE..], x86.NOP_OPCODE);
}

/// Emits pre-selected CMOVcc length loads, pointer LEAs, and conditional moves.
fn writePreCmovStub(
    bytes: []u8,
    candidate: Candidate,
    targets: [2]u64,
    lengths: [2]u32,
    stub: layout.Section,
) !void {
    const span_start = candidate.first.file_offset - PRE_CMOV_PREFIX;
    const span_source = candidate.first.source - PRE_CMOV_PREFIX;
    const original = bytes[span_start..][0..PRE_CMOV_SPAN];
    const block = bytes[stub.offset..][0..PRE_CMOV_STUB_SIZE];

    @memcpy(block[0..pe.R8D_LOAD_PREFIX.len], pe.R8D_LOAD_PREFIX);
    std.mem.writeInt(u32, block[pe.R8D_LOAD_PREFIX.len..][0..4], lengths[0], .little);
    const alt_load = pe.R8D_LOAD_SIZE;
    block[alt_load] = candidate.alt_len_opcode;
    std.mem.writeInt(u32, block[alt_load + 1 ..][0..4], lengths[1], .little);

    const body_offset = alt_load + MOV_REG_IMM32_SIZE;
    const body = block[body_offset..];
    @memcpy(body[0..PRE_CMOV_SPAN], original);
    for ([_]usize{ PRE_CMOV_PREFIX, CMOV_SIZE }, targets) |offset, target| {
        const displacement = encoder.ripLeaDisplacement(stub.address + body_offset + offset, target) orelse
            return error.InvalidStringReference;
        std.mem.writeInt(
            i32,
            body[offset + x86.RIP_LEA_DISPLACEMENT_OFFSET ..][0..4],
            displacement,
            .little,
        );
    }

    const exit = body_offset + PRE_CMOV_SPAN;
    try encoder.writeNearJump(
        block[exit..][0..NEAR_JUMP_SIZE],
        stub.address + exit,
        span_source + PRE_CMOV_SPAN,
    );
    try encoder.writeNearJump(original[0..NEAR_JUMP_SIZE], span_source, stub.address);
    @memset(original[NEAR_JUMP_SIZE..], x86.NOP_OPCODE);
}

/// Preserves the original flags and moves the selected translated length into R8D.
fn writeSetccStub(
    bytes: []u8,
    candidate: Candidate,
    targets: [2]u64,
    lengths: [2]u32,
    stub: layout.Section,
) !void {
    const original = bytes[candidate.first.file_offset..][0..SETCC_SPAN];
    const block = bytes[stub.offset..][0..SETCC_STUB_SIZE];
    @memcpy(block[0..SETCC_ARITHMETIC], original[0..SETCC_ARITHMETIC]);
    for ([_]usize{ 0, SETCC_ALT_POINTER }, targets) |offset, target| {
        const displacement = encoder.ripLeaDisplacement(stub.address + offset, target) orelse
            return error.InvalidStringReference;
        std.mem.writeInt(i32, block[offset + encoder.leaRipPrefix(.rdx).len ..][0..4], displacement, .little);
    }

    // RCX is overwritten before the call. Keep the translated length there while replaying the flag-producing code.
    const setup = block[SETCC_ARITHMETIC..];
    @memcpy(setup[0..x86.MOV_ECX_IMM32_PREFIX.len], x86.MOV_ECX_IMM32_PREFIX);
    std.mem.writeInt(u32, setup[x86.MOV_ECX_IMM32_PREFIX.len..][0..4], lengths[0], .little);
    const alt = x86.MOV_ECX_IMM32_PREFIX.len + @sizeOf(u32);
    @memcpy(setup[alt..][0..pe.R8D_LOAD_PREFIX.len], pe.R8D_LOAD_PREFIX);
    std.mem.writeInt(u32, setup[alt + pe.R8D_LOAD_PREFIX.len ..][0..4], lengths[1], .little);
    @memcpy(setup[alt + pe.R8D_LOAD_SIZE ..][0..x86.CMOVE_ECX_R8D.len], x86.CMOVE_ECX_R8D);
    const arithmetic = SETCC_ARITHMETIC + TRANSLATED_SETCC_SETUP_SIZE;
    const original_arithmetic = original[SETCC_ARITHMETIC..SETCC_SPAN];
    @memcpy(block[arithmetic..][0..original_arithmetic.len], original_arithmetic);
    const transfer = arithmetic + original_arithmetic.len;
    @memcpy(block[transfer..][0..x86.MOV_R8D_ECX.len], x86.MOV_R8D_ECX);
    const exit = transfer + x86.MOV_R8D_ECX.len;
    try encoder.writeNearJump(
        block[exit..][0..NEAR_JUMP_SIZE],
        stub.address + exit,
        candidate.first.source + SETCC_SPAN,
    );
    try encoder.writeNearJump(original[0..NEAR_JUMP_SIZE], candidate.first.source, stub.address);
    @memset(original[NEAR_JUMP_SIZE..], x86.NOP_OPCODE);
}

/// Emits the original conditional selection with two translated pointer/length pairs.
pub fn writeStub(
    bytes: []u8,
    candidate: Candidate,
    targets: [2]u64,
    lengths: [2]u32,
    stub: layout.Section,
) !void {
    switch (candidate.kind) {
        .paired => {},
        .setcc => return writeSetccStub(
            bytes,
            candidate,
            targets,
            lengths,
            stub,
        ),
        .pre_cmov => return writePreCmovStub(
            bytes,
            candidate,
            targets,
            lengths,
            stub,
        ),
        .early_rdx => return writeEarlyRdxStub(
            bytes,
            candidate,
            targets,
            lengths,
            stub,
        ),
        .setcc_lea_r8 => return writeSetccLeaR8Stub(
            bytes,
            candidate,
            targets,
            lengths,
            stub,
        ),
    }
    const original = bytes[candidate.first.file_offset..][0..SELECTION_SIZE];
    const block = bytes[stub.offset..][0..STUB_SIZE];
    @memcpy(block[0..pe.R8D_LOAD_PREFIX.len], pe.R8D_LOAD_PREFIX);
    std.mem.writeInt(u32, block[pe.R8D_LOAD_PREFIX.len..][0..4], lengths[0], .little);
    const body = block[pe.R8D_LOAD_SIZE..];
    @memcpy(body[0..SELECTION_SIZE], original);
    std.mem.writeInt(u32, body[SELECT_LENGTH - @sizeOf(u32) ..][0..4], lengths[1], .little);
    for ([_]usize{ 0, ALTERNATE_POINTER }, targets) |offset, target| {
        const displacement = encoder.ripLeaDisplacement(stub.address + pe.R8D_LOAD_SIZE +
            offset, target) orelse return error.InvalidStringReference;
        std.mem.writeInt(i32, body[offset + encoder.leaRipPrefix(.rdx).len ..][0..4], displacement, .little);
    }
    try encoder.writeNearJump(block[STUB_SIZE - NEAR_JUMP_SIZE ..][0..NEAR_JUMP_SIZE], stub.address +
        STUB_SIZE - NEAR_JUMP_SIZE, candidate.first.source + SELECTION_SIZE);
    try encoder.writeNearJump(original[0..NEAR_JUMP_SIZE], candidate.first.source, stub.address);
    @memset(original[NEAR_JUMP_SIZE..], x86.NOP_OPCODE);
}

test "pe_cmov_length: preserves the shared default and translates both selected arguments" {
    const fixture = @import("pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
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
        x86.MOV_ECX_IMM32_PREFIX.len ..][0..4], .little));
    try std.testing.expectEqualSlices(u8, original[entry_offset +
        SELECT_LENGTH ..][0..CMOV_SIZE], relocated[SELECT_LENGTH..][0..CMOV_SIZE]);
    try std.testing.expectEqualSlices(u8, original[entry_offset +
        SELECT_POINTER ..][0..CMOV_SIZE], relocated[SELECT_POINTER..][0..CMOV_SIZE]);
    const continuation = try decoder.decode(stub[STUB_SIZE - NEAR_JUMP_SIZE ..], stub_rva + STUB_SIZE - NEAR_JUMP_SIZE);
    try std.testing.expectEqual(@as(?u64, entry_rva + SELECTION_SIZE), continuation.branch_target);

    original[entry_offset + SELECT_POINTER + x86.REX_W_0F_PREFIX.len] ^= 1;
    const blocked = try patch_executable.patchWithRelocation(allocator, &original, csv);
    defer if (blocked.expanded_image) |image| allocator.free(image);
    try std.testing.expectEqual(@as(usize, 0), blocked.stats.relocated);
}

test "pe_cmov_length: SETcc pair preserves flags and keeps an untranslated alternative" {
    const fixture = @import("pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    const allocator = std.testing.allocator;
    var original: [768]u8 = undefined;
    try fixture.buildSetccLengthCall(&original, pe.STRING_APPEND_PREFIX);
    const result = try patch_executable.patchWithRelocation(allocator, &original, "Hello,Good morning");
    try std.testing.expectEqual(@as(usize, 1), result.stats.relocated);
    const output = result.expanded_image.?;
    defer allocator.free(output);
    const entry = try decoder.decode(output[640..], 0x1000);
    const address = entry.branch_target.?;
    const stub = (try pe.codeAt(output, address)).?;
    const setup = stub[SETCC_ARITHMETIC..];
    try std.testing.expectEqual(@as(u32, 12), std.mem.readInt(u32, setup[1..5], .little));
    try std.testing.expectEqual(@as(u32, 4), std.mem.readInt(u32, setup[7..11], .little));
    const arithmetic = SETCC_ARITHMETIC + TRANSLATED_SETCC_SETUP_SIZE;
    const original_size = ORIGINAL_SETCC_LENGTH_PREFIX.len + 1;
    try std.testing.expectEqualSlices(
        u8,
        original[640 + SETCC_ARITHMETIC ..][0..original_size],
        stub[arithmetic..][0..original_size],
    );
    try std.testing.expectEqualSlices(u8, x86.MOV_R8D_ECX, stub[arithmetic + original_size ..][0..x86.MOV_R8D_ECX.len]);
    const exit = SETCC_STUB_SIZE - NEAR_JUMP_SIZE;
    const back = try decoder.decode(stub[exit..], address + exit);
    try std.testing.expectEqual(@as(?u64, 0x1000 + SETCC_SPAN), back.branch_target);
}

test "pe_cmov_length: translates pre-selected CMOVcc length and pointer pairs" {
    const fixture = @import("pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    const allocator = std.testing.allocator;
    var bytes: [768]u8 = undefined;
    try fixture.buildCmovLengthCall(&bytes, pe.STRING_APPEND_PREFIX);
    // Replace 640..691 with NOPs + our 35-byte pre_cmov sequence ending at 691 (before mov rcx, r14; call).
    const start: usize = 691 - 35;
    @memset(bytes[640..start], x86.NOP_OPCODE);
    const rdx_rva: i32 = 0x1000 + @as(i32, @intCast(start - 640)) + 24;
    const rcx_rva: i32 = rdx_rva - 7;
    var rcx_disp: [4]u8 = undefined;
    var rdx_disp: [4]u8 = undefined;
    std.mem.writeInt(i32, &rcx_disp, 0x200c - (rcx_rva + 7), .little);
    std.mem.writeInt(i32, &rdx_disp, 0x2000 - (rdx_rva + 7), .little);
    const sequence =
        "\xb9\x04\x00\x00\x00" ++ // mov ecx, 4 ("Else")
        "\x41\xb8\x05\x00\x00\x00" ++ // mov r8d, 5 ("Hello")
        "\x84\xc0" ++ // test al, al
        "\x44\x0f\x44\xc1" ++ // cmove r8d, ecx
        "\x48\x8d\x0d" ++ rcx_disp ++ // lea rcx, [rip+...] -> "Else"
        "\x48\x8d\x15" ++ rdx_disp ++ // lea rdx, [rip+...] -> "Hello"
        "\x48\x0f\x44\xd1"; // cmove rdx, rcx
    @memcpy(bytes[start..691], sequence);

    const csv = "Hello,A longer greeting\nElse,A different answer";
    const result = try patch_executable.patchWithRelocation(allocator, &bytes, csv);
    defer if (result.expanded_image) |image| allocator.free(image);
    try std.testing.expectEqual(@as(usize, 2), result.stats.relocated);
}

test "pe_cmov_length: translates early lea rdx before CMOVcc length and pointer pairs" {
    const fixture = @import("pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    const allocator = std.testing.allocator;
    var bytes: [768]u8 = undefined;
    try fixture.buildCmovLengthCall(&bytes, pe.STRING_APPEND_PREFIX);
    // Replace 640..691 with NOPs + our 33-byte early_rdx sequence ending at 691 (before mov rcx, r14; call).
    const start: usize = 691 - 33;
    @memset(bytes[640..start], x86.NOP_OPCODE);
    const rdx_rva: i32 = 0x1000 + @as(i32, @intCast(start - 640));
    const rcx_rva: i32 = rdx_rva + 22;
    var rcx_disp: [4]u8 = undefined;
    var rdx_disp: [4]u8 = undefined;
    std.mem.writeInt(i32, &rdx_disp, 0x2000 - (rdx_rva + 7), .little);
    std.mem.writeInt(i32, &rcx_disp, 0x200c - (rcx_rva + 7), .little);
    const sequence =
        "\x48\x8d\x15" ++ rdx_disp ++ // lea rdx, [rip+...] -> "Hello"
        "\xb9\x04\x00\x00\x00" ++ // mov ecx, 4 ("Else")
        "\x41\xb8\x05\x00\x00\x00" ++ // mov r8d, 5 ("Hello")
        "\x44\x0f\x45\xc1" ++ // cmovne r8d, ecx
        "\x48\x8d\x0d" ++ rcx_disp ++ // lea rcx, [rip+...] -> "Else"
        "\x48\x0f\x45\xd1"; // cmovne rdx, rcx
    @memcpy(bytes[start..691], sequence);

    const csv = "Hello,A longer greeting\nElse,A different answer";
    const result = try patch_executable.patchWithRelocation(allocator, &bytes, csv);
    defer if (result.expanded_image) |image| allocator.free(image);
    try std.testing.expectEqual(@as(usize, 2), result.stats.relocated);
}

test "pe_cmov_length: translates sete and lea r8 with CMOVcc pointer selection" {
    const fixture = @import("pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    const allocator = std.testing.allocator;
    var bytes: [768]u8 = undefined;
    try fixture.buildCmovLengthCall(&bytes, pe.STRING_APPEND_PREFIX);
    // Replace 640..691 with NOPs + 26-byte `sete r14b; lea r8, [r14+4]; lea rax; lea rdx; cmovne rdx, rax`.
    const start: usize = 691 - 26;
    @memset(bytes[640..start], x86.NOP_OPCODE);
    const rax_rva: i32 = 0x1000 + @as(i32, @intCast(start - 640)) + 8;
    const rdx_rva: i32 = rax_rva + 7;
    var rax_disp: [4]u8 = undefined;
    var rdx_disp: [4]u8 = undefined;
    std.mem.writeInt(i32, &rax_disp, 0x200c - (rax_rva + 7), .little);
    std.mem.writeInt(i32, &rdx_disp, 0x2000 - (rdx_rva + 7), .little);
    const sequence =
        "\x41\x0f\x94\xc6" ++ // sete r14b
        "\x4d\x8d\x46\x04" ++ // lea r8, [r14+4]
        "\x48\x8d\x05" ++ rax_disp ++ // lea rax, [rip+...] -> "Else" (4)
        "\x48\x8d\x15" ++ rdx_disp ++ // lea rdx, [rip+...] -> "Hello" (5)
        "\x48\x0f\x45\xd0"; // cmovne rdx, rax
    @memcpy(bytes[start..691], sequence);

    const csv = "Hello,A longer greeting\nElse,A different answer";
    const result = try patch_executable.patchWithRelocation(allocator, &bytes, csv);
    defer if (result.expanded_image) |image| allocator.free(image);
    try std.testing.expectEqual(@as(usize, 2), result.stats.relocated);
}

test "pe_cmov_length: recognizes decoupled pre_cmov eax length with r9 pointer" {
    const fixture = @import("pe_fixture.zig");
    var bytes: [768]u8 = undefined;
    try fixture.buildCmovLengthCall(&bytes, pe.STRING_APPEND_PREFIX);

    @memset(bytes[640..691], x86.NOP_OPCODE);
    const seq =
        "\xb8\x07\x00\x00\x00" ++ // mov eax, 7 (5)
        "\x41\xb8\x05\x00\x00\x00" ++ // mov r8d, 5 (6)
        "\x44\x0f\x44\xc0" ++ // cmove r8d, eax (4)
        encoder.leaRipPrefix(.r9) ++ "\x00\x00\x00\x00" ++ // lea r9, [rip+0] (7)
        encoder.leaRipPrefix(.rdx) ++ "\x00\x00\x00\x00" ++ // lea rdx, [rip+0] (7)
        "\x49\x0f\x44\xd1"; // cmove rdx, r9 (4)
    const start: usize = 691 - seq.len;
    @memcpy(bytes[start..691], seq);
    const r9_rva: i64 = @intCast(0x1000 + start - 640 + 15);
    const rdx_rva: i64 = @intCast(0x1000 + start - 640 + 22);
    std.mem.writeInt(i32, bytes[start + 15 + 3 ..][0..4], @intCast(0x2000 - (r9_rva + 7)), .little);
    std.mem.writeInt(i32, bytes[start + 22 + 3 ..][0..4], @intCast(0x2020 - (rdx_rva + 7)), .little);

    const ref: padding.Reference = .{
        .kind = .rip_relative,
        .source = @intCast(rdx_rva),
        .file_offset = start + 22,
        .target = 0x2020,
        .instruction_length = 7,
        .code_remaining = bytes.len - (start + 22),
    };
    const candidate = (try recognize(&bytes, ref, 5)).?;
    try std.testing.expectEqual(@as(u32, 7), candidate.alternate_length);
    try std.testing.expectEqual(x86.MOV_EAX_IMM32_OPCODE, candidate.alt_len_opcode);

    // An independent read of eax before the call (`mov [rbp+0x40], eax`) must be rejected.
    @memcpy(bytes[691..694], "\x89\x45\x40"); // mov [rbp+0x40], eax (replaces 3-byte mov rcx, r14, preserving call)
    try std.testing.expect((try recognize(&bytes, ref, 5)) == null);
}
