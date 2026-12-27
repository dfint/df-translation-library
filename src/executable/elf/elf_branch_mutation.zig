//! Recognizes GCC append shapes with inline and _M_mutate paths.

const std = @import("std");
const x86 = @import("../x86/x86_constants.zig");
const decoder = @import("../x86/x86_decoder.zig");
const encoder = @import("../x86/x86_encoder.zig");
const registers = @import("../x86/x86_registers.zig");
const elf = @import("elf.zig");
const Gpr = registers.Gpr;
const Dictionary = @import("../../dictionary/Dictionary.zig");
const assembled = @import("../common/assembled_strings.zig");
const branch_index = @import("../common/branch_index.zig");
const executable_layout = @import("../common/executable_layout.zig");
const padding = @import("../common/padding_patch.zig");
const intersections = @import("../common/trace_intersections.zig");
const copied = @import("elf_allocated_copy.zig");
const function_cfg = @import("elf_function_cfg.zig");

const MUTATE_ARGUMENT_SETUP =
    x86.XOR_EDX_EDX ++ // xor edx, edx
    "\x48\x89\xde" ++ // mov rsi, rbx
    encoder.movRegToRm(.rdi, .rbp); // mov rdi, rbp
const SLOW_SIZE = encoder.movImm32Prefix(.r8).len + 4 + MUTATE_ARGUMENT_SETUP.len;
const CALL_SIZE = 5;
const JUMP_SIZE = 5;
const BYTE_STORE_SIZE = encoder.movByteImmediateSize(.rax, i8);
const CHECK_HEAD =
    "\x48\x8b\x45\x00" ++ // mov rax, QWORD PTR [rbp+0x0]
    "\x48\x8d\x55\x10" ++ // lea rdx, [rbp+0x10]
    "\x4c\x8d\x63"; // lea r12, [rbx + disp8] (operand follows)
const CHECK_SSO =
    "\x48\x39\xd0" ++ // cmp rax, rdx
    x86.JE_REL32_PREFIX; // je rel32
const CHECK_CAPACITY =
    "\x48\x8b\x55\x10" ++ // mov rdx, QWORD PTR [rbp+0x10]
    "\x49\x39\xd4"; // cmp r12, rdx
const CMP_OFFSET = CHECK_HEAD.len + 1 + CHECK_SSO.len + 4 + 4;
const BRANCH_OFFSET = CMP_OFFSET + 3;
const FINALIZE =
    "\x48\x8b\x45\x00" ++ // mov rax, QWORD PTR [rbp+0x0]
    "\x4c\x89\x65\x08" ++ // mov QWORD PTR [rbp+0x8], r12
    x86.MOV_BYTE_RAX_RBX_DISP8_IMM8_PREFIX; // mov BYTE PTR [rax + rbx + disp8], imm8 (operand follows)
const ENCODING_WINDOW = 128;
// The fast path may discard writes to these volatile registers. RAX is kept separately.
const FAST_COPY_SCRATCH_MASK = Gpr.maskOf(&.{ .rcx, .rdx, .rsi, .rdi, .r8, .r9, .r10, .r11 });
// R10 and R11 are caller-saved scratch registers never used as SysV integer arguments at CALL.
const DEAD_GPRS_AT_CALL = Gpr.maskOf(&.{ .r10, .r11 });

const RBX_SLOW_SETUP =
    x86.XOR_EDX_EDX ++ // xor edx, edx
    encoder.movRegToRm(.rdi, .rbx) ++ // mov rdi, rbx
    "\x48\x89\x74\x24\x08"; // mov QWORD PTR [rsp+0x8], rsi
const RBX_RESTORE_POSITION = "\x48\x8b\x74\x24\x08";
const RBX_CHECK_HEAD =
    "\x48\x8b\x03" ++ // mov rax, QWORD PTR [rbx]
    "\x48\x8d\x53\x10" ++ // lea rdx, [rbx+0x10]
    "\x48\x8d\x6e"; // lea rbp, [rsi + disp8] (operand follows)
const RBX_CHECK_CAPACITY =
    "\x48\x8b\x53\x10" ++ // mov rdx, QWORD PTR [rbx+0x10]
    "\x48\x39\xd5"; // cmp rbp, rdx
const RBX_FINALIZE =
    "\x48\x8b\x03" ++ // mov rax, QWORD PTR [rbx]
    "\x48\x89\x6b\x08" ++ // mov QWORD PTR [rbx+0x8], rbp
    "\xc6\x44\x30"; // mov BYTE PTR [rax + rsi + disp8], imm8 (operand follows)

const RBP_CACHED_CHECK_HEAD =
    "\x48\x8b\x45\x00" ++ // mov rax, QWORD PTR [rbp+0x0]
    "\x4c\x8d\x63"; // lea r12, [rbx + disp8] (operand follows)
const RBP_CACHED_CHECK_SSO =
    "\x49\x39\xc6" ++ // cmp r14, rax
    x86.JE_REL32_PREFIX; // je rel32
const RBP_CACHED_LIMIT =
    "\x48\xb8\xff\xff\xff\xff\xff\xff\xff\x7f" ++ // movabs rax, 0x7fffffffffffffff
    "\x48\x8b\x5d\x08" ++ // mov rbx, QWORD PTR [rbp+0x8]
    "\x48\x29\xd8" ++ // sub rax, rbx
    "\x48\x83\xf8"; // cmp rax, imm8 (operand follows)

const RSI_INDEXED_SLOW_SETUP =
    x86.XOR_EDX_EDX ++ // xor edx, edx
    encoder.movRegToRm(.rsi, .rbp) ++ // mov rsi, rbp
    encoder.movRegToRm(.rdi, .rbx); // mov rdi, rbx
const RSI_INDEXED_HEAD =
    "\x48\x8b\x06" ++ // mov rax, [rsi]
    "\x48\x8d\x56\x10" ++ // lea rdx, [rsi+0x10]
    "\x4c\x8d\x65"; // lea r12, [rbp+disp8]
const RSI_INDEXED_LIMIT =
    "\x48\xb8\xff\xff\xff\xff\xff\xff\xff\x7f" ++ // movabs rax, 0x7fffffffffffffff
    "\x48\x8b\x6e\x08" ++ // mov rbp, [rsi+8]
    "\x48\x29\xe8" ++ // sub rax, rbp
    "\x48\x83\xf8"; // cmp rax, imm8
const RSI_INDEXED_CAPACITY =
    "\x48\x8b\x56\x10" ++ // mov rdx, [rsi+0x10]
    "\x49\x39\xd4"; // cmp r12, rdx
const RSI_INDEXED_FINALIZE =
    "\x48\x8b\x03" ++ // mov rax, [rbx]
    "\x4c\x89\x63\x08" ++ // mov [rbx+8], r12
    "\xc6\x44\x28"; // mov byte ptr [rax+rbp+disp8], imm8

const INDEXED_FINAL_SIZE = RSI_INDEXED_FINALIZE.len + 2;

const GuardShape = enum {
    legacy,
    rbx,
    rbp_cached,
    rsi_indexed,

    /// Returns the opcode prefix before the new-length operand.
    fn head(self: GuardShape) []const u8 {
        return switch (self) {
            .legacy => CHECK_HEAD,
            .rbx => RBX_CHECK_HEAD,
            .rbp_cached => RBP_CACHED_CHECK_HEAD,
            .rsi_indexed => RSI_INDEXED_HEAD,
        };
    }

    /// Returns the compare and branch that select inline capacity.
    fn ssoCheck(self: GuardShape) []const u8 {
        return if (self == .rbp_cached) RBP_CACHED_CHECK_SSO else CHECK_SSO;
    }

    /// Returns the limit check before the capacity calculation, when present.
    fn limit(self: GuardShape) []const u8 {
        return switch (self) {
            .legacy => "",
            .rbx => x86.CMP_RCX_IMM8_PREFIX,
            .rbp_cached => RBP_CACHED_LIMIT,
            .rsi_indexed => RSI_INDEXED_LIMIT,
        };
    }

    /// Returns the final pointer, size, and terminator store prefixes.
    fn finalize(self: GuardShape) []const u8 {
        return switch (self) {
            .rbx => RBX_FINALIZE,
            .rsi_indexed => RSI_INDEXED_FINALIZE,
            else => FINALIZE,
        };
    }

    /// Returns the size of the original overflow guard.
    fn limitSize(self: GuardShape) usize {
        const prefix = self.limit();
        if (prefix.len == 0) return 0;
        return prefix.len + 1 + x86.JBE_REL32_PREFIX.len + @sizeOf(i32);
    }
};

const FRAME_SLOW_ARGUMENTS =
    x86.XOR_EDX_EDX ++ // xor edx, edx
    "\x48\x89\xde"; // mov rsi, rbx
const FRAME_SLOW_LENGTH_LOAD = x86.LEA_R13_RBP_DISP8_PREFIX.len + 1;
const FRAME_SLOW_PREFIX = FRAME_SLOW_LENGTH_LOAD + encoder.movImm32Prefix(.r8).len + 4 +
    FRAME_SLOW_ARGUMENTS.len;

const FRAME_MAX_LENGTH =
    "\x48\xb8\xff\xff\xff\xff\xff\xff\xff\x7f" ++ // movabs rax, 0x7fffffffffffffff
    "\x48\x8b\x5d"; // mov rbx, QWORD PTR [rbp + disp8] (operand follows)
const FRAME_MAX_COMPARE =
    "\x48\x29\xd8" ++ // sub rax, rbx
    "\x48\x83\xf8"; // cmp rax, imm8 (operand follows)
const FRAME_DEFAULT_CAPACITY = "\xb8\x0f\x00\x00\x00";
const FRAME_COMPARE_CAPACITY =
    "\x49\x89\xfc" ++ // mov r12, rdi
    "\x48\x39\xc7"; // cmp rdi, rax
const FRAME_FINAL_LENGTH_OFFSET = x86.MOV_RAX_RBP_DISP8_PREFIX.len + 1;
const FRAME_FINAL_NUL_OFFSET = FRAME_FINAL_LENGTH_OFFSET + x86.MOV_RBP_DISP8_R12_PREFIX.len + 1;
const FRAME_FINAL_SIZE = FRAME_FINAL_NUL_OFFSET + x86.MOV_BYTE_RAX_RBX_DISP8_IMM8_PREFIX.len + 2;
const FRAME_MAX_OPERAND = FRAME_MAX_LENGTH.len + 1 + FRAME_MAX_COMPARE.len;
const FRAME_POINTER_OFFSET = FRAME_MAX_OPERAND + 1 + x86.JBE_REL32_PREFIX.len + 4;
const FRAME_LENGTH_OFFSET = FRAME_POINTER_OFFSET + x86.MOV_RDX_RBP_DISP8_PREFIX.len + 1 + FRAME_DEFAULT_CAPACITY.len +
    x86.CMP_RDX_RBP_DISP32_PREFIX.len + 4;
const FRAME_CAPACITY_OFFSET = FRAME_LENGTH_OFFSET + x86.LEA_RDI_RBX_DISP8_PREFIX.len + 1;
const FRAME_CAPACITY_COMPARE_OFFSET = FRAME_CAPACITY_OFFSET + x86.CMOVNE_RAX_RBP_DISP8_PREFIX.len + 1;
const FRAME_BRANCH_OFFSET = FRAME_CAPACITY_COMPARE_OFFSET + FRAME_COMPARE_CAPACITY.len;

const FrameEdits = struct {
    argument_file_offset: usize,
};

const STACK_MIRROR_SLOW_LENGTH = x86.LEA_R12_RSP_DISP32_PREFIX.len + @sizeOf(i32);
const STACK_MIRROR_SLOW_ARGS =
    x86.XOR_EDX_EDX ++ // xor edx, edx
    encoder.movRegToRm(.rsi, .r13) ++ // mov rsi, r13
    encoder.leaRipPrefix(.rcx); // lea rcx, [rip+disp32]
const STACK_MIRROR_SLOW_COUNT = STACK_MIRROR_SLOW_LENGTH + encoder.movImm32Prefix(.r8).len;
const STACK_MIRROR_SLOW_ARGUMENTS = STACK_MIRROR_SLOW_COUNT + @sizeOf(u32);
const STACK_MIRROR_SLOW_PREFIX = STACK_MIRROR_SLOW_ARGUMENTS + STACK_MIRROR_SLOW_ARGS.len - encoder.leaRipPrefix(.rcx).len;

const STACK_MIRROR_POINTER_SIZE = x86.MOV_RAX_RSP_DISP32_PREFIX.len + @sizeOf(i32);
const STACK_MIRROR_VECTOR_LOAD_SIZE = x86.MOVDQA_XMM0_RIP_PREFIX.len + @sizeOf(i32);
const WIDE_BYTE_STORE_SIZE = encoder.movByteImmediateSize(.rax, i32);

const MirrorGuard = struct {
    pointer: []const u8,
    capacity: []const u8,
    length_bytes: usize,
    compare: []const u8,
    branch: []const u8,
    destination: registers.Gpr,

    /// Returns the number of bytes before the conditional branch.
    fn prefixSize(self: MirrorGuard) usize {
        return self.pointer.len + 4 + self.capacity.len + self.length_bytes + self.compare.len + 4 + self.branch.len;
    }
};

const mirror_lea_disp8 = encoder.leaBasePrefix(.r15, .r13, i8);
const mirror_lea_disp32 = encoder.leaBasePrefix(.r15, .r13, i32);

const rax_mirror_guard: MirrorGuard = .{
    .pointer = x86.MOV_RAX_RSP_DISP32_PREFIX,
    .capacity = "\xba\x0f\x00\x00\x00" ++ // mov edx, 15
        mirror_lea_disp8[0..mirror_lea_disp8.len], // lea r15, [r13+disp8]
    .length_bytes = 1,
    .compare = "\x48\x39\xe8" ++ // cmp rax, rbp
        x86.CMOVNE_RDX_RSP_DISP32_PREFIX, // cmovne rdx, [rsp+disp32]
    .branch = "\x49\x39\xd7", // cmp r15, rdx
    .destination = .rax,
};
const wide_mirror_guard: MirrorGuard = .{
    .pointer = rax_mirror_guard.pointer,
    .capacity = "\xba\x0f\x00\x00\x00" ++ // mov edx, 15
        mirror_lea_disp32[0..mirror_lea_disp32.len], // lea r15, [r13+disp32]
    .length_bytes = 4,
    .compare = rax_mirror_guard.compare,
    .branch = rax_mirror_guard.branch,
    .destination = .rax,
};
const scalar_mirror_guard: MirrorGuard = .{
    .pointer = x86.MOV_RDX_RSP_DISP32_PREFIX,
    .capacity = "\xb8\x0f\x00\x00\x00" ++ // mov eax, 15
        mirror_lea_disp8[0..mirror_lea_disp8.len], // lea r15, [r13+disp8]
    .length_bytes = 1,
    .compare = "\x48\x39\xea" ++ // cmp rdx, rbp
        x86.CMOVNE_RAX_RSP_DISP32_PREFIX, // cmovne rax, [rsp+disp32]
    .branch = "\x49\x39\xc7", // cmp r15, rax
    .destination = .rdx,
};

const StackMirror = struct {
    width: usize,
    load_target: ?u64,
    span: usize,
    destination: registers.Gpr = .rax,

    /// Counts the bytes needed by the fixed-width overwrite.
    fn overwriteSize(self: StackMirror) usize {
        const short = @min(self.width, 128);
        return short * BYTE_STORE_SIZE + (self.width - short) * WIDE_BYTE_STORE_SIZE;
    }
};

const GeneralMutation = struct {
    argument_file_offset: usize,
    new_len_disp_file_offset: usize,
    rejoin_nul_disp_file_offset: usize,
    rejoin_file_offset: usize = 0,
    fast_copy_len: u8 = 0,
    private_rejoin_len: u8 = 0,
    limit_imm_file_offset: ?usize = null,
    rejoin_end: u64,
    followed_jump_src: u64 = 0,
    followed_jump_dst: u64 = 0,
    sso_return: u64 = 0,
    sso_je_addr: u64 = 0,
    sso_block: u64 = 0,
    sso_block_end: u64 = 0,
    addr_base: ?Gpr = null,
    addr_index: ?Gpr = null,
    preserve_registers: bool = false,

    fn stubSetupLen(self: GeneralMutation) usize {
        const base = self.addr_base orelse return 0;
        if (self.addr_index) |index| {
            return leaRaxLen(base, index);
        }
        return if (base == .rax) 0 else 3;
    }

    fn writeStubSetup(self: GeneralMutation, out: []u8) usize {
        const base = self.addr_base orelse return 0;
        if (self.addr_index) |index| {
            return writeLeaRax(out, base, index);
        }
        if (base == .rax) return 0;
        const enc = base.encoding();
        out[0] = 0x48 | if (enc >= 8) @as(u8, 0x04) else 0;
        out[1] = 0x89;
        out[2] = 0xc0 | ((enc & 7) << 3);
        return 3;
    }
};

fn leaRaxLen(base: Gpr, index: Gpr) usize {
    const effective_base = if ((base.encoding() & 7) == 5 or index == .rsp) index else base;
    return if ((effective_base.encoding() & 7) == 5) 5 else 4;
}

fn writeLeaRax(out: []u8, base: Gpr, index: Gpr) usize {
    var b = base;
    var idx = index;
    if (idx == .rsp or ((b.encoding() & 7) == 5 and (idx.encoding() & 7) != 5)) {
        b = index;
        idx = base;
    }
    const b_enc = b.encoding();
    const i_enc = idx.encoding();
    const disp0 = (b_enc & 7) == 5;
    out[0] = 0x48 | (if (b_enc >= 8) @as(u8, 0x01) else 0) | (if (i_enc >= 8) @as(u8, 0x02) else 0);
    out[1] = 0x8d;
    out[2] = if (disp0) 0x44 else 0x04;
    out[3] = ((i_enc & 7) << 3) | (b_enc & 7);
    if (disp0) {
        out[4] = 0x00;
        return 5;
    }
    return 4;
}

fn gprFromSlot(slot: u8) ?Gpr {
    if (slot < 1 or slot > 16) return null;
    return @fromBackingInt(@intCast(slot - 1));
}

/// Recognized ELF branch-mutation candidate with fast/slow paths and frame edits.
pub const Candidate = struct {
    ref: padding.Reference,
    slow: u64,
    slow_end: u64,
    guard: u64,
    guard_file_offset: usize,
    branch: u64,
    sso_exit: u64,
    slow_exit: u64,
    fast_copy: u64,
    rejoin: u64,
    blocked: bool = false,
    frame: ?FrameEdits = null,
    mirror: ?StackMirror = null,
    general: ?GeneralMutation = null,
    shape: GuardShape = .legacy,

    /// Returns the half-open `[start, end)` target range checked by `blocksBranch`.
    pub fn branchTargetRange(self: Candidate) struct { start: u64, end: u64 } {
        if (self.general) |general| {
            var start = @min(self.guard, self.slow);
            var end = @max(general.rejoin_end, self.slow_end);
            if (general.sso_block != 0) {
                start = @min(start, general.sso_block);
                end = @max(end, general.sso_block_end);
            }
            return .{
                .start = start,
                .end = end,
            };
        }
        if (self.mirror != null) {
            return .{ .start = @min(self.guard + 1, self.slow), .end = @max(self.rejoin, self.slow_end) };
        }
        if (self.frame != null) {
            return .{
                .start = @min(self.guard + 1, self.slow),
                .end = @max(self.rejoin + FRAME_FINAL_SIZE, self.slow_end),
            };
        }
        const final = self.shape.finalize();
        const guard_start = self.guard - self.shape.limitSize();
        const sso_entry = self.sso_exit - LOAD_SSO_CAPACITY.len;
        const protected_end = self.rejoin + if (self.shape == .rsi_indexed) @as(usize, 0) else final.len + 2;
        return .{
            .start = @min(@min(sso_entry, guard_start + 1), self.slow),
            .end = @max(@max(self.sso_exit + 1, protected_end), self.slow_end),
        };
    }

    /// Rejects entries that would skip the length calculation or enter a replaced path.
    pub fn blocksBranch(self: Candidate, source: u64, target: u64) bool {
        if (self.general) |general| {
            if (target > self.guard and target < general.rejoin_end) {
                if (target == self.rejoin and source == self.slow_exit) return false;
                if (general.sso_return != 0 and target == general.sso_return and source >= general.sso_block and source < general.sso_block_end) return false;
                if (general.followed_jump_src != 0 and source == general.followed_jump_src and target == general.followed_jump_dst) return false;
                return true;
            }
            if (target >= self.slow and target < self.slow_end)
                return target != self.slow or source != self.branch;
            if (general.sso_block != 0 and target >= general.sso_block and target < general.sso_block_end)
                return target != general.sso_block or source != general.sso_je_addr;
            return false;
        }
        if (self.mirror != null) {
            if (target > self.guard and target < self.rejoin) return true;
            if (target >= self.slow and target < self.slow_end)
                return target != self.slow or source != self.branch;
            return false;
        }
        if (self.frame != null) {
            if (target > self.guard and target < self.rejoin + FRAME_FINAL_SIZE)
                return target != self.rejoin or source != self.slow_exit;
            if (target >= self.slow and target < self.slow_end)
                return target != self.slow or source != self.branch;
            return false;
        }
        const head = self.shape.head();
        const final = self.shape.finalize();
        const guard_start = self.guard - self.shape.limitSize();
        const compare_offset = head.len + 1 + self.shape.ssoCheck().len + 4 + 4;
        const sso_entry = self.sso_exit - LOAD_SSO_CAPACITY.len;
        if (target >= sso_entry and target <= self.sso_exit)
            return target != sso_entry or source != self.guard + head.len + 1 + 3;
        const protected_end = self.rejoin + if (self.shape == .rsi_indexed) @as(usize, 0) else final.len + 2;
        if (target > guard_start and target < protected_end)
            return !(target == self.guard + compare_offset and source == self.sso_exit) and !(target == self.rejoin and source == self.slow_exit);
        if (target >= self.slow and target < self.slow_end)
            return target != self.slow or source != self.branch;
        return false;
    }

    /// Returns the original copy width when both paths must keep their existing length.
    pub fn payloadWidth(self: Candidate, length: usize) usize {
        return if (self.mirror) |mirror| mirror.width else length;
    }

    /// Returns the size of the fast-path copy including optional register setup.
    pub fn stubSize(self: Candidate, length: usize) usize {
        if (self.general) |general| {
            const body_size = if (general.preserve_registers)
                copied.PRESERVED_COPY_SIZE
            else
                copied.copyStubSize(length);
            const private_size: usize = if (general.private_rejoin_len > 0)
                @as(usize, general.private_rejoin_len) + JUMP_SIZE
            else
                0;
            return body_size + general.stubSetupLen() + private_size;
        }
        if (self.mirror) |mirror| return mirror.span + mirror.overwriteSize() + JUMP_SIZE;
        const body_size = if (self.shape == .rsi_indexed)
            length * BYTE_STORE_SIZE + INDEXED_FINAL_SIZE + JUMP_SIZE
        else
            copied.copyStubSize(length);
        return body_size + self.stubSetup().len;
    }

    /// Computes the destination in RAX for fast paths that carry it in other operands.
    fn stubSetup(self: Candidate) []const u8 {
        if (self.frame != null) return encoder.movRegToRm(.rax, .rdx);
        return if (self.shape == .rsi_indexed) x86.LEA_RAX_RAX_RBP else "";
    }
};

/// Verifies the unchanged stack capacity check for a fixed-width append.
fn stackMirrorGuard(code: []const u8, slot: i32, width: usize, shape: MirrorGuard) bool {
    if (code.len < shape.prefixSize() or !std.mem.startsWith(u8, code, shape.pointer) or std.mem.readInt(i32, code[shape.pointer.len..][0..4], .little) != slot or !std.mem.startsWith(u8, code[shape.pointer.len + 4 ..], shape.capacity)) return false;
    const width_offset = shape.pointer.len + 4 + shape.capacity.len;
    const encoded_width = if (shape.length_bytes == 1)
        @as(i32, @as(i8, @bitCast(code[width_offset])))
    else
        std.mem.readInt(i32, code[width_offset..][0..4], .little);
    const compare_offset = width_offset + shape.length_bytes;
    const capacity_slot = compare_offset + shape.compare.len;
    return encoded_width == width and std.mem.startsWith(u8, code[compare_offset..], shape.compare) and std.mem.readInt(i32, code[capacity_slot..][0..4], .little) == @as(i64, slot) + 16 and std.mem.startsWith(u8, code[capacity_slot + 4 ..], shape.branch);
}

const MirrorHook = struct { offset: usize, load_target: ?u64 };

/// Finds a trailing SIMD load and store after checking the original bounded copy.
fn stackMirrorHook(code: []const u8, address: u64, width: usize, destination: registers.Gpr) ?MirrorHook {
    var cursor: usize = 0;
    var destination_ready = false;
    var trailing_load: ?usize = null;
    var last: usize = 0;
    const add = if (destination == .rax) encoder.addReg(.rax, .r13) else encoder.addReg(.rdx, .r13);
    while (cursor < code.len) {
        const instruction = decoder.decode(code[cursor..], address + cursor) catch return null;
        const effects = instruction.effects;
        if (instruction.flow != .next or effects.registers_written & Gpr.rsp.mask() != 0) return null;
        if (effects.registers_written & destination.mask() != 0) {
            if (destination_ready or !std.mem.eql(u8, code[cursor..][0..instruction.length], add))
                return null;
            destination_ready = true;
        }
        if (effects.writes_memory and (!destination_ready or effects.memory_base != destination.slot() or effects.displacement < 0 or effects.displacement + effects.memory_width > width)) return null;
        if (instruction.rip_relative_address != null) {
            if (destination == .rdx) return null;
            trailing_load = if (std.mem.startsWith(u8, code[cursor..], x86.MOVDQA_XMM0_RIP_PREFIX))
                cursor
            else
                null;
        }
        last = cursor;
        cursor += instruction.length;
    }
    if (destination == .rdx) {
        if (!destination_ready or code.len < JUMP_SIZE) return null;
        return .{ .offset = 0, .load_target = null };
    }
    const load_offset = trailing_load orelse return null;
    if (!destination_ready or last <= load_offset) return null;
    const load = decoder.decode(code[load_offset..], address + load_offset) catch return null;
    const store = decoder.decode(code[last..], address + last) catch return null;
    if (load.length != STACK_MIRROR_VECTOR_LOAD_SIZE or store.vector.store_register != registers.Xmm.xmm0.slot()) return null;
    return .{ .offset = load_offset, .load_target = load.rip_relative_address orelse return null };
}

/// Allows other traces through the replayed instructions if they agree on each instruction boundary.
fn stackMirrorHasOverlappingInstructions(
    code: []const u8,
    address: u64,
    index: *const intersections.Index,
    owner: u64,
) bool {
    var cursor: usize = 0;
    while (cursor < code.len) {
        const source = address + cursor;
        const instruction = decoder.decode(code[cursor..], source) catch return true;
        if (index.touchesOtherOwnerWithDifferentBounds(source, instruction.length, owner)) return true;
        cursor += instruction.length;
    }
    return false;
}

/// Finds matching copies into a stack string while leaving its capacity, length and shared tail intact.
pub fn findStackMirror(
    allocator: std.mem.Allocator,
    executable: []const u8,
    strings: executable_layout.Section,
    ref: padding.Reference,
    original: []const u8,
    dictionary: *const Dictionary,
    index: *const intersections.Index,
    branches: []const branch_index.DirectBranch,
) !?Candidate {
    const width = original.len;
    if (width == 0 or width > 255 or ref.kind != .rip_relative or ref.instruction_length != x86.RIP_LEA_SIZE or ref.source < STACK_MIRROR_SLOW_PREFIX or ref.file_offset < STACK_MIRROR_SLOW_PREFIX) return null;
    const slow = ref.source - STACK_MIRROR_SLOW_PREFIX;
    const body = (try elf.codeAt(executable, slow)) orelse return null;
    const call = STACK_MIRROR_SLOW_PREFIX + x86.RIP_LEA_SIZE + encoder.movRegToRm(.rdi, .r12).len;
    const exit = call + CALL_SIZE;
    if (body.len < exit + JUMP_SIZE or body.ptr != executable[ref.file_offset - STACK_MIRROR_SLOW_PREFIX ..].ptr or !std.mem.startsWith(u8, body, x86.LEA_R12_RSP_DISP32_PREFIX) or !std.mem.startsWith(u8, body[STACK_MIRROR_SLOW_LENGTH..], encoder.movImm32Prefix(.r8)) or std.mem.readInt(u32, body[STACK_MIRROR_SLOW_COUNT..][0..4], .little) != width or !std.mem.startsWith(u8, body[STACK_MIRROR_SLOW_ARGUMENTS..], STACK_MIRROR_SLOW_ARGS) or !std.mem.startsWith(u8, body[call - encoder.movRegToRm(.rdi, .r12).len ..], encoder.movRegToRm(.rdi, .r12))) return null;
    const slot = std.mem.readInt(i32, body[x86.LEA_R12_RSP_DISP32_PREFIX.len..][0..4], .little);
    if (slot < 0) return null;
    const invoke = decoder.decode(body[call..], slow + call) catch return null;
    if (invoke.flow != .call or invoke.length != CALL_SIZE) return null;
    const invoke_target = invoke.branch_target orelse return null;
    const consumer = (try elf.codeAt(executable, invoke_target)) orelse return null;
    if (!elf.isMutatePrologue(consumer, invoke_target)) return null;
    const jump = decoder.decode(body[exit..], slow + exit) catch return null;
    if (jump.flow != .jump or jump.length != JUMP_SIZE) return null;
    const rejoin = jump.branch_target orelse return null;
    if (rejoin >= slow) return null;
    const final = (try elf.codeAt(executable, rejoin)) orelse return null;
    if (final.len < 2 * STACK_MIRROR_POINTER_SIZE or !std.mem.startsWith(u8, final, x86.MOV_RAX_RSP_DISP32_PREFIX) or std.mem.readInt(i32, final[x86.MOV_RAX_RSP_DISP32_PREFIX.len..][0..4], .little) != slot or !std.mem.startsWith(u8, final[STACK_MIRROR_POINTER_SIZE..], x86.MOV_RSP_DISP32_R15_PREFIX) or std.mem.readInt(i32, final[STACK_MIRROR_POINTER_SIZE +
        x86.MOV_RSP_DISP32_R15_PREFIX.len ..][0..4], .little) != @as(i64, slot) + 8) return null;

    const branch_size = x86.JA_REL32_PREFIX.len + @sizeOf(i32);
    const shape = if (width < copied.PAYLOAD_SIZE)
        scalar_mirror_guard
    else if (width > 127)
        wide_mirror_guard
    else
        rax_mirror_guard;
    const guard_prefix = shape.prefixSize();
    for (branches) |edge| {
        if (edge.target < slow) continue;
        if (edge.target > slow) break;
        if (edge.source < guard_prefix or edge.source + branch_size >= rejoin or rejoin - edge.source > 256) continue;
        const guard = edge.source - guard_prefix;
        const code = (try elf.codeAt(executable, guard)) orelse continue;
        if (code.len < rejoin - guard or !stackMirrorGuard(code, slot, width, shape) or !std.mem.startsWith(u8, code[guard_prefix..], x86.JA_REL32_PREFIX)) continue;
        const start = guard_prefix + branch_size;
        const fast = code[start..@intCast(rejoin - guard)];
        const fast_address = guard + start;
        const hook = stackMirrorHook(fast, fast_address, width, shape.destination) orelse continue;
        if (stackMirrorHasOverlappingInstructions(
            fast[hook.offset..],
            fast_address + hook.offset,
            index,
            ref.target,
        )) continue;

        var matches: std.ArrayList(assembled.Match) = .empty;
        defer matches.deinit(allocator);
        try assembled.scanCodeWithBackfill(
            allocator,
            fast,
            fast_address,
            executable[strings.offset..][0..strings.size],
            strings.address,
            dictionary,
            &matches,
            shape.destination.slot(),
        );
        for (matches.items) |match| {
            if (match.base_register_slot != shape.destination.slot() or match.displacement != 0 or !std.mem.eql(u8, match.text, original)) continue;
            return .{
                .ref = ref,
                .slow = slow,
                .slow_end = slow + exit + JUMP_SIZE,
                .guard = guard,
                .guard_file_offset = @intFromPtr(code.ptr) - @intFromPtr(executable.ptr),
                .branch = edge.source,
                .sso_exit = 0,
                .slow_exit = slow + exit,
                .fast_copy = fast_address + hook.offset,
                .rejoin = rejoin,
                .mirror = .{
                    .width = width,
                    .load_target = hook.load_target,
                    .span = fast.len - hook.offset,
                    .destination = shape.destination,
                },
            };
        }
    }
    return null;
}

/// Matches an append procedure and verifies both copy paths.
pub const RejectionReason = enum {
    invalid_bounds,
    window_unavailable,
    ja_not_found,
    rejoin_mismatch,
    guard_not_found,
    capacity_check_not_found,
    fast_copy_not_linear,
    fast_copy_too_short,
    fast_copy_no_address,
    fast_copy_invalid,
    fast_copy_text_mismatch,
    interior_entry,
    touches_other_owner,
    live_scratch_register,
};

/// Searches for an ELF branch-mutation candidate at `ref` using the supplied dictionary and intersections.
pub fn find(
    allocator: std.mem.Allocator,
    executable: []const u8,
    strings: executable_layout.Section,
    ref: padding.Reference,
    original: []const u8,
    translation: []const u8,
    dictionary: *const Dictionary,
    index: *const intersections.Index,
    unique: bool,
    branches: []const branch_index.DirectBranch,
) !?Candidate {
    return findDiagnosed(
        allocator,
        executable,
        strings,
        ref,
        original,
        translation,
        dictionary,
        index,
        unique,
        branches,
        null,
    );
}

/// Caches `_M_mutate` prologue recognition results and function CFGs for an ELF64 image.
pub const MutatePrologueCache = struct {
    prologues: std.AutoHashMapUnmanaged(u64, bool) = .empty,
    cfg: function_cfg.CfgCache = .empty,
    external_cfg: ?*function_cfg.CfgCache = null,

    pub const empty: MutatePrologueCache = .{};

    /// Returns the active CFG cache (external if provided, otherwise the internal cache).
    pub fn cfgCache(self: *MutatePrologueCache) *function_cfg.CfgCache {
        return self.external_cfg orelse &self.cfg;
    }

    /// Releases the cached prologue results and internal function CFGs.
    pub fn deinit(self: *MutatePrologueCache, allocator: std.mem.Allocator) void {
        self.prologues.deinit(allocator);
        self.cfg.deinit(allocator);
        self.* = .{};
    }
};

/// Checks `elf.isMutatePrologue` at `target`, memoizing in `cache` when provided.
fn isMutateTargetCached(
    cache: ?*MutatePrologueCache,
    allocator: ?std.mem.Allocator,
    executable: []const u8,
    target: u64,
) !bool {
    if (cache) |c| {
        if (c.prologues.get(target)) |cached| return cached;
    }
    const body = (try elf.codeAt(executable, target)) orelse {
        if (cache) |c| {
            if (allocator) |alloc| try c.prologues.put(alloc, target, false);
        }
        return false;
    };
    const matched = elf.isMutatePrologue(body, target);
    if (cache) |c| {
        if (allocator) |alloc| try c.prologues.put(alloc, target, matched);
    }
    return matched;
}

/// Searches for an ELF branch-mutation candidate at `ref` and optionally records a rejection reason.
pub fn findDiagnosed(
    allocator: std.mem.Allocator,
    executable: []const u8,
    strings: executable_layout.Section,
    ref: padding.Reference,
    original: []const u8,
    translation: []const u8,
    dictionary: *const Dictionary,
    index: *const intersections.Index,
    unique: bool,
    branches: []const branch_index.DirectBranch,
    reason_out: ?*?RejectionReason,
) !?Candidate {
    return findDiagnosedCached(
        null,
        allocator,
        executable,
        strings,
        ref,
        original,
        translation,
        dictionary,
        index,
        unique,
        branches,
        reason_out,
    );
}

/// Locates and validates a `_M_mutate` branch candidate, using `mutate_cache` when provided.
pub fn findDiagnosedCached(
    mutate_cache: ?*MutatePrologueCache,
    allocator: std.mem.Allocator,
    executable: []const u8,
    strings: executable_layout.Section,
    ref: padding.Reference,
    original: []const u8,
    translation: []const u8,
    dictionary: *const Dictionary,
    index: *const intersections.Index,
    unique: bool,
    branches: []const branch_index.DirectBranch,
    reason_out: ?*?RejectionReason,
) !?Candidate {
    if (original.len > 127 or translation.len == 0 or translation.len > 127 or std.mem.indexOfScalar(u8, translation, 0) != null or ref.kind != .rip_relative or ref.instruction_length != x86.RIP_LEA_SIZE or ref.source < SLOW_SIZE or ref.file_offset < SLOW_SIZE)
        return null;

    if (try findFrameMutation(
        mutate_cache,
        allocator,
        executable,
        strings,
        ref,
        original,
        translation.len,
        dictionary,
        index,
    )) |candidate| return candidate;

    if (try findFixedMutation(
        mutate_cache,
        allocator,
        executable,
        strings,
        ref,
        original,
        translation,
        dictionary,
        index,
        unique,
        branches,
    )) |candidate| return candidate;

    return findGeneralMutationDiagnosed(
        mutate_cache,
        allocator,
        executable,
        strings,
        ref,
        original,
        translation.len,
        dictionary,
        index,
        branches,
        reason_out,
    );
}

fn findFixedMutation(
    mutate_cache: ?*MutatePrologueCache,
    allocator: std.mem.Allocator,
    executable: []const u8,
    strings: executable_layout.Section,
    ref: padding.Reference,
    original: []const u8,
    translation: []const u8,
    dictionary: *const Dictionary,
    index: *const intersections.Index,
    unique: bool,
    branches: []const branch_index.DirectBranch,
) !?Candidate {
    const rbx_slow_size = encoder.movImm32Prefix(.r8).len + 4 + RBX_SLOW_SETUP.len;
    const rbx = ref.file_offset >= rbx_slow_size and ref.source >= rbx_slow_size and std.mem.startsWith(u8, executable[ref.file_offset - RBX_SLOW_SETUP.len ..], RBX_SLOW_SETUP);
    const slow_size = if (rbx) rbx_slow_size else SLOW_SIZE;
    const indexed = !rbx and std.mem.startsWith(
        u8,
        executable[ref.file_offset - RSI_INDEXED_SLOW_SETUP.len ..],
        RSI_INDEXED_SLOW_SETUP,
    );
    const arguments = if (rbx)
        RBX_SLOW_SETUP ++ encoder.leaRipPrefix(.rcx)
    else if (indexed)
        RSI_INDEXED_SLOW_SETUP ++ encoder.leaRipPrefix(.rcx)
    else
        MUTATE_ARGUMENT_SETUP ++ encoder.leaRipPrefix(.rcx);
    const slow_offset = ref.file_offset - slow_size;
    const raw_tail = executable[slow_offset..];
    if (raw_tail.len < slow_size + x86.RIP_LEA_SIZE + CALL_SIZE + 2 or !std.mem.startsWith(u8, raw_tail, encoder.movImm32Prefix(.r8)) or std.mem.readInt(u32, raw_tail[encoder.movImm32Prefix(.r8).len..][0..4], .little) != original.len or !std.mem.startsWith(u8, raw_tail[encoder.movImm32Prefix(.r8).len + 4 ..], arguments)) return null;
    const slow = ref.source - slow_size;
    const code = (try elf.codeAt(executable, slow)) orelse return null;
    if (code.ptr != raw_tail.ptr or code.len < slow_size + x86.RIP_LEA_SIZE + CALL_SIZE + 2) return null;
    const call_offset = slow_size + x86.RIP_LEA_SIZE;
    const call = decoder.decode(code[call_offset..], slow + call_offset) catch return null;
    if (call.flow != .call or call.length != CALL_SIZE) return null;
    const mutate_target = call.branch_target orelse return null;
    if (!try isMutateTargetCached(mutate_cache, allocator, executable, mutate_target)) return null;
    const after_call = call_offset + CALL_SIZE;
    if (rbx and !std.mem.startsWith(u8, code[after_call..], RBX_RESTORE_POSITION)) return null;
    const exit_offset = after_call + if (rbx) @as(usize, RBX_RESTORE_POSITION.len) else 0;
    if (code.len <= exit_offset) return null;
    const exit = decoder.decode(code[exit_offset..], slow + exit_offset) catch return null;
    if (exit.flow != .jump or (indexed and exit.length != JUMP_SIZE)) return null;
    const rejoin = exit.branch_target orelse return null;
    if (rejoin >= slow or rejoin < ENCODING_WINDOW) return null;
    const final = (try elf.codeAt(executable, rejoin)) orelse return null;
    const finalize = if (indexed) RSI_INDEXED_FINALIZE else if (rbx) RBX_FINALIZE else FINALIZE;
    if (final.len < finalize.len + 2 or !std.mem.startsWith(u8, final, finalize) or final[finalize.len] != original.len or final[finalize.len + 1] != 0) return null;

    const start_address = rejoin - ENCODING_WINDOW;
    const window = (try elf.codeAt(executable, start_address)) orelse return null;
    if (window.len < ENCODING_WINDOW) return null;
    for ([_]GuardShape{ .legacy, .rbx, .rbp_cached, .rsi_indexed }) |shape| {
        if ((shape == .rbx) != rbx or (shape == .rsi_indexed) != indexed or (shape == .legacy and !unique)) continue;
        const head = shape.head();
        const limit_size = shape.limitSize();
        var next: usize = limit_size;
        while (std.mem.indexOfPos(u8, window[0..ENCODING_WINDOW], next, head)) |position| {
            next = position + 1;
            const guard = start_address + position;
            if (limit_size != 0 and !hasLimit(window[position - limit_size .. position], original.len, shape))
                continue;
            const candidate = (try matchGuard(
                executable,
                window[position..ENCODING_WINDOW],
                guard,
                slow,
                original.len,
                shape,
            )) orelse continue;
            // RIP-relative fragment loads own traces from the fast copy into finalization.
            // Check the guard and slow call here, and use direct entries to protect the shared tail.
            if (index.touchesOtherOwner(
                guard - limit_size,
                @intCast(candidate.assembly_offset + limit_size),
                ref.target,
            ) or index.touchesOtherOwner(slow, @intCast(exit_offset + exit.length), ref.target)) continue;
            const fast = window[position + candidate.copy_offset .. ENCODING_WINDOW];
            const assembly = window[position + candidate.assembly_offset .. ENCODING_WINDOW];
            if (indexed) {
                if (!matchesIndexedDword(fast, original) or !try hasIndexedReceiverAlias(
                    executable,
                    branches,
                    guard - limit_size,
                )) continue;
                // The replacement uses only RAX, which the verified join immediately reloads.
            } else if (!validFastInstructions(fast, guard + candidate.copy_offset, original.len) or !try fastCopyWritesAreDead(
                allocator,
                executable,
                fast,
                rejoin,
                ref,
                translation.len,
                false,
            )) continue;
            const result: Candidate = .{
                .ref = ref,
                .slow = slow,
                .slow_end = slow + exit_offset + exit.length,
                .guard = guard,
                .guard_file_offset = @intFromPtr(window.ptr) - @intFromPtr(executable.ptr) + position,
                .branch = candidate.branch,
                .sso_exit = candidate.sso_exit,
                .slow_exit = slow + exit_offset,
                .fast_copy = guard + candidate.copy_offset,
                .rejoin = rejoin,
                .shape = shape,
            };
            if (indexed) return result;
            var matches: std.ArrayList(assembled.Match) = .empty;
            defer matches.deinit(allocator);
            try assembled.scanCode(
                allocator,
                assembly,
                guard + candidate.assembly_offset,
                executable[strings.offset..][0..strings.size],
                strings.address,
                dictionary,
                &matches,
            );
            for (matches.items) |match| {
                if (match.base_register_slot != Gpr.rax.slot() or match.displacement != 0 or !std.mem.eql(u8, match.text, original)) continue;
                return result;
            }
        }
    }
    return null;
}

const RejoinInfo = struct {
    nul_disp_file_offset: usize,
    rejoin_file_offset: usize,
    rejoin_end: u64,
    new_len_reg: Gpr,
    old_size_reg: Gpr,
    new_len_spill_base: u8 = 0,
    new_len_spill_disp: i64 = 0,
    is_position_independent: bool = true,
    followed_jump_src: u64 = 0,
    followed_jump_dst: u64 = 0,
};

const StackLoad = struct { base: u8 = 0, disp: i64 = 0 };

fn parseGeneralRejoin(
    executable: []const u8,
    rejoin: u64,
    old_len: usize,
) !?RejoinInfo {
    var code = (try elf.codeAt(executable, rejoin)) orelse return null;
    var base_file_offset = @intFromPtr(code.ptr) - @intFromPtr(executable.ptr);
    var cur_addr = rejoin;
    var offset: usize = 0;
    var length_store_regs: u16 = 0;
    var len_store_base: u8 = 0;
    var len_store_disp: i64 = 0;
    var heap_len_obj: u8 = 0;
    var heap_len_count: usize = 0;
    var saw_heap_len = false;
    var saw_stack_len = false;
    var followed_jump = false;
    var followed_jump_src: u64 = 0;
    var followed_jump_dst: u64 = 0;
    var position_independent = true;
    var stack_loads: [17]StackLoad = @splat(.{});
    for (0..8) |_| {
        if (offset >= code.len) return null;
        const step = decoder.decode(code[offset..], cur_addr + offset) catch return null;
        if (step.flow == .jump and !followed_jump) {
            const target = step.branch_target orelse return null;
            if (target <= rejoin or target - rejoin > 64) return null;
            followed_jump_src = cur_addr + offset;
            followed_jump_dst = target;
            code = (try elf.codeAt(executable, target)) orelse return null;
            base_file_offset = @intFromPtr(code.ptr) - @intFromPtr(executable.ptr);
            cur_addr = target;
            offset = 0;
            followed_jump = true;
            position_independent = false;
            continue;
        }
        if (step.flow != .next) return null;
        if (step.rip_relative_address != null) position_independent = false;
        const e = step.effects;
        if (e.destination_register != 0) {
            if (e.source_memory) |sm| {
                if (sm.width == 8 and sm.base != 0) {
                    stack_loads[e.destination_register] = .{ .base = sm.base, .disp = sm.displacement };
                } else {
                    stack_loads[e.destination_register] = .{};
                }
            } else {
                stack_loads[e.destination_register] = .{};
            }
        }
        if (e.writes_memory and e.memory_width == 8) {
            if (e.displacement == 8 and e.memory_base != 0) {
                saw_heap_len = true;
                heap_len_count += 1;
                heap_len_obj = e.memory_base;
                length_store_regs |= e.registers_read & ~registers.registerBit(e.memory_base);
            } else if (e.memory_base != 0) {
                len_store_base = e.memory_base;
                len_store_disp = e.displacement;
                length_store_regs = e.registers_read & ~registers.registerBit(e.memory_base);
                saw_stack_len = true;
            }
        }
        if (e.indexed_write) |iw| {
            const zero_imm = if (step.immediates[0]) |imm| imm.bit_size == 8 and imm.value == 0 else false;
            if (zero_imm and iw.width == 1 and iw.displacement == old_len and step.length >= 2 and code[offset + step.length - 1] == 0 and code[offset + step.length - 2] == @as(u8, @intCast(old_len))) {
                if (@popCount(length_store_regs) != 1) return null;
                const nul_ptr_src = stack_loads[iw.base];
                if (saw_heap_len) {
                    if (heap_len_count != 1 or nul_ptr_src.base != heap_len_obj or nul_ptr_src.disp != 0)
                        return null;
                } else if (!saw_stack_len or nul_ptr_src.base != len_store_base or len_store_disp != nul_ptr_src.disp + 8) {
                    return null;
                }
                const old_size_reg = gprFromSlot(iw.index) orelse return null;
                const new_len_reg = gprFromSlot(@as(u8, @intCast(@ctz(length_store_regs) + 1))) orelse return null;
                const spill = if (nul_ptr_src.base == Gpr.rsp.slot() or nul_ptr_src.base == Gpr.rbp.slot())
                    stack_loads[new_len_reg.slot()]
                else blk: {
                    const s = stack_loads[new_len_reg.slot()];
                    break :blk if (s.base == Gpr.rsp.slot() or s.base == Gpr.rbp.slot()) s else StackLoad{};
                };
                return .{
                    .nul_disp_file_offset = base_file_offset + offset + step.length - 2,
                    .rejoin_file_offset = base_file_offset,
                    .rejoin_end = cur_addr + offset + step.length,
                    .new_len_reg = new_len_reg,
                    .old_size_reg = old_size_reg,
                    .new_len_spill_base = spill.base,
                    .new_len_spill_disp = spill.disp,
                    .is_position_independent = position_independent,
                    .followed_jump_src = followed_jump_src,
                    .followed_jump_dst = followed_jump_dst,
                };
            }
        }
        offset += step.length;
    }
    return null;
}

const SlowPathInfo = struct {
    argument_file_offset: usize,
    slow_exit: u64,
    slow_end: u64,
    rejoin: u64,
};

fn parseGeneralSlowPath(
    executable: []const u8,
    slow: u64,
    ref_source: u64,
    old_len: usize,
) !?SlowPathInfo {
    const code = (try elf.codeAt(executable, slow)) orelse return null;
    const base_file_offset = @intFromPtr(code.ptr) - @intFromPtr(executable.ptr);
    var offset: usize = 0;
    var argument_file_offset: ?usize = null;
    var saw_zero_rdx = false;
    while (slow + offset < ref_source) {
        if (offset >= code.len) return null;
        const step = decoder.decode(code[offset..], slow + offset) catch return null;
        if (step.flow != .next) return null;
        if (std.mem.startsWith(u8, code[offset..], encoder.movImm32Prefix(.r8)) and step.length == 6 and std.mem.readInt(u32, code[offset + 2 ..][0..4], .little) == old_len) {
            argument_file_offset = base_file_offset + offset + 2;
        } else if (step.effects.registers_written & Gpr.r8.mask() != 0) {
            argument_file_offset = null;
        }
        if (step.effects.zero_source and step.effects.destination_register == Gpr.rdx.slot()) {
            saw_zero_rdx = true;
        } else if (step.effects.registers_written & Gpr.rdx.mask() != 0) {
            saw_zero_rdx = false;
        }
        offset += step.length;
    }
    if (slow + offset != ref_source or argument_file_offset == null or !saw_zero_rdx) return null;
    if (offset + x86.RIP_LEA_SIZE > code.len) return null;
    const ref_step = decoder.decode(code[offset..], slow + offset) catch return null;
    if (ref_step.length != x86.RIP_LEA_SIZE or ref_step.effects.destination_register != Gpr.rcx.slot() or ref_step.rip_relative_address == null) return null;
    offset += x86.RIP_LEA_SIZE;
    // Allow up to 2 setup instructions after `lea rcx, [rip+...]` before `call _M_mutate`.
    var call_step: ?decoder.Instruction = null;
    for (0..3) |_| {
        if (offset >= code.len) return null;
        const step = decoder.decode(code[offset..], slow + offset) catch return null;
        if (step.flow == .call) {
            call_step = step;
            offset += step.length;
            break;
        }
        if (step.flow != .next or (step.effects.registers_written & Gpr.maskOf(&.{ .rcx, .rdx, .r8 })) != 0) return null;
        offset += step.length;
    }
    const call = call_step orelse return null;
    if (call.length != CALL_SIZE) return null;
    const mutate_target = call.branch_target orelse return null;
    const mutate_body = (try elf.codeAt(executable, mutate_target)) orelse return null;
    if (!elf.isMutatePrologue(mutate_body, mutate_target)) return null;
    if (offset >= code.len) return null;
    const exit = decoder.decode(code[offset..], slow + offset) catch return null;
    if (exit.flow != .jump) return null;
    const rejoin = exit.branch_target orelse return null;
    if (rejoin >= slow or rejoin < ENCODING_WINDOW) return null;
    return .{
        .argument_file_offset = argument_file_offset.?,
        .slow_exit = slow + offset,
        .slow_end = slow + offset + exit.length,
        .rejoin = rejoin,
    };
}

fn setRejection(reason_out: ?*?RejectionReason, reason: RejectionReason) void {
    if (reason_out) |out| out.* = reason;
}

fn findGeneralMutation(
    allocator: std.mem.Allocator,
    executable: []const u8,
    strings: executable_layout.Section,
    ref: padding.Reference,
    original: []const u8,
    new_len: usize,
    dictionary: *const Dictionary,
    index: *const intersections.Index,
    branches: []const branch_index.DirectBranch,
) !?Candidate {
    return findGeneralMutationDiagnosed(
        null,
        allocator,
        executable,
        strings,
        ref,
        original,
        new_len,
        dictionary,
        index,
        branches,
        null,
    );
}

/// Window and matched `ja slow` branch information for general ELF branch mutation.
const GeneralBranchWindow = struct {
    active_window: []const u8,
    active_window_addr: u64,
    active_window_file_offset: usize,
    active_fast_end_pos: usize,
    active_fast_total_end: u64,
    ja_pos: usize,
    ja: decoder.Instruction,
    slow: u64,
    slow_info: SlowPathInfo,
};

/// Matched guard `lea` and optional spill-store offset before `ja slow`.
const GeneralGuardMatch = struct {
    guard_pos: usize,
    new_len_guard_reg: u8,
    spill_store_pos: ?usize,
};

/// Verified linear fast-copy slice and addressing registers.
const GeneralFastCopyRegion = struct {
    copy_pos: usize,
    fast_copy: u64,
    addr_base: ?Gpr,
    addr_index: ?Gpr,
    saw_first_add: bool,
};

/// Optional SSO-bypass branch bounds found between the guard `lea` and `ja slow`.
const GeneralSsoInfo = struct {
    sso_return: u64 = 0,
    sso_je_addr: u64 = 0,
    sso_block: u64 = 0,
    sso_block_end: u64 = 0,
    sso_jmp_addr: u64 = 0,
};

/// Checks right after `lea rcx, [rip+...]` for a `_M_mutate` call followed by a `rejoin` jump.
fn findGeneralRejoinAddress(
    mutate_cache: ?*MutatePrologueCache,
    allocator: std.mem.Allocator,
    executable: []const u8,
    ref: padding.Reference,
) !?u64 {
    if (ref.code_remaining <= x86.RIP_LEA_SIZE) return null;
    const after_ref = executable[ref.file_offset + x86.RIP_LEA_SIZE ..][0 .. ref.code_remaining - x86.RIP_LEA_SIZE];
    var probe_off: usize = 0;
    for (0..3) |_| {
        if (probe_off >= after_ref.len) break;
        const step = decoder.decode(
            after_ref[probe_off..],
            ref.source + x86.RIP_LEA_SIZE + probe_off,
        ) catch break;
        if (step.flow == .call) {
            if (step.length != CALL_SIZE) return null;
            const mutate_target = step.branch_target orelse return null;
            if (!try isMutateTargetCached(mutate_cache, allocator, executable, mutate_target)) return null;
            probe_off += step.length;
            if (probe_off >= after_ref.len) return null;
            const exit = decoder.decode(
                after_ref[probe_off..],
                ref.source + x86.RIP_LEA_SIZE + probe_off,
            ) catch return null;
            if (exit.flow != .jump) return null;
            return exit.branch_target;
        }
        if (step.flow != .next) return null;
        probe_off += step.length;
    }
    return null;
}

/// Locates `ja slow` and its surrounding fast-path window, falling back to branch index lookup.
fn resolveGeneralBranchWindow(
    executable: []const u8,
    branches: []const branch_index.DirectBranch,
    rejoin: u64,
    ref_source: u64,
    old_len: usize,
    reason_out: ?*?RejectionReason,
) !?GeneralBranchWindow {
    const window = (try elf.codeAt(executable, rejoin - ENCODING_WINDOW)) orelse {
        setRejection(reason_out, .window_unavailable);
        return null;
    };
    if (window.len < ENCODING_WINDOW) {
        setRejection(reason_out, .window_unavailable);
        return null;
    }
    const window_addr = rejoin - ENCODING_WINDOW;
    const window_file_offset = @intFromPtr(window.ptr) - @intFromPtr(executable.ptr);

    var branch_pos: ?usize = null;
    var branch_instr: ?decoder.Instruction = null;
    var matched_slow: ?SlowPathInfo = null;
    for (0..ENCODING_WINDOW - 2) |pos| {
        if (window[pos] != 0x77 and !(window[pos] == 0x0f and pos + 6 <= ENCODING_WINDOW and window[pos + 1] == 0x87))
            continue;
        const step = decoder.decode(window[pos..ENCODING_WINDOW], window_addr + pos) catch continue;
        if (step.flow != .conditional) continue;
        const target = step.branch_target orelse continue;
        if (target <= ref_source and ref_source - target <= 32) {
            const slow_candidate = (try parseGeneralSlowPath(executable, target, ref_source, old_len)) orelse continue;
            if (slow_candidate.rejoin != rejoin) continue;
            branch_pos = pos;
            branch_instr = step;
            matched_slow = slow_candidate;
        }
    }

    var active_window: []const u8 = window[0..ENCODING_WINDOW];
    var active_window_addr = window_addr;
    var active_window_file_offset = window_file_offset;
    var active_fast_end_pos: usize = ENCODING_WINDOW;
    var active_fast_total_end: u64 = rejoin;

    if (branch_pos == null) {
        if (try findGeneralBranchViaBranches(
            executable,
            branches,
            rejoin,
            ref_source,
            old_len,
        )) |cfg_match| {
            const cfg_win_addr = cfg_match.fast_total_end_addr - ENCODING_WINDOW;
            const cfg_win = (try elf.codeAt(executable, cfg_win_addr)) orelse {
                setRejection(reason_out, .window_unavailable);
                return null;
            };
            if (cfg_win.len < ENCODING_WINDOW) {
                setRejection(reason_out, .window_unavailable);
                return null;
            }
            active_window = cfg_win[0..ENCODING_WINDOW];
            active_window_addr = cfg_win_addr;
            active_window_file_offset = @intFromPtr(cfg_win.ptr) - @intFromPtr(executable.ptr);
            active_fast_end_pos = @intCast(cfg_match.fast_end_addr - cfg_win_addr);
            active_fast_total_end = cfg_match.fast_total_end_addr;
            branch_pos = @intCast(cfg_match.ja_addr - cfg_win_addr);
            branch_instr = cfg_match.ja_instr;
            matched_slow = cfg_match.slow_info;
        }
    }

    const ja_pos = branch_pos orelse {
        setRejection(reason_out, .ja_not_found);
        return null;
    };
    const ja = branch_instr orelse return null;
    const slow = ja.branch_target.?;
    const slow_info = matched_slow orelse return null;
    return .{
        .active_window = active_window,
        .active_window_addr = active_window_addr,
        .active_window_file_offset = active_window_file_offset,
        .active_fast_end_pos = active_fast_end_pos,
        .active_fast_total_end = active_fast_total_end,
        .ja_pos = ja_pos,
        .ja = ja,
        .slow = slow,
        .slow_info = slow_info,
    };
}

/// Extends `win` backward to an earlier linear CFG predecessor when available.
fn widenGeneralWindowIfNeeded(
    executable: []const u8,
    cfg_opt: ?function_cfg.FunctionCfg,
    win: *GeneralBranchWindow,
) !void {
    const cfg = cfg_opt orelse return;
    const ja_addr = win.active_window_addr + win.ja_pos;
    const early_addr = earliestLinearPredecessor(cfg, ja_addr, 192) orelse return;
    if (early_addr >= win.active_window_addr) return;
    const total_len: usize = @intCast(win.active_fast_total_end - early_addr);
    const wide_code = (try elf.codeAt(executable, early_addr)) orelse return;
    if (wide_code.len < total_len) return;
    const delta: usize = @intCast(win.active_window_addr - early_addr);
    win.active_window = wide_code[0..total_len];
    win.active_window_addr = early_addr;
    win.active_window_file_offset = @intFromPtr(wide_code.ptr) - @intFromPtr(executable.ptr);
    win.ja_pos += delta;
    win.active_fast_end_pos += delta;
}

/// Searches up to four instructions after `start_pos` for a spill store of `reg_slot` to the rejoin spill slot.
fn findGuardSpillStore(
    active_window: []const u8,
    active_window_addr: u64,
    start_pos: usize,
    ja_pos: usize,
    reg_slot: u8,
    rejoin_info: RejoinInfo,
) ?usize {
    if (rejoin_info.new_len_spill_base == 0) return null;
    const reg_bit = registers.registerBit(reg_slot);
    var sp = start_pos;
    for (0..4) |_| {
        if (sp >= ja_pos) break;
        const sstep = decoder.decode(active_window[sp..ja_pos], active_window_addr + sp) catch break;
        const se = sstep.effects;
        if (se.writes_memory and se.memory_width == 8 and se.memory_base == rejoin_info.new_len_spill_base and se.displacement == rejoin_info.new_len_spill_disp and (se.registers_read & reg_bit) != 0) {
            return sp;
        }
        if ((se.registers_written & reg_bit) != 0) break;
        sp += sstep.length;
    }
    return null;
}

/// Locates `lea new_len_reg, [old_size_reg + old_len]` (or a spilled temp) before `ja slow`.
fn findGeneralGuardLea(
    cfg_opt: ?function_cfg.FunctionCfg,
    executable: []const u8,
    active_window: []const u8,
    active_window_addr: u64,
    ja_pos: usize,
    old_len: usize,
    rejoin_info: RejoinInfo,
) ?GeneralGuardMatch {
    var lea_pos: ?usize = null;
    var new_len_guard_reg: u8 = rejoin_info.new_len_reg.slot();
    var spill_store_pos: ?usize = null;
    const lookback: usize = if (cfg_opt != null) 128 else 64;
    const search_start = if (ja_pos > lookback) ja_pos - lookback else 0;
    const aligned_start = alignedWindowStart(
        cfg_opt,
        executable,
        active_window_addr,
        search_start,
        ja_pos,
    );
    var pos_cursor = aligned_start orelse search_start;
    while (pos_cursor < ja_pos) {
        const pos = pos_cursor;
        const step = decoder.decode(active_window[pos..ja_pos], active_window_addr + pos) catch {
            if (aligned_start != null) break;
            pos_cursor += 1;
            continue;
        };
        pos_cursor += if (aligned_start != null) step.length else 1;
        const base = step.effects.base_address orelse continue;
        if (base.register != rejoin_info.old_size_reg.slot() or base.displacement != old_len or active_window[pos + step.length - 1] != @as(u8, @intCast(old_len))) continue;

        if (step.effects.destination_register == rejoin_info.new_len_reg.slot()) {
            lea_pos = pos;
            new_len_guard_reg = step.effects.destination_register;
            spill_store_pos = findGuardSpillStore(
                active_window,
                active_window_addr,
                pos + step.length,
                ja_pos,
                new_len_guard_reg,
                rejoin_info,
            );
        } else if (rejoin_info.new_len_spill_base != 0 and step.effects.destination_register != 0) {
            if (findGuardSpillStore(
                active_window,
                active_window_addr,
                pos + step.length,
                ja_pos,
                step.effects.destination_register,
                rejoin_info,
            )) |sp| {
                lea_pos = pos;
                new_len_guard_reg = step.effects.destination_register;
                spill_store_pos = sp;
            }
        }
    }
    const guard_pos = lea_pos orelse return null;
    return .{
        .guard_pos = guard_pos,
        .new_len_guard_reg = new_len_guard_reg,
        .spill_store_pos = spill_store_pos,
    };
}

/// Locates an optional `cmp reg, old_len - 1` + `jbe` overflow guard immediately before `guard_pos`.
fn findOptionalOverflowLimit(
    cfg_opt: ?function_cfg.FunctionCfg,
    executable: []const u8,
    active_window: []const u8,
    active_window_addr: u64,
    guard_pos: usize,
    old_len: usize,
    old_size_reg: Gpr,
) ?usize {
    if (old_len <= 1 or guard_pos < 10) return null;
    const lim_start = if (guard_pos > 48) guard_pos - 48 else 0;
    const aligned_lim = alignedWindowStart(
        cfg_opt,
        executable,
        active_window_addr,
        lim_start,
        guard_pos,
    );
    var lim_cursor = aligned_lim orelse lim_start;
    while (lim_cursor + 4 <= guard_pos) {
        const pos = lim_cursor;
        const step_for_advance = if (aligned_lim != null)
            (decoder.decode(active_window[pos..guard_pos], active_window_addr + pos) catch break)
        else
            null;
        lim_cursor += if (step_for_advance) |st| st.length else 1;
        const has_cmp_prefix = active_window[pos] == 0x48 and active_window[pos + 1] == 0x83 and (active_window[pos + 2] & 0xf8) == 0xf8 and active_window[pos + 3] == @as(u8, @intCast(old_len - 1));
        const has_jbe = active_window[pos + 4] == 0x76 or (pos + 6 <= guard_pos and active_window[pos + 4] == 0x0f and active_window[pos + 5] == 0x86);
        if (!has_cmp_prefix or !has_jbe) continue;

        const lim_step = step_for_advance orelse
            (decoder.decode(active_window[pos..guard_pos], active_window_addr + pos) catch continue);
        if (lim_step.length != 4 or (lim_step.effects.registers_read & old_size_reg.mask()) == 0) continue;
        const jbe_pos = pos + lim_step.length;
        const jbe_step = decoder.decode(active_window[jbe_pos..guard_pos], active_window_addr + jbe_pos) catch continue;
        if (jbe_step.flow != .conditional) continue;
        var check_pos = jbe_pos + jbe_step.length;
        var reaches_guard = true;
        while (check_pos < guard_pos) {
            const mid_step = decoder.decode(
                active_window[check_pos..guard_pos],
                active_window_addr + check_pos,
            ) catch {
                reaches_guard = false;
                break;
            };
            if (mid_step.flow != .next or (mid_step.effects.registers_written & old_size_reg.mask()) != 0) {
                reaches_guard = false;
                break;
            }
            check_pos += mid_step.length;
        }
        if (reaches_guard and check_pos == guard_pos) return pos;
    }
    return null;
}

/// Verifies `fast_start_pos .. active_fast_end_pos` reaches `rejoin` linearly without clobbering `new_len_reg`.
fn scanGeneralFastCopyRegion(
    active_window: []const u8,
    active_window_addr: u64,
    fast_start_pos: usize,
    active_fast_end_pos: usize,
    active_fast_total_end: u64,
    rejoin_info: RejoinInfo,
    reason_out: ?*?RejectionReason,
) ?GeneralFastCopyRegion {
    var copy_pos = fast_start_pos;
    var addr_base: ?Gpr = null;
    var addr_index: ?Gpr = null;
    var saw_first_add = false;
    var pre_add_written: u16 = 0;
    var cur = fast_start_pos;
    while (cur < active_fast_end_pos) {
        const step = decoder.decode(active_window[cur..active_fast_end_pos], active_window_addr + cur) catch {
            setRejection(reason_out, .fast_copy_not_linear);
            return null;
        };
        if (step.flow != .next) {
            setRejection(reason_out, .fast_copy_not_linear);
            return null;
        }
        if (rejoin_info.new_len_spill_base == 0 and (step.effects.registers_written & rejoin_info.new_len_reg.mask()) != 0) {
            setRejection(reason_out, .fast_copy_not_linear);
            return null;
        }
        if (!saw_first_add) {
            if (step.effects.alu) |alu| {
                const mask = registers.registerBit(step.effects.destination_register) | rejoin_info.old_size_reg.mask();
                if (alu.kind == .add and step.effects.destination_register != 0 and alu.source_register == rejoin_info.old_size_reg.slot() and (pre_add_written & mask) == 0) {
                    copy_pos = cur + step.length;
                    saw_first_add = true;
                    const dst = gprFromSlot(step.effects.destination_register);
                    if (dst != null and dst.? != .rax) addr_base = dst;
                    addr_index = null;
                }
            }
            if (!saw_first_add and !step.effects.writes_memory) {
                pre_add_written |= step.effects.registers_written;
            }
        }
        if (!saw_first_add and addr_base == null) {
            if (step.effects.indexed_write) |iw| {
                if (iw.index == rejoin_info.old_size_reg.slot()) {
                    addr_base = gprFromSlot(iw.base);
                    addr_index = rejoin_info.old_size_reg;
                }
            }
        }
        cur += step.length;
    }
    if (cur != active_fast_end_pos) {
        setRejection(reason_out, .fast_copy_not_linear);
        return null;
    }
    const active_fast_total_end_pos: usize = @intCast(active_fast_total_end - active_window_addr);
    if (active_fast_total_end_pos - copy_pos < JUMP_SIZE) {
        setRejection(reason_out, .fast_copy_too_short);
        return null;
    }
    if (!saw_first_add and (addr_base == null or addr_index == null)) {
        setRejection(reason_out, .fast_copy_no_address);
        return null;
    }
    return .{
        .copy_pos = copy_pos,
        .fast_copy = active_window_addr + copy_pos,
        .addr_base = addr_base,
        .addr_index = addr_index,
        .saw_first_add = saw_first_add,
    };
}

/// Inspects an optional `je` SSO-bypass block between the guard and `ja slow`.
fn scanSsoBypassBlock(
    executable: []const u8,
    active_window_addr: u64,
    scan_pos: usize,
    ja_pos: usize,
    target: u64,
    new_len_guard_reg: u8,
    rejoin_info: RejoinInfo,
    sso: *GeneralSsoInfo,
) !bool {
    const sso_code = (try elf.codeAt(executable, target)) orelse return true;
    var sso_off: usize = 0;
    var sso_clobbered = false;
    for (0..3) |_| {
        if (sso_off >= sso_code.len) break;
        const sso_step = decoder.decode(sso_code[sso_off..], target + sso_off) catch break;
        if (sso_step.flow == .jump) {
            if (sso_step.branch_target) |ret_target| {
                if (ret_target > active_window_addr + scan_pos and ret_target <= active_window_addr + ja_pos) {
                    if (sso_clobbered) return false;
                    sso.sso_je_addr = active_window_addr + scan_pos;
                    sso.sso_block = target;
                    sso.sso_jmp_addr = target + sso_off;
                    sso.sso_block_end = target + sso_off + sso_step.length;
                    sso.sso_return = ret_target;
                }
            }
            break;
        }
        if (sso_step.flow != .next) break;
        const sso_writes_new_len = (sso_step.effects.registers_written &
            registers.registerBit(new_len_guard_reg)) != 0;
        const sso_writes_spill = rejoin_info.new_len_spill_base != 0 and sso_step.effects.writes_memory and sso_step.effects.memory_base == rejoin_info.new_len_spill_base and sso_step.effects.displacement == rejoin_info.new_len_spill_disp;
        if ((rejoin_info.new_len_spill_base == 0 and sso_writes_new_len) or sso_writes_spill) {
            sso_clobbered = true;
        }
        sso_off += sso_step.length;
    }
    return true;
}

/// Verifies the capacity comparison before `ja slow` and records any SSO-bypass block.
fn scanGeneralCapacityAndSso(
    executable: []const u8,
    active_window: []const u8,
    active_window_addr: u64,
    guard_match: GeneralGuardMatch,
    ja_pos: usize,
    rejoin_info: RejoinInfo,
    reason_out: ?*?RejectionReason,
) !?GeneralSsoInfo {
    var sso: GeneralSsoInfo = .{};
    var last_cmp_pos: ?usize = null;
    var last_cmp_step: ?decoder.Instruction = null;
    var reg_clobbered = false;
    var spill_clobbered = false;
    var scan_pos = guard_match.guard_pos;
    while (scan_pos < ja_pos) {
        const step = decoder.decode(active_window[scan_pos..ja_pos], active_window_addr + scan_pos) catch break;
        if (scan_pos > guard_match.guard_pos) {
            if ((step.effects.registers_written & registers.registerBit(guard_match.new_len_guard_reg)) != 0) {
                reg_clobbered = true;
            }
            if (rejoin_info.new_len_spill_base != 0 and scan_pos > (guard_match.spill_store_pos orelse guard_match.guard_pos) and step.effects.writes_memory and step.effects.memory_base == rejoin_info.new_len_spill_base and step.effects.displacement == rejoin_info.new_len_spill_disp) {
                spill_clobbered = true;
            }
        }
        const is_je = step.flow == .conditional and (active_window[scan_pos] == 0x74 or (step.length >= 2 and active_window[scan_pos] == 0x0f and active_window[scan_pos + 1] == 0x84));
        if (is_je) {
            if (step.branch_target) |target| {
                const ok = try scanSsoBypassBlock(
                    executable,
                    active_window_addr,
                    scan_pos,
                    ja_pos,
                    target,
                    guard_match.new_len_guard_reg,
                    rejoin_info,
                    &sso,
                );
                if (!ok) {
                    setRejection(reason_out, .capacity_check_not_found);
                    return null;
                }
            }
        }
        last_cmp_pos = scan_pos;
        last_cmp_step = step;
        scan_pos += step.length;
    }
    const cmp_pos = last_cmp_pos orelse {
        setRejection(reason_out, .capacity_check_not_found);
        return null;
    };
    const cmp_step = last_cmp_step orelse {
        setRejection(reason_out, .capacity_check_not_found);
        return null;
    };
    const is_cmp64 = cmp_step.length >= 3 and (active_window[cmp_pos] & 0xf8) == 0x48 and (active_window[cmp_pos + 1] == 0x39 or active_window[cmp_pos + 1] == 0x3b);
    const cmp_reads_new_len = if (is_cmp64) blk: {
        const rex = active_window[cmp_pos];
        const cmp_op = active_window[cmp_pos + 1];
        const modrm = active_window[cmp_pos + 2];
        const reg_enc = (((rex >> 2) & 1) << 3) | ((modrm >> 3) & 7);
        const rm_enc = ((rex & 1) << 3) | (modrm & 7);
        const new_len_enc = (gprFromSlot(guard_match.new_len_guard_reg) orelse break :blk false).encoding();
        const left_is_reg = !reg_clobbered and ((cmp_op == 0x3b and reg_enc == new_len_enc) or (cmp_op == 0x39 and (modrm >> 6) == 3 and rm_enc == new_len_enc));
        const left_is_spill = !spill_clobbered and rejoin_info.new_len_spill_base != 0 and cmp_op == 0x39 and (modrm >> 6) != 3 and if (cmp_step.effects.memory_read) |mem|
            mem.base == rejoin_info.new_len_spill_base and mem.displacement == rejoin_info.new_len_spill_disp and mem.width == 8
        else
            false;
        break :blk left_is_reg or left_is_spill;
    } else false;
    if (scan_pos != ja_pos or !is_cmp64 or cmp_step.effects.writes_memory or cmp_step.effects.registers_written != 0 or !cmp_reads_new_len) {
        setRejection(reason_out, .capacity_check_not_found);
        return null;
    }
    return sso;
}

/// Verifies that the fast-copy sequence reconstructs `original`.
fn verifyGeneralFastCopyText(
    allocator: std.mem.Allocator,
    executable: []const u8,
    strings: executable_layout.Section,
    win: GeneralBranchWindow,
    fast_start_pos: usize,
    fast_region: GeneralFastCopyRegion,
    copy_base_reg: Gpr,
    original: []const u8,
    dictionary: *const Dictionary,
) !bool {
    const fast_copy_slice = win.active_window[fast_region.copy_pos..win.active_fast_end_pos];
    if (fast_region.addr_index == null) {
        var matches: std.ArrayList(assembled.Match) = .empty;
        defer matches.deinit(allocator);
        try assembled.scanCode(
            allocator,
            win.active_window[fast_start_pos..win.active_fast_end_pos],
            win.active_window_addr + fast_start_pos,
            executable[strings.offset..][0..strings.size],
            strings.address,
            dictionary,
            &matches,
        );
        for (matches.items) |match| {
            if (match.base_register_slot == copy_base_reg.slot() and match.displacement == 0 and std.mem.eql(u8, match.text, original)) {
                return true;
            }
        }
        return false;
    }
    return indexedGeneralFastCopyMatchesText(
        allocator,
        executable,
        strings,
        win.active_window[fast_start_pos..fast_region.copy_pos],
        win.active_window_addr + fast_start_pos,
        fast_copy_slice,
        fast_region.fast_copy,
        original,
    );
}

/// Safety metadata computed after validating branch entries, ownership, and live scratch registers.
const GeneralRegionSafety = struct {
    private_rejoin_len: u8,
    preserve_registers: bool,
};

/// Validates interior branch entries, owner isolation, and scratch-register liveness.
fn validateGeneralMutationSafety(
    allocator: std.mem.Allocator,
    cfg_cache: ?*function_cfg.CfgCache,
    executable: []const u8,
    ref: padding.Reference,
    new_len: usize,
    rejoin: u64,
    rejoin_info: RejoinInfo,
    win: GeneralBranchWindow,
    fast_start_pos: usize,
    fast_region: GeneralFastCopyRegion,
    guard: u64,
    sso: GeneralSsoInfo,
    index: *const intersections.Index,
    branches: []const branch_index.DirectBranch,
    reason_out: ?*?RejectionReason,
) !?GeneralRegionSafety {
    const fast_copy_slice = win.active_window[fast_region.copy_pos..win.active_fast_end_pos];
    var private_rejoin_len: u8 = 0;
    if (hasUnexpectedInteriorEntry(
        branches,
        guard + 1,
        win.active_fast_total_end,
        win.slow_info.slow_exit,
        rejoin,
        sso.sso_jmp_addr,
        sso.sso_return,
    ) or branch_index.hasInteriorEntry(branches, win.slow + 1, win.slow_info.slow_end) or (sso.sso_block != 0 and hasUnexpectedInteriorEntry(
        branches,
        sso.sso_block,
        sso.sso_block_end,
        sso.sso_je_addr,
        sso.sso_block,
        0,
        0,
    ))) {
        setRejection(reason_out, .interior_entry);
        return null;
    }

    const allowed_rejoin_src = if (rejoin_info.followed_jump_src != 0) rejoin_info.followed_jump_src else sso.sso_jmp_addr;
    const allowed_rejoin_dst = if (rejoin_info.followed_jump_src != 0) rejoin_info.followed_jump_dst else sso.sso_return;
    if (hasUnexpectedInteriorEntry(
        branches,
        rejoin,
        rejoin_info.rejoin_end,
        win.slow_info.slow_exit,
        rejoin,
        allowed_rejoin_src,
        allowed_rejoin_dst,
    )) {
        const rejoin_span = rejoin_info.rejoin_end - rejoin;
        if (!rejoin_info.is_position_independent or win.slow_info.slow_end - win.slow_info.slow_exit < JUMP_SIZE or rejoin_span == 0 or rejoin_span > 64) {
            setRejection(reason_out, .interior_entry);
            return null;
        }
        private_rejoin_len = @intCast(rejoin_span);
    }

    if (index.touchesOtherOwner(guard, @intCast(win.active_window_addr + fast_start_pos - guard), ref.target) or index.touchesOtherOwner(win.slow, @intCast(win.slow_info.slow_end - win.slow), ref.target)) {
        setRejection(reason_out, .touches_other_owner);
        return null;
    }

    var preserve_registers = false;
    if (!try generalStubWritesAreDead(
        allocator,
        cfg_cache,
        executable,
        rejoin,
        ref,
        new_len,
        fast_copy_slice,
        fast_region.fast_copy,
    )) {
        if (fast_region.addr_base == .rsp or fast_region.addr_index == .rsp or !try fastCopyWritesNotRead(
            allocator,
            cfg_cache,
            executable,
            rejoin,
            ref,
            fast_copy_slice,
            fast_region.fast_copy,
        )) {
            setRejection(reason_out, .live_scratch_register);
            return null;
        }
        preserve_registers = true;
    }

    return .{
        .private_rejoin_len = private_rejoin_len,
        .preserve_registers = preserve_registers,
    };
}

/// Recognizes a general ELF branch-mutation candidate and optionally records why it was rejected.
fn findGeneralMutationDiagnosed(
    mutate_cache: ?*MutatePrologueCache,
    allocator: std.mem.Allocator,
    executable: []const u8,
    strings: executable_layout.Section,
    ref: padding.Reference,
    original: []const u8,
    new_len: usize,
    dictionary: *const Dictionary,
    index: *const intersections.Index,
    branches: []const branch_index.DirectBranch,
    reason_out: ?*?RejectionReason,
) !?Candidate {
    const rejoin = (try findGeneralRejoinAddress(mutate_cache, allocator, executable, ref)) orelse return null;
    if (rejoin >= ref.source or rejoin < ENCODING_WINDOW) {
        setRejection(reason_out, .invalid_bounds);
        return null;
    }

    var win = (try resolveGeneralBranchWindow(
        executable,
        branches,
        rejoin,
        ref.source,
        original.len,
        reason_out,
    )) orelse return null;
    const rejoin_info = (try parseGeneralRejoin(executable, rejoin, original.len)) orelse {
        setRejection(reason_out, .rejoin_mismatch);
        return null;
    };

    const cfg_cache: ?*function_cfg.CfgCache = if (mutate_cache) |c| c.cfgCache() else null;
    const cfg_opt: ?function_cfg.FunctionCfg = if (cfg_cache) |c|
        try c.getOrBuild(allocator, executable, rejoin)
    else
        null;
    try widenGeneralWindowIfNeeded(executable, cfg_opt, &win);

    const guard_match = findGeneralGuardLea(
        cfg_opt,
        executable,
        win.active_window,
        win.active_window_addr,
        win.ja_pos,
        original.len,
        rejoin_info,
    ) orelse {
        setRejection(reason_out, .guard_not_found);
        return null;
    };

    const limit_pos = findOptionalOverflowLimit(
        cfg_opt,
        executable,
        win.active_window,
        win.active_window_addr,
        guard_match.guard_pos,
        original.len,
        rejoin_info.old_size_reg,
    );
    const effective_guard_pos = limit_pos orelse guard_match.guard_pos;
    const limit_imm_pos: ?usize = if (limit_pos) |lp| lp + 3 else null;

    const fast_start_pos = win.ja_pos + win.ja.length;
    const fast_region = scanGeneralFastCopyRegion(
        win.active_window,
        win.active_window_addr,
        fast_start_pos,
        win.active_fast_end_pos,
        win.active_fast_total_end,
        rejoin_info,
        reason_out,
    ) orelse return null;

    const guard = win.active_window_addr + effective_guard_pos;
    const sso = (try scanGeneralCapacityAndSso(
        executable,
        win.active_window,
        win.active_window_addr,
        guard_match,
        win.ja_pos,
        rejoin_info,
        reason_out,
    )) orelse return null;

    const fast_copy_slice = win.active_window[fast_region.copy_pos..win.active_fast_end_pos];
    const copy_base_reg: Gpr = if (fast_region.saw_first_add) (fast_region.addr_base orelse .rax) else fast_region.addr_base.?;
    if (!validGeneralFastCopy(
        fast_copy_slice,
        fast_region.fast_copy,
        original.len,
        copy_base_reg,
        fast_region.addr_index,
    )) {
        setRejection(reason_out, .fast_copy_invalid);
        return null;
    }

    const safety = (try validateGeneralMutationSafety(
        allocator,
        cfg_cache,
        executable,
        ref,
        new_len,
        rejoin,
        rejoin_info,
        win,
        fast_start_pos,
        fast_region,
        guard,
        sso,
        index,
        branches,
        reason_out,
    )) orelse return null;

    if (!try verifyGeneralFastCopyText(
        allocator,
        executable,
        strings,
        win,
        fast_start_pos,
        fast_region,
        copy_base_reg,
        original,
        dictionary,
    )) {
        setRejection(reason_out, .fast_copy_text_mismatch);
        return null;
    }

    return .{
        .ref = ref,
        .slow = win.slow,
        .slow_end = win.slow_info.slow_end,
        .guard = guard,
        .guard_file_offset = win.active_window_file_offset + effective_guard_pos,
        .branch = win.active_window_addr + win.ja_pos,
        .sso_exit = 0,
        .slow_exit = win.slow_info.slow_exit,
        .fast_copy = fast_region.fast_copy,
        .rejoin = rejoin,
        .general = .{
            .argument_file_offset = win.slow_info.argument_file_offset,
            .new_len_disp_file_offset = win.active_window_file_offset + guard_match.guard_pos +
                (decoder.decode(
                    win.active_window[guard_match.guard_pos..win.ja_pos],
                    win.active_window_addr + guard_match.guard_pos,
                ) catch return null).length - 1,
            .rejoin_nul_disp_file_offset = rejoin_info.nul_disp_file_offset,
            .rejoin_file_offset = rejoin_info.rejoin_file_offset,
            .fast_copy_len = @intCast(win.active_fast_total_end - fast_region.fast_copy),
            .private_rejoin_len = safety.private_rejoin_len,
            .limit_imm_file_offset = if (limit_imm_pos) |lp| win.active_window_file_offset + lp else null,
            .rejoin_end = rejoin_info.rejoin_end,
            .followed_jump_src = rejoin_info.followed_jump_src,
            .followed_jump_dst = rejoin_info.followed_jump_dst,
            .sso_return = sso.sso_return,
            .sso_je_addr = sso.sso_je_addr,
            .sso_block = sso.sso_block,
            .sso_block_end = sso.sso_block_end,
            .addr_base = fast_region.addr_base,
            .addr_index = fast_region.addr_index,
            .preserve_registers = safety.preserve_registers,
        },
    };
}

fn earliestLinearPredecessor(cfg: function_cfg.FunctionCfg, ja_addr: u64, max_back: u64) ?u64 {
    var cur_idx = cfg.blockAt(ja_addr) orelse return null;
    var earliest = cfg.blocks[cur_idx].start;
    for (0..2) |_| {
        var found: ?u32 = null;
        for (cfg.blocks, 0..) |blk, idx| {
            if (blk.end == earliest and (blk.succs[0] == cur_idx or blk.succs[1] == cur_idx) and ja_addr - blk.start <= max_back) {
                found = @intCast(idx);
                break;
            }
        }
        const pred_idx = found orelse break;
        cur_idx = pred_idx;
        earliest = cfg.blocks[pred_idx].start;
    }
    return earliest;
}

fn alignedWindowStart(
    cfg_opt: ?function_cfg.FunctionCfg,
    executable: []const u8,
    window_addr: u64,
    min_pos: usize,
    max_pos: usize,
) ?usize {
    const cfg = cfg_opt orelse return null;
    const min_addr = window_addr + min_pos;
    const max_addr = window_addr + max_pos;
    const blk_idx = cfg.blockAt(min_addr) orelse return null;
    const blk = cfg.blocks[blk_idx];
    if (blk.start >= min_addr and blk.start < max_addr) return @intCast(blk.start - window_addr);
    var pc = blk.start;
    const blk_len: usize = @intCast(blk.end - blk.start);
    const code = executable[blk.file_offset..][0..blk_len];
    var cursor: usize = 0;
    while (cursor < code.len and pc < max_addr) {
        if (pc >= min_addr) return @intCast(pc - window_addr);
        const step = decoder.decode(code[cursor..], pc) catch return null;
        pc += step.length;
        cursor += step.length;
    }
    return null;
}

const CfgBranchMatch = struct {
    ja_addr: u64,
    ja_instr: decoder.Instruction,
    slow_info: SlowPathInfo,
    fast_end_addr: u64,
    fast_total_end_addr: u64,
};

fn findGeneralBranchViaBranches(
    executable: []const u8,
    branches: []const branch_index.DirectBranch,
    rejoin: u64,
    ref_source: u64,
    original_len: usize,
) !?CfgBranchMatch {
    const min_target = ref_source -| 32;
    var low: usize = 0;
    var high: usize = branches.len;
    while (low < high) {
        const mid = low + (high - low) / 2;
        if (branches[mid].target < min_target) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }

    for (branches[low..]) |branch| {
        if (branch.target > ref_source) break;
        const ja_code = (try elf.codeAt(executable, branch.source)) orelse continue;
        if (ja_code.len < 2) continue;
        if (ja_code[0] != 0x77 and !(ja_code.len >= 6 and ja_code[0] == 0x0f and ja_code[1] == 0x87)) continue;
        const ja_step = decoder.decode(ja_code, branch.source) catch continue;
        if (ja_step.flow != .conditional or ja_step.branch_target != branch.target) continue;

        const slow_info = (try parseGeneralSlowPath(executable, branch.target, ref_source, original_len)) orelse continue;
        if (slow_info.rejoin != rejoin) continue;

        // Verify the fallthrough after `ja` reaches `rejoin` linearly or via a direct `jmp rejoin`.
        const fast_start = branch.source + ja_step.length;
        var fast_pc = fast_start;
        const fast_code = (try elf.codeAt(executable, fast_start)) orelse continue;
        var fast_cursor: usize = 0;
        while (fast_cursor < ENCODING_WINDOW and fast_cursor < fast_code.len) {
            if (fast_pc == rejoin) {
                if (fast_pc < ENCODING_WINDOW or branch.source < fast_pc - ENCODING_WINDOW) break;
                return .{
                    .ja_addr = branch.source,
                    .ja_instr = ja_step,
                    .slow_info = slow_info,
                    .fast_end_addr = fast_pc,
                    .fast_total_end_addr = fast_pc,
                };
            }
            const fstep = decoder.decode(fast_code[fast_cursor..], fast_pc) catch break;
            if (fstep.flow == .jump) {
                if (fstep.branch_target == rejoin) {
                    const total_end = fast_pc + fstep.length;
                    if (total_end >= ENCODING_WINDOW and branch.source >= total_end - ENCODING_WINDOW) {
                        return .{
                            .ja_addr = branch.source,
                            .ja_instr = ja_step,
                            .slow_info = slow_info,
                            .fast_end_addr = fast_pc,
                            .fast_total_end_addr = total_end,
                        };
                    }
                }
                break;
            }
            if (fstep.flow != .next) break;
            fast_pc += fstep.length;
            fast_cursor += fstep.length;
        }
    }
    return null;
}

fn validGeneralFastCopy(
    code: []const u8,
    address: u64,
    length: usize,
    base_register: Gpr,
    index_register: ?Gpr,
) bool {
    const allowed_written = (FAST_COPY_SCRATCH_MASK | Gpr.rax.mask()) & ~base_register.mask() &
        ~(if (index_register) |ir| ir.mask() else @as(u16, 0));
    var cursor: usize = 0;
    while (cursor < code.len) {
        const instruction = decoder.decode(code[cursor..], address + cursor) catch return false;
        if (isFastCopyPadding(code[cursor..][0..instruction.length])) {
            cursor += instruction.length;
            continue;
        }
        const effects = instruction.effects;
        if (instruction.flow != .next or (effects.registers_written & ~allowed_written) != 0)
            return false;
        if (effects.writes_memory) {
            const valid_dest = if (index_register) |ir|
                if (effects.indexed_write) |iw|
                    iw.base == base_register.slot() and iw.index == ir.slot() and iw.displacement >= 0 and iw.displacement + iw.width <= length
                else
                    false
            else
                effects.memory_base == base_register.slot() and effects.displacement >= 0 and effects.displacement + effects.memory_width <= length;
            if (!valid_dest or !(effects.immediate_source or effects.source_register != 0 or instruction.vector.store_register != 0)) return false;
        } else if (instruction.vector.load_register == 0 and !(effects.destination_register != 0 and effects.immediate_source)) return false;
        cursor += instruction.length;
    }
    return cursor == code.len;
}

fn indexedGeneralFastCopyMatchesText(
    allocator: std.mem.Allocator,
    executable: []const u8,
    strings: executable_layout.Section,
    prefix_code: []const u8,
    prefix_address: u64,
    fast_copy_code: []const u8,
    fast_copy_address: u64,
    original: []const u8,
) !bool {
    const buf = try allocator.alloc(u8, original.len);
    defer allocator.free(buf);
    const seen = try allocator.alloc(bool, original.len);
    defer allocator.free(seen);
    @memset(seen, false);

    var gpr_imm: [17]?u64 = @splat(null);
    var xmm_bytes: [33]?[16]u8 = @splat(null);

    const updateLoadedValues = struct {
        fn run(
            exec: []const u8,
            str_sec: executable_layout.Section,
            step: decoder.Instruction,
            gpr: *[17]?u64,
            xmm: *[33]?[16]u8,
        ) void {
            if (step.vector.load_register != 0 and step.vector.width > 0 and step.vector.width <= 16) {
                if (step.rip_relative_address) |rip| {
                    if (rip >= str_sec.address and rip - str_sec.address + step.vector.width <= str_sec.size) {
                        var vec: [16]u8 = @splat(0);
                        const src_off = str_sec.offset + @as(usize, @intCast(rip - str_sec.address));
                        @memcpy(vec[0..step.vector.width], exec[src_off..][0..step.vector.width]);
                        xmm[step.vector.load_register] = vec;
                        return;
                    }
                }
            }
            if (step.effects.destination_register != 0 and step.effects.immediate_source) {
                if (step.immediates[0]) |imm| {
                    gpr[step.effects.destination_register] = imm.value;
                    return;
                }
            }
            if (step.effects.destination_register != 0 and step.effects.zero_source) {
                gpr[step.effects.destination_register] = 0;
                return;
            }
            var gw = step.effects.registers_written;
            while (gw != 0) {
                const bit = @ctz(gw);
                gpr[bit + 1] = null;
                gw &= gw - 1;
            }
            var vw = step.vector.written;
            while (vw != 0) {
                const bit = @ctz(vw);
                xmm[bit + 1] = null;
                vw &= vw - 1;
            }
        }
    }.run;

    var prefix_cursor: usize = 0;
    while (prefix_cursor < prefix_code.len) {
        const step = decoder.decode(prefix_code[prefix_cursor..], prefix_address + prefix_cursor) catch return false;
        updateLoadedValues(
            executable,
            strings,
            step,
            &gpr_imm,
            &xmm_bytes,
        );
        prefix_cursor += step.length;
    }

    var cursor: usize = 0;
    while (cursor < fast_copy_code.len) {
        const step = decoder.decode(fast_copy_code[cursor..], fast_copy_address + cursor) catch return false;
        if (isFastCopyPadding(fast_copy_code[cursor..][0..step.length])) {
            cursor += step.length;
            continue;
        }
        if (step.effects.writes_memory) {
            const iw = step.effects.indexed_write orelse return false;
            const off: usize = @intCast(iw.displacement);
            const width: usize = iw.width;
            var val_bytes: [16]u8 = @splat(0);
            if (width == 0 or width > val_bytes.len or off + width > original.len) return false;
            if (step.effects.immediate_source) {
                if (width > 8) return false;
                const imm = step.immediates[0] orelse return false;
                std.mem.writeInt(u64, val_bytes[0..8], imm.value, .little);
            } else if (step.effects.source_register != 0) {
                if (width > 8) return false;
                const imm = gpr_imm[step.effects.source_register] orelse return false;
                std.mem.writeInt(u64, val_bytes[0..8], imm, .little);
            } else if (step.vector.store_register != 0) {
                if (step.vector.width != width) return false;
                val_bytes = xmm_bytes[step.vector.store_register] orelse return false;
            } else {
                return false;
            }
            @memcpy(buf[off..][0..width], val_bytes[0..width]);
            @memset(seen[off..][0..width], true);
        } else {
            updateLoadedValues(
                executable,
                strings,
                step,
                &gpr_imm,
                &xmm_bytes,
            );
        }
        cursor += step.length;
    }
    for (seen) |is_seen| {
        if (!is_seen) return false;
    }
    return std.mem.eql(u8, buf, original);
}

fn areDeadAtRejoin(
    allocator: std.mem.Allocator,
    cfg_cache: ?*function_cfg.CfgCache,
    executable: []const u8,
    rejoin: u64,
    ref: padding.Reference,
    general: u16,
    vector: u32,
) !bool {
    if (general == 0 and vector == 0) return true;
    const section = (try elf.codeSectionAt(executable, rejoin)) orelse return false;
    if (ref.source < section.address or ref.source - section.address >= section.size) return false;
    if (cfg_cache) |cache| {
        const cfg = (try cache.getOrBuild(allocator, executable, rejoin)) orelse return false;
        return cfg.areDeadFrom(
            allocator,
            cache,
            executable,
            rejoin,
            general,
            vector,
            DEAD_GPRS_AT_CALL,
        );
    }
    var cfg = (try function_cfg.build(allocator, executable, rejoin)) orelse return false;
    defer cfg.deinit(allocator);
    return cfg.areDeadFrom(
        allocator,
        null,
        executable,
        rejoin,
        general,
        vector,
        DEAD_GPRS_AT_CALL,
    );
}

fn generalStubWritesAreDead(
    allocator: std.mem.Allocator,
    cfg_cache: ?*function_cfg.CfgCache,
    executable: []const u8,
    rejoin: u64,
    ref: padding.Reference,
    translation_len: usize,
    fast_copy_code: []const u8,
    fast_copy_address: u64,
) !bool {
    const scalar = translation_len + 1 < copied.PAYLOAD_SIZE;
    var general: u16 = Gpr.rax.mask() | if (scalar) Gpr.rcx.mask() else 0;
    var vector: u32 = if (scalar) 0 else registers.Xmm.xmm0.mask();
    var copy_cursor: usize = 0;
    while (copy_cursor < fast_copy_code.len) {
        const step = decoder.decode(fast_copy_code[copy_cursor..], fast_copy_address + copy_cursor) catch return false;
        general |= step.effects.registers_written;
        vector |= step.vector.written;
        copy_cursor += step.length;
    }
    return areDeadAtRejoin(
        allocator,
        cfg_cache,
        executable,
        rejoin,
        ref,
        general,
        vector,
    );
}

/// Checks that rejoin never reads any register written by the replaced fast-copy sequence.
fn fastCopyWritesNotRead(
    allocator: std.mem.Allocator,
    cfg_cache: ?*function_cfg.CfgCache,
    executable: []const u8,
    rejoin: u64,
    ref: padding.Reference,
    fast_copy_code: []const u8,
    fast_copy_address: u64,
) !bool {
    var general: u16 = 0;
    var vector: u32 = 0;
    var copy_cursor: usize = 0;
    while (copy_cursor < fast_copy_code.len) {
        const step = decoder.decode(fast_copy_code[copy_cursor..], fast_copy_address + copy_cursor) catch return false;
        general |= step.effects.registers_written;
        vector |= step.vector.written;
        copy_cursor += step.length;
    }
    return areDeadAtRejoin(
        allocator,
        cfg_cache,
        executable,
        rejoin,
        ref,
        general,
        vector,
    );
}

fn hasUnexpectedInteriorEntry(
    branches: []const branch_index.DirectBranch,
    start: u64,
    end: u64,
    allowed_src1: u64,
    allowed_dst1: u64,
    allowed_src2: u64,
    allowed_dst2: u64,
) bool {
    for (branches) |branch| {
        if (branch.target < start) continue;
        if (branch.target >= end) break;
        if (branch.target == allowed_dst1 and branch.source == allowed_src1) continue;
        if (allowed_dst2 != 0 and branch.target == allowed_dst2 and branch.source == allowed_src2) continue;
        return true;
    }
    return false;
}

/// Matches a complete indexed dword copy followed only by alignment padding.
fn matchesIndexedDword(code: []const u8, original: []const u8) bool {
    const prefix = x86.MOV_DWORD_RAX_RBP_IMM32_PREFIX;
    if (original.len != @sizeOf(u32) or !std.mem.startsWith(u8, code, prefix) or code.len < prefix.len + original.len or !std.mem.eql(u8, code[prefix.len..][0..original.len], original)) return false;
    const tail = code[prefix.len + original.len ..];
    return tail.len == 0 or isFastCopyPadding(tail);
}

/// Requires one direct entry at the start of the corridor and no direct edges into its interior.
fn soleDirectEntry(branches: []const branch_index.DirectBranch, start: u64, end: u64) ?u64 {
    var source: ?u64 = null;
    for (branches) |branch| {
        if (branch.target < start) continue;
        if (branch.target >= end) break;
        if (branch.target != start or source != null) return null;
        source = branch.source;
    }
    return source;
}

/// Confirms a decoded unconditional jump closes physical fallthrough before an entered block.
fn precededByJump(executable: []const u8, branches: []const branch_index.DirectBranch, entry: u64) !bool {
    for (branches) |branch| {
        if (branch.source >= entry or entry - branch.source > 12) continue;
        const code = (try elf.codeAt(executable, branch.source)) orelse continue;
        const size: usize = @intCast(entry - branch.source);
        if (code.len < size) continue;
        const instruction = decoder.decode(code, branch.source) catch continue;
        if (instruction.flow != .jump or instruction.length > size or instruction.branch_target == entry) continue;
        const padding_bytes = code[instruction.length..size];
        if ((padding_bytes.len == 0 or isFastCopyPadding(padding_bytes)) and !branch_index.hasInteriorEntry(branches, branch.source, entry)) return true;
    }
    return false;
}

/// Proves the register alias across the prologue and dispatch paths without accepting another entry.
fn hasIndexedReceiverAlias(
    executable: []const u8,
    branches: []const branch_index.DirectBranch,
    guard: u64,
) !bool {
    const limit_size = GuardShape.rsi_indexed.limitSize();
    const dispatch_branch = soleDirectEntry(branches, guard, guard + limit_size + 1) orelse return false;
    if (!try precededByJump(executable, branches, guard)) return false;
    for (branches) |entry| {
        const dispatch = entry.target;
        if (dispatch > dispatch_branch or dispatch_branch - dispatch > 96 or entry.source >= dispatch or dispatch - entry.source > 512) continue;
        if (soleDirectEntry(branches, dispatch, dispatch_branch + 1) != entry.source or !try preservesReceiverAlias(executable, dispatch, dispatch_branch, false) or !try precededByJump(executable, branches, dispatch)) continue;

        const section = (try elf.codeSectionAt(executable, entry.source)) orelse continue;
        const start = @max(section.address, entry.source -| 96);
        const prefix = (try elf.codeAt(executable, start)) orelse continue;
        const size: usize = @intCast(entry.source - start);
        const endbr = std.mem.lastIndexOf(u8, prefix[0..size], x86.ENDBR64) orelse continue;
        const prologue = start + endbr;
        if (branch_index.hasInteriorEntry(branches, prologue, entry.source + 1)) continue;
        if (try preservesReceiverAlias(executable, prologue, entry.source, true)) return true;
    }
    return false;
}

/// Follows the fallthrough path to its final conditional while tracking writes to the receiver registers.
fn preservesReceiverAlias(executable: []const u8, start: u64, end: u64, establish: bool) !bool {
    const code = (try elf.codeAt(executable, start)) orelse return false;
    if (end - start >= code.len) return false;
    const limit: usize = @intCast(end - start);
    const registers_mask = Gpr.rsi.mask() | Gpr.rbx.mask();
    var aliased = !establish;
    var offset: usize = 0;
    while (offset <= limit) {
        const instruction = decoder.decode(code[offset..], start + offset) catch return false;
        if (offset == limit) return aliased and instruction.flow == .conditional;
        if (instruction.flow != .next and instruction.flow != .conditional) return false;
        if (instruction.effects.registers_written & registers_mask != 0) {
            if (aliased or !std.mem.eql(u8, code[offset..][0..instruction.length], encoder.movRegToRm(.rbx, .rsi)))
                return false;
            aliased = true;
        }
        offset += instruction.length;
    }
    return false;
}

/// Verifies the frame slot, length and capacity checks for a CMOV-based branch.
fn frameGuard(code: []const u8, slot: u8, length: usize) bool {
    return code.len >= FRAME_BRANCH_OFFSET + 6 and std.mem.startsWith(u8, code, FRAME_MAX_LENGTH) and code[FRAME_MAX_LENGTH.len] == slot +% 8 and std.mem.startsWith(u8, code[FRAME_MAX_LENGTH.len + 1 ..], FRAME_MAX_COMPARE) and code[FRAME_MAX_OPERAND] == length - 1 and std.mem.startsWith(u8, code[FRAME_MAX_OPERAND + 1 ..], x86.JBE_REL32_PREFIX) and std.mem.startsWith(u8, code[FRAME_POINTER_OFFSET..], x86.MOV_RDX_RBP_DISP8_PREFIX) and code[FRAME_POINTER_OFFSET + x86.MOV_RDX_RBP_DISP8_PREFIX.len] == slot and std.mem.startsWith(
        u8,
        code[FRAME_POINTER_OFFSET + x86.MOV_RDX_RBP_DISP8_PREFIX.len + 1 ..],
        FRAME_DEFAULT_CAPACITY ++ x86.CMP_RDX_RBP_DISP32_PREFIX,
    ) and std.mem.readInt(i32, code[FRAME_LENGTH_OFFSET - 4 ..][0..4], .little) ==
        @as(i32, @as(i8, @bitCast(slot))) + 16 and std.mem.startsWith(u8, code[FRAME_LENGTH_OFFSET..], x86.LEA_RDI_RBX_DISP8_PREFIX) and code[FRAME_LENGTH_OFFSET + x86.LEA_RDI_RBX_DISP8_PREFIX.len] == length and std.mem.startsWith(u8, code[FRAME_CAPACITY_OFFSET..], x86.CMOVNE_RAX_RBP_DISP8_PREFIX) and code[FRAME_CAPACITY_OFFSET + x86.CMOVNE_RAX_RBP_DISP8_PREFIX.len] == slot +% 16 and std.mem.startsWith(u8, code[FRAME_CAPACITY_COMPARE_OFFSET..], FRAME_COMPARE_CAPACITY);
}

/// Finds the frame-based variant with a conditional capacity load and a copy through RDX.
fn findFrameMutation(
    mutate_cache: ?*MutatePrologueCache,
    allocator: std.mem.Allocator,
    executable: []const u8,
    strings: executable_layout.Section,
    ref: padding.Reference,
    original: []const u8,
    translation_len: usize,
    dictionary: *const Dictionary,
    index: *const intersections.Index,
) !?Candidate {
    if (original.len == 0 or ref.source < FRAME_SLOW_PREFIX or ref.file_offset < FRAME_SLOW_PREFIX) return null;
    const slow = ref.source - FRAME_SLOW_PREFIX;
    const offset = ref.file_offset - FRAME_SLOW_PREFIX;
    const code = executable[offset..];
    const call_offset = FRAME_SLOW_PREFIX + x86.RIP_LEA_SIZE + encoder.movRegToRm(.rdi, .r13).len;
    const exit_offset = call_offset + CALL_SIZE;
    if (code.len < exit_offset + JUMP_SIZE or !std.mem.startsWith(u8, code, x86.LEA_R13_RBP_DISP8_PREFIX) or !std.mem.startsWith(u8, code[FRAME_SLOW_LENGTH_LOAD..], encoder.movImm32Prefix(.r8))) return null;
    const slot = code[x86.LEA_R13_RBP_DISP8_PREFIX.len];
    if (slot < 0x80 or slot > 0xef) return null;
    const argument = FRAME_SLOW_LENGTH_LOAD + encoder.movImm32Prefix(.r8).len;
    if (std.mem.readInt(u32, code[argument..][0..4], .little) != original.len or !std.mem.startsWith(u8, code[argument + 4 ..], FRAME_SLOW_ARGUMENTS ++ encoder.leaRipPrefix(.rcx)) or !std.mem.startsWith(u8, code[FRAME_SLOW_PREFIX + x86.RIP_LEA_SIZE ..], encoder.movRegToRm(.rdi, .r13))) return null;
    const call = decoder.decode(code[call_offset..], slow + call_offset) catch return null;
    if (call.flow != .call or call.length != CALL_SIZE) return null;
    const mutate_target = call.branch_target orelse return null;
    if (!try isMutateTargetCached(mutate_cache, allocator, executable, mutate_target)) return null;
    const exit = decoder.decode(code[exit_offset..], slow + exit_offset) catch return null;
    if (exit.flow != .jump) return null;
    const rejoin = exit.branch_target orelse return null;
    if (rejoin >= slow or rejoin < ENCODING_WINDOW) return null;
    const final = (try elf.codeAt(executable, rejoin)) orelse return null;
    if (final.len < FRAME_FINAL_SIZE or !std.mem.startsWith(u8, final, x86.MOV_RAX_RBP_DISP8_PREFIX) or final[x86.MOV_RAX_RBP_DISP8_PREFIX.len] != slot or !std.mem.startsWith(u8, final[FRAME_FINAL_LENGTH_OFFSET..], x86.MOV_RBP_DISP8_R12_PREFIX) or final[FRAME_FINAL_NUL_OFFSET - 1] != slot +% 8 or !std.mem.startsWith(u8, final[FRAME_FINAL_NUL_OFFSET..], x86.MOV_BYTE_RAX_RBX_DISP8_IMM8_PREFIX) or final[FRAME_FINAL_SIZE - 2] != original.len or final[FRAME_FINAL_SIZE - 1] != 0) return null;

    const window_start = rejoin - ENCODING_WINDOW;
    const window = (try elf.codeAt(executable, window_start)) orelse return null;
    if (window.len < ENCODING_WINDOW) return null;
    var cursor: usize = 0;
    while (std.mem.indexOfPos(u8, window[0..ENCODING_WINDOW], cursor, FRAME_MAX_LENGTH)) |position| {
        cursor = position + 1;
        const guard = window[position..ENCODING_WINDOW];
        if (!frameGuard(guard, slot, original.len)) continue;
        const address = window_start + position;
        const branch = address + FRAME_BRANCH_OFFSET;
        if (!std.mem.startsWith(u8, guard[FRAME_BRANCH_OFFSET..], x86.JA_REL32_PREFIX)) continue;
        const jump = decoder.decode(guard[FRAME_BRANCH_OFFSET..], branch) catch continue;
        if (jump.branch_target != slow) continue;
        const after_branch = FRAME_BRANCH_OFFSET + jump.length;
        if (!std.mem.startsWith(u8, guard[after_branch..], encoder.addReg(.rdx, .rbx))) continue;
        const fast = after_branch + encoder.addReg(.rdx, .rbx).len;
        const copy = guard[fast..];
        if (copy.len < JUMP_SIZE or !validFastCopy(copy, address + fast, original.len, .rdx) or !try fastCopyWritesAreDead(
            allocator,
            executable,
            copy,
            rejoin,
            ref,
            translation_len,
            true,
        )) continue;
        if (index.touchesOtherOwner(address, @intCast(fast), ref.target) or index.touchesOtherOwner(slow, @intCast(exit_offset + exit.length), ref.target)) continue;

        var matches: std.ArrayList(assembled.Match) = .empty;
        defer matches.deinit(allocator);
        try assembled.scanCode(
            allocator,
            copy,
            address + fast,
            executable[strings.offset..][0..strings.size],
            strings.address,
            dictionary,
            &matches,
        );
        for (matches.items) |match| {
            if (match.base_register_slot != Gpr.rdx.slot() or match.displacement != 0 or !std.mem.eql(u8, match.text, original)) continue;
            return .{
                .ref = ref,
                .slow = slow,
                .slow_end = slow + exit_offset + exit.length,
                .guard = address,
                .guard_file_offset = @intFromPtr(guard.ptr) - @intFromPtr(executable.ptr),
                .branch = branch,
                .sso_exit = 0,
                .slow_exit = slow + exit_offset,
                .fast_copy = address + fast,
                .rejoin = rejoin,
                .frame = .{ .argument_file_offset = offset + argument },
            };
        }
    }
    return null;
}

const Guard = struct { assembly_offset: usize, copy_offset: usize, sso_exit: u64, branch: u64 };
const LOAD_SSO_CAPACITY = "\xba\x0f\x00\x00\x00";

/// Verifies the length-limit comparison that precedes this register-based append.
fn hasLimit(code: []const u8, length: usize, shape: GuardShape) bool {
    const prefix = shape.limit();
    return code.len == shape.limitSize() and prefix.len != 0 and length != 0 and std.mem.startsWith(u8, code, prefix) and code[prefix.len] == length - 1 and std.mem.startsWith(u8, code[prefix.len + 1 ..], x86.JBE_REL32_PREFIX);
}

/// Verifies the heap/SSO capacity join and the branch to the matching slow block.
fn matchGuard(
    executable: []const u8,
    code: []const u8,
    address: u64,
    slow: u64,
    length: usize,
    shape: GuardShape,
) !?Guard {
    const head = shape.head();
    const sso_compare = shape.ssoCheck();
    const capacity = switch (shape) {
        .rbx => RBX_CHECK_CAPACITY,
        .rsi_indexed => RSI_INDEXED_CAPACITY,
        else => CHECK_CAPACITY,
    };
    const destination = if (shape == .rbx) encoder.addReg(.rax, .rsi) else encoder.addReg(.rax, .rbx);
    const sso_check = head.len + 1;
    const compare_offset = sso_check + sso_compare.len + 4 + 4;
    const branch_offset = compare_offset + 3;
    if (code.len < branch_offset + 2 or code[head.len] != length or !std.mem.startsWith(u8, code[sso_check..], sso_compare) or !std.mem.startsWith(u8, code[compare_offset - 4 ..], capacity)) return null;
    const sso_jump = decoder.decode(code[sso_check + 3 ..], address + sso_check + 3) catch return null;
    const sso = sso_jump.branch_target orelse return null;
    const sso_code = (try elf.codeAt(executable, sso)) orelse return null;
    if (!std.mem.startsWith(u8, sso_code, LOAD_SSO_CAPACITY)) return null;
    const sso_exit = sso + LOAD_SSO_CAPACITY.len;
    const sso_back = decoder.decode(sso_code[LOAD_SSO_CAPACITY.len..], sso_exit) catch return null;
    if (sso_back.flow != .jump or sso_back.branch_target != address + compare_offset) return null;

    const branch = code[branch_offset..];
    if (branch[0] != 0x77 and !std.mem.startsWith(u8, branch, x86.JA_REL32_PREFIX)) return null;
    const instruction = decoder.decode(branch, address + branch_offset) catch return null;
    if (instruction.branch_target != slow) return null;
    const fallthrough_offset = branch_offset + instruction.length;
    const fallthrough = code[fallthrough_offset..];
    const destination_offset = if (shape == .rsi_indexed)
        @as(usize, 0)
    else
        fastDestinationOffset(fallthrough, destination) orelse return null;
    const destination_length = if (shape == .rsi_indexed) @as(usize, 0) else destination.len;
    return .{
        .assembly_offset = fallthrough_offset + (if (destination_offset == 0) destination_length else 0),
        .copy_offset = fallthrough_offset + destination_offset + destination_length,
        .sso_exit = sso_exit,
        .branch = address + branch_offset,
    };
}

/// Allows the compiler to load a literal fragment before computing the destination.
fn fastDestinationOffset(code: []const u8, destination: []const u8) ?usize {
    const offset: usize = if (std.mem.startsWith(u8, code, encoder.movImm64Prefix(.rcx)))
        encoder.movImm64Prefix(.rcx).len + @sizeOf(u64)
    else if (std.mem.startsWith(u8, code, encoder.movImm64Prefix(.rdi)))
        encoder.movImm64Prefix(.rdi).len + @sizeOf(u64)
    else if (std.mem.startsWith(u8, code, x86.MOVDQA_XMM0_RIP_PREFIX))
        x86.MOVDQA_XMM0_RIP_PREFIX.len + @sizeOf(i32)
    else
        0;
    if (code.len < offset + destination.len + JUMP_SIZE or !std.mem.startsWith(u8, code[offset..], destination)) return null;
    return offset;
}

test "elf_branch_mutation: accepts a fragment load before the destination add" {
    const tail = encoder.addReg(.rax, .rbx) ++ "\x48\x89\x08\x90\x90";
    try std.testing.expectEqual(@as(?usize, 0), fastDestinationOffset(tail, encoder.addReg(.rax, .rbx)));
    try std.testing.expectEqual(
        @as(?usize, 10),
        fastDestinationOffset(encoder.movImm64Prefix(.rcx) ++ "fragment" ++ tail, encoder.addReg(.rax, .rbx)),
    );
    try std.testing.expectEqual(@as(?usize, 8), fastDestinationOffset(x86.MOVDQA_XMM0_RIP_PREFIX ++
        "\x00\x00\x00\x00" ++ tail, encoder.addReg(.rax, .rbx)));
    try std.testing.expect(fastDestinationOffset(encoder.movImm64Prefix(.rcx) ++ "fragment", encoder.addReg(.rax, .rbx)) == null);
}

const FAST_COPY_PADDING = [_][]const u8{
    x86.NOP_1_BYTE,
    x86.NOP_2_BYTES,
    x86.NOP_3_BYTES,
    x86.NOP_4_BYTES,
    x86.NOP_5_BYTES,
    x86.NOP_6_BYTES,
};

/// Checks a complete alignment NOP at a decoded instruction boundary.
fn isFastCopyPadding(code: []const u8) bool {
    for (FAST_COPY_PADDING) |nop| {
        if (std.mem.eql(u8, code, nop)) return true;
    }
    return false;
}

/// Limits discarded instructions to data movement into the copy buffer or volatile registers.
fn validFastInstructions(code: []const u8, address: u64, length: usize) bool {
    return validFastCopy(code, address, length, .rax);
}

/// Validates discarded fast-path instructions against the verified destination register.
fn validFastCopy(code: []const u8, address: u64, length: usize, base_register: Gpr) bool {
    var cursor: usize = 0;
    while (cursor < code.len) {
        const instruction = decoder.decode(code[cursor..], address + cursor) catch return false;
        if (isFastCopyPadding(code[cursor..][0..instruction.length])) {
            cursor += instruction.length;
            continue;
        }
        const effects = instruction.effects;
        if (instruction.flow != .next or effects.registers_written & (~FAST_COPY_SCRATCH_MASK | base_register.mask()) != 0)
            return false;
        if (effects.writes_memory) {
            if (effects.memory_base != base_register.slot() or effects.displacement < 0 or effects.displacement + effects.memory_width > length or !(effects.immediate_source or effects.source_register != 0 or instruction.vector.store_register != 0)) return false;
        } else if (instruction.vector.load_register == 0 and !(effects.destination_register != 0 and effects.immediate_source)) return false;
        cursor += instruction.length;
    }
    return true;
}

/// Requires every continuation to discard the registers changed by the original copy or its replacement.
fn fastCopyWritesAreDead(
    allocator: std.mem.Allocator,
    executable: []const u8,
    fast: []const u8,
    rejoin: u64,
    ref: padding.Reference,
    translation_len: usize,
    frame: bool,
) !bool {
    const scalar = translation_len + 1 < copied.PAYLOAD_SIZE;
    var general: u16 = if (scalar) Gpr.rcx.mask() else 0;
    var vector: u32 = if (scalar) 0 else registers.Xmm.xmm0.mask();
    if (frame) general |= Gpr.rax.mask();
    var offset: usize = 0;
    while (offset < fast.len) {
        const step = decoder.decode(fast[offset..], rejoin - fast.len + offset) catch return false;
        general |= step.effects.registers_written;
        vector |= step.vector.written;
        offset += step.length;
    }

    return areDeadAtRejoin(
        allocator,
        null,
        executable,
        rejoin,
        ref,
        general,
        vector,
    );
}

/// Emits one immediate store per byte without borrowing another register.
fn writeImmediateCopy(comptime base: Gpr, code: []u8, translation: []const u8) void {
    const short = @min(translation.len, @as(usize, std.math.maxInt(i8)) + 1);
    const short_store = encoder.movByteImmediateSize(base, i8);
    const wide_store = encoder.movByteImmediateSize(base, i32);
    for (translation[0..short], 0..) |byte, index| {
        const store = encoder.movByteImmediate(base, @as(i8, @intCast(index)), byte);
        @memcpy(code[index * short_store ..][0..short_store], &store);
    }
    const wide = code[short * short_store ..];
    for (translation[short..], 0..) |byte, index| {
        const store = encoder.movByteImmediate(base, @as(i32, @intCast(short + index)), byte);
        @memcpy(wide[index * wide_store ..][0..wide_store], &store);
    }
}

/// Returns the displacement for the original vector load replayed in the stub.
fn mirrorLoadDisplacement(stub: u64, target: u64) ?i32 {
    return std.math.cast(i32, @as(i128, target) - stub - STACK_MIRROR_VECTOR_LOAD_SIZE);
}

/// Checks every displacement written by a fixed-width mirror in the final ELF layout.
pub fn canWriteMirror(candidate: Candidate, stub: u64, payload: u64) bool {
    const mirror = candidate.mirror orelse return true;
    if (mirror.load_target) |target| {
        if (mirrorLoadDisplacement(stub, target) == null) return false;
    }
    const exit = std.math.add(u64, stub, mirror.span + mirror.overwriteSize()) catch return false;
    return encoder.nearJumpDisplacement(candidate.fast_copy, stub) != null and encoder.nearJumpDisplacement(exit, candidate.rejoin) != null and encoder.ripLeaDisplacement(candidate.ref.source, payload) != null;
}

/// Replays the final original vector load and store, then overwrites the proven literal width.
fn writeStackMirror(
    executable: []u8,
    candidate: Candidate,
    mirror: StackMirror,
    translation: []const u8,
    stub: executable_layout.Section,
) !void {
    const offset = candidate.guard_file_offset + @as(usize, @intCast(candidate.fast_copy - candidate.guard));
    const original = executable[offset..][0..mirror.span];
    const code = executable[stub.offset..][0..stub.size];
    @memcpy(code[0..mirror.span], original);
    if (mirror.load_target) |load_target| {
        const displacement = mirrorLoadDisplacement(stub.address, load_target) orelse
            return error.InvalidStringReference;
        std.mem.writeInt(i32, code[x86.MOVDQA_XMM0_RIP_PREFIX.len..][0..4], displacement, .little);
    }
    if (mirror.destination == .rdx)
        writeImmediateCopy(.rdx, code[mirror.span..], translation)
    else
        writeImmediateCopy(.rax, code[mirror.span..], translation);
    const exit = mirror.span + mirror.overwriteSize();
    try copied.writeJump(code[exit..][0..JUMP_SIZE], stub.address + exit, candidate.rejoin);
    try copied.writeJump(original[0..JUMP_SIZE], candidate.fast_copy, stub.address);
    @memset(original[JUMP_SIZE..], x86.NOP_OPCODE);
}

/// Emits the indexed copy and a private finalization entry shared by the translated fast and slow paths.
fn writeIndexedPayload(
    code: []u8,
    address: u64,
    translation: []const u8,
    rejoin: u64,
) !u64 {
    writeImmediateCopy(.rax, code, translation);
    const final_offset = translation.len * BYTE_STORE_SIZE;
    const final = code[final_offset..][0..INDEXED_FINAL_SIZE];
    @memcpy(final[0..RSI_INDEXED_FINALIZE.len], RSI_INDEXED_FINALIZE);
    final[RSI_INDEXED_FINALIZE.len] = @intCast(translation.len);
    final[RSI_INDEXED_FINALIZE.len + 1] = 0;
    const jump = final_offset + INDEXED_FINAL_SIZE;
    try copied.writeJump(code[jump..][0..JUMP_SIZE], address + jump, rejoin + INDEXED_FINAL_SIZE);
    return address + final_offset;
}

/// Updates both paths and installs a bounded copy at the fast-path entry.
pub fn write(
    executable: []u8,
    candidate: Candidate,
    target: u64,
    translation: []const u8,
    stub: executable_layout.Section,
) !void {
    if (candidate.mirror) |mirror| {
        try writeStackMirror(
            executable,
            candidate,
            mirror,
            translation,
            stub,
        );
        const ref = candidate.ref;
        return encoder.redirectRipLea(
            executable,
            executable[ref.file_offset..][0..ref.code_remaining],
            ref.source,
            ref.file_offset,
            ref.target,
            target,
        );
    }
    const length: u32 = @intCast(translation.len);
    if (candidate.general) |general| {
        const offset = candidate.guard_file_offset;
        const copy_offset = offset + @as(usize, @intCast(candidate.fast_copy - candidate.guard));
        const copy_len: usize = if (general.fast_copy_len > 0)
            general.fast_copy_len
        else
            @intCast(candidate.rejoin - candidate.fast_copy);
        const copy = executable[copy_offset..][0..copy_len];
        const private_len: usize = general.private_rejoin_len;
        const copy_target = if (private_len > 0)
            stub.address + stub.size - private_len - JUMP_SIZE
        else
            candidate.rejoin;
        const body_end = if (private_len > 0) stub.size - private_len - JUMP_SIZE else stub.size;
        if (general.preserve_registers) {
            copied.writePreservedPush(executable[stub.offset..][0..copied.PRESERVED_PUSH_LEN]);
            const setup_len = general.writeStubSetup(executable[stub.offset + copied.PRESERVED_PUSH_LEN ..][0 .. body_end - copied.PRESERVED_PUSH_LEN]);
            const body_offset = stub.offset + copied.PRESERVED_PUSH_LEN + setup_len;
            const stub_body = executable[body_offset..][0 .. body_end - copied.PRESERVED_PUSH_LEN - setup_len];
            try copied.writePreservedPayloadCopy(
                stub_body,
                stub.address + copied.PRESERVED_PUSH_LEN + setup_len,
                target,
                length,
                copy_target,
            );
        } else {
            const setup_len = general.writeStubSetup(executable[stub.offset..][0..body_end]);
            const stub_body = executable[stub.offset + setup_len ..][0 .. body_end - setup_len];
            try copied.writePayloadCopy(
                stub_body,
                stub.address + setup_len,
                target,
                length,
                copy_target,
            );
        }
        try copied.writeJump(copy[0..JUMP_SIZE], candidate.fast_copy, stub.address);
        @memset(copy[JUMP_SIZE..], x86.NOP_OPCODE);
        executable[general.new_len_disp_file_offset] = @intCast(length);
        if (private_len > 0) {
            const finish_off = stub.offset + body_end;
            @memcpy(executable[finish_off..][0..private_len], executable[general.rejoin_file_offset..][0..private_len]);
            const nul_rel = general.rejoin_nul_disp_file_offset - general.rejoin_file_offset;
            executable[finish_off + nul_rel] = @intCast(length);
            try copied.writeJump(executable[finish_off + private_len ..][0..JUMP_SIZE], copy_target + private_len, general.rejoin_end);
            const slow_exit_slice = (try elf.codeAt(executable, candidate.slow_exit)) orelse return error.InvalidStringReference;
            const slow_exit_off = @intFromPtr(slow_exit_slice.ptr) - @intFromPtr(executable.ptr);
            try copied.writeJump(executable[slow_exit_off..][0..JUMP_SIZE], candidate.slow_exit, copy_target);
        } else {
            executable[general.rejoin_nul_disp_file_offset] = @intCast(length);
        }
        if (general.limit_imm_file_offset) |limit_off| executable[limit_off] = @intCast(length - 1);
        std.mem.writeInt(u32, executable[general.argument_file_offset..][0..4], length, .little);
        const ref = candidate.ref;
        return encoder.redirectRipLea(
            executable,
            executable[ref.file_offset..][0..ref.code_remaining],
            ref.source,
            ref.file_offset,
            ref.target,
            target,
        );
    }
    const offset = candidate.guard_file_offset;
    const copy_offset = offset + @as(usize, @intCast(candidate.fast_copy - candidate.guard));
    const rejoin_offset = offset + @as(usize, @intCast(candidate.rejoin - candidate.guard));
    const copy = executable[copy_offset..rejoin_offset];
    const setup = candidate.stubSetup();
    const register_setup = setup.len;
    @memcpy(executable[stub.offset..][0..register_setup], setup);
    const stub_body = executable[stub.offset + register_setup ..][0 .. stub.size - register_setup];
    const stub_address = stub.address + register_setup;
    if (candidate.shape == .rsi_indexed) {
        const finish = try writeIndexedPayload(stub_body, stub_address, translation, candidate.rejoin);
        const exit_file = candidate.ref.file_offset + x86.RIP_LEA_SIZE + CALL_SIZE;
        try copied.writeJump(executable[exit_file..][0..JUMP_SIZE], candidate.slow_exit, finish);
    } else {
        try copied.writePayloadCopy(
            stub_body,
            stub_address,
            target,
            length,
            candidate.rejoin,
        );
    }
    try copied.writeJump(copy[0..JUMP_SIZE], candidate.fast_copy, stub.address);
    @memset(copy[JUMP_SIZE..], x86.NOP_OPCODE);
    const operand = if (candidate.frame) |frame| blk: {
        executable[offset + FRAME_MAX_OPERAND] = @intCast(length - 1);
        executable[offset + FRAME_LENGTH_OFFSET + x86.LEA_RDI_RBX_DISP8_PREFIX.len] = @intCast(length);
        executable[rejoin_offset + FRAME_FINAL_SIZE - 2] = @intCast(length);
        break :blk frame.argument_file_offset;
    } else blk: {
        const limit_size = candidate.shape.limitSize();
        if (limit_size != 0)
            executable[offset - limit_size + candidate.shape.limit().len] = @intCast(length - 1);
        if (candidate.shape == .rbx) {
            executable[offset + RBX_CHECK_HEAD.len] = @intCast(length);
            executable[rejoin_offset + RBX_FINALIZE.len] = @intCast(length);
            break :blk candidate.ref.file_offset - RBX_SLOW_SETUP.len - @sizeOf(u32);
        }
        executable[offset + candidate.shape.head().len] = @intCast(length);
        if (candidate.shape != .rsi_indexed)
            executable[rejoin_offset + candidate.shape.finalize().len] = @intCast(length);
        break :blk candidate.ref.file_offset - SLOW_SIZE + encoder.movImm32Prefix(.r8).len;
    };
    std.mem.writeInt(u32, executable[operand..][0..4], length, .little);
    const ref = candidate.ref;
    try encoder.redirectRipLea(
        executable,
        executable[ref.file_offset..][0..ref.code_remaining],
        ref.source,
        ref.file_offset,
        ref.target,
        target,
    );
}

test "elf_branch_mutation: checks incoming edges to both copy paths" {
    const candidate: Candidate = .{
        .ref = undefined,
        .slow = 0x2000,
        .slow_end = 0x2020,
        .guard = 0x1000,
        .guard_file_offset = 0,
        .branch = 0x1000 + BRANCH_OFFSET,
        .sso_exit = 0x2050,
        .slow_exit = 0x201a,
        .fast_copy = 0x1020,
        .rejoin = 0x1040,
    };
    try std.testing.expect(!candidate.blocksBranch(candidate.branch, candidate.slow));
    try std.testing.expect(!candidate.blocksBranch(candidate.slow_exit, candidate.rejoin));
    try std.testing.expect(!candidate.blocksBranch(candidate.sso_exit, candidate.guard + CMP_OFFSET));
    try std.testing.expect(candidate.blocksBranch(0x3000, candidate.slow));
    try std.testing.expect(candidate.blocksBranch(0x3000, candidate.rejoin));
    try std.testing.expect(candidate.blocksBranch(0x3000, candidate.fast_copy));
    try std.testing.expect(candidate.blocksBranch(0x3000, candidate.sso_exit - LOAD_SSO_CAPACITY.len));
}

test "elf_branch_mutation: fast copy rejects modifications outside the destination" {
    const store = "\xc7\x40\x10tail";
    try std.testing.expect(validFastInstructions(store, 0, 20));
    try std.testing.expect(validFastInstructions(store ++ x86.NOP_5_BYTES, 0, 20));
    try std.testing.expect(!validFastInstructions(store ++ "\x48\x87\xc8", 0, 20));
    try std.testing.expect(!validFastInstructions(store, 0, 19));
    try std.testing.expect(!validFastInstructions("\x48\x89\xd0" ++ store, 0, 20));
    try std.testing.expect(!validFastInstructions("\xb8\x00\x00\x00\x00" ++ store, 0, 20));
}

test "elf_branch_mutation: cached RBP guard checks the original length limit" {
    const code = RBP_CACHED_LIMIT ++ "\x06" ++ x86.JBE_REL32_PREFIX ++ "\x00\x00\x00\x00";
    try std.testing.expect(hasLimit(code, 7, .rbp_cached));
    try std.testing.expect(!hasLimit(code, 8, .rbp_cached));
    try std.testing.expect(!hasLimit(code[1..], 7, .rbp_cached));
    try std.testing.expect(!hasLimit(code, 7, .rbx));
}

test "elf_branch_mutation: frame guard checks the size and all object offsets" {
    const code = FRAME_MAX_LENGTH ++ "\x88" ++ FRAME_MAX_COMPARE ++ "\x16" ++
        x86.JBE_REL32_PREFIX ++ "\x00\x00\x00\x00" ++ x86.MOV_RDX_RBP_DISP8_PREFIX ++ "\x80" ++
        FRAME_DEFAULT_CAPACITY ++ x86.CMP_RDX_RBP_DISP32_PREFIX ++ "\x90\xff\xff\xff" ++
        x86.LEA_RDI_RBX_DISP8_PREFIX ++ "\x17" ++ x86.CMOVNE_RAX_RBP_DISP8_PREFIX ++ "\x90" ++ FRAME_COMPARE_CAPACITY ++
        x86.JA_REL32_PREFIX ++ "\x00\x00\x00\x00";
    try std.testing.expect(frameGuard(code, 0x80, 23));
    try std.testing.expect(!frameGuard(code, 0x80, 24));
    try std.testing.expect(!frameGuard(code, 0x90, 23));
    var wrong_comparison = code.*;
    wrong_comparison[FRAME_LENGTH_OFFSET - 4] = 0x08;
    try std.testing.expect(!frameGuard(&wrong_comparison, 0x80, 23));
    var wrong_capacity = code.*;
    wrong_capacity[FRAME_CAPACITY_OFFSET + x86.CMOVNE_RAX_RBP_DISP8_PREFIX.len] ^= 1;
    try std.testing.expect(!frameGuard(&wrong_capacity, 0x80, 23));
    try std.testing.expect(!validFastCopy("\x31\xd2", 0, 23, .rdx));
}

test "elf_branch_mutation: rejects a continuation that observes a discarded register write" {
    const fixture = @import("elf_fixture.zig");
    var bytes: [768]u8 = undefined;
    // 0x1014: mov rax, r10; ret
    // 0x1018: mov r10d, 1; mov rax, r10; ret
    const fn_code =
        "\x4c\x89\xd0\xc3" ++
        "\x41\xba\x01\x00\x00\x00\x4c\x89\xd0\xc3";
    try fixture.buildCStringCandidate(&bytes, fn_code, false, false);

    var cfg1 = (try function_cfg.build(std.testing.allocator, &bytes, 0x1014)).?;
    defer cfg1.deinit(std.testing.allocator);
    try std.testing.expect(!cfg1.areDeadFrom(
        std.testing.allocator,
        null,
        &bytes,
        0x1014,
        Gpr.r10.mask(),
        0,
        0,
    ));

    var cfg2 = (try function_cfg.build(std.testing.allocator, &bytes, 0x1018)).?;
    defer cfg2.deinit(std.testing.allocator);
    try std.testing.expect(cfg2.areDeadFrom(
        std.testing.allocator,
        null,
        &bytes,
        0x1018,
        Gpr.r10.mask(),
        0,
        0,
    ));
}

test "elf_branch_mutation: return discards scratch registers but preserves return values" {
    const fixture = @import("elf_fixture.zig");
    var bytes: [768]u8 = undefined;
    try fixture.buildCStringCandidate(&bytes, "\xc3", false, false);
    var cfg = (try function_cfg.build(std.testing.allocator, &bytes, 0x1014)).?;
    defer cfg.deinit(std.testing.allocator);
    try std.testing.expect(cfg.areDeadFrom(
        std.testing.allocator,
        null,
        &bytes,
        0x1014,
        Gpr.rcx.mask() | Gpr.rdi.mask(),
        0,
        0,
    ));
    try std.testing.expect(!cfg.areDeadFrom(
        std.testing.allocator,
        null,
        &bytes,
        0x1014,
        Gpr.rdx.mask(),
        0,
        0,
    ));
    try std.testing.expect(!cfg.areDeadFrom(
        std.testing.allocator,
        null,
        &bytes,
        0x1014,
        0,
        registers.Xmm.xmm0.mask(),
        0,
    ));
}

test "elf_branch_mutation: verifies the receiver alias through the indexed append dispatch" {
    const fixture = @import("elf_fixture.zig");
    var bytes: [768]u8 = undefined;
    try fixture.buildCStringCandidate(&bytes, "", false, false);
    const code = bytes[544..][0..0x22];
    @memset(code, x86.NOP_OPCODE);
    const prologue = x86.ENDBR64 ++
        encoder.movRegToRm(.rbx, .rsi) ++ // mov rbx, rsi
        "\x75\x07"; // jne 0x1010
    @memcpy(code[0..prologue.len], prologue);
    @memcpy(code[0x0e..0x10], "\xeb\xf0"); // jmp 0x1000
    const dispatch =
        "\x41\xf6\xc0\x01" ++ // test r8b, 1
        "\x75\x0a"; // jne 0x1020
    @memcpy(code[0x10..][0..dispatch.len], dispatch);
    @memcpy(code[0x1e..0x20], "\xeb\xe0"); // jmp 0x1000
    const branches = [_]branch_index.DirectBranch{
        .{ .source = 0x100e, .target = 0x1000 },
        .{ .source = 0x101e, .target = 0x1000 },
        .{ .source = 0x1007, .target = 0x1010 },
        .{ .source = 0x1014, .target = 0x1020 },
    };
    try std.testing.expect(try hasIndexedReceiverAlias(&bytes, &branches, 0x1020));
    @memcpy(code[0x0d..0x10], "\xeb\xf1" ++ x86.NOP_1_BYTE); // jmp 0x1000; nop
    var padded = branches;
    padded[0].source = 0x100d;
    try std.testing.expect(try hasIndexedReceiverAlias(&bytes, &padded, 0x1020));
    const padding_entry = padded[0..2].* ++ [_]branch_index.DirectBranch{
        .{ .source = 0x1030, .target = 0x100f },
    } ++ padded[2..].*;
    try std.testing.expect(!try hasIndexedReceiverAlias(&bytes, &padding_entry, 0x1020));
    @memcpy(code[0x0e..0x10], "\xeb\xf0"); // jmp 0x1000
    const extra_entry = branches[0..3].* ++ [_]branch_index.DirectBranch{
        .{ .source = 0x1030, .target = 0x1014 },
        branches[3],
    };
    try std.testing.expect(!try hasIndexedReceiverAlias(&bytes, &extra_entry, 0x1020));
    @memcpy(code[0x10..0x14], "\x31\xdb" ++ x86.NOP_2_BYTES); // xor ebx, ebx; nop
    try std.testing.expect(!try hasIndexedReceiverAlias(&bytes, &branches, 0x1020));
}

test "elf_branch_mutation: accepts short JA and an unpadded indexed dword copy" {
    const fixture = @import("elf_fixture.zig");
    var bytes: [768]u8 = undefined;
    try fixture.buildCStringCandidate(&bytes, "", false, false);
    const address = 0x1000;
    const slow = address + 0x30;
    const sso_offset = 0x40;
    const code = bytes[544..][0..0x50];
    const head =
        RSI_INDEXED_HEAD ++ "\x04" ++ // lea r12, [rbp+4]
        CHECK_SSO ++ "\x00\x00\x00\x00" ++ // cmp rdx, rax; je sso
        RSI_INDEXED_CAPACITY; // mov rdx, [rsi+0x10]; cmp r12, rdx
    const branch = head.len;
    const indexed_copy = x86.MOV_DWORD_RAX_RBP_IMM32_PREFIX ++ "yarn"; // mov dword ptr [rax+rbp], 0x6e726179
    const copy_start = branch + 2;
    const rejoin = copy_start + indexed_copy.len;
    @memcpy(code[0..head.len], head);
    const sso_jump = RSI_INDEXED_HEAD.len + 1 + 3;
    try encoder.writeNearConditionalJump(
        .equal,
        code[sso_jump..][0..x86.NEAR_CONDITIONAL_JUMP_SIZE],
        address + sso_jump,
        address + sso_offset,
    );
    code[branch] = 0x77; // ja rel8
    code[branch + 1] = @intCast(slow - (address + copy_start));
    @memcpy(code[copy_start..rejoin], indexed_copy);
    @memcpy(code[sso_offset..][0..LOAD_SSO_CAPACITY.len], LOAD_SSO_CAPACITY);
    const sso_return = sso_offset + LOAD_SSO_CAPACITY.len;
    try encoder.writeNearJump(
        code[sso_return..][0..JUMP_SIZE],
        address + sso_return,
        address + branch - 3,
    );

    const guard = (try matchGuard(
        &bytes,
        code[0..rejoin],
        address,
        slow,
        4,
        .rsi_indexed,
    )).?;
    try std.testing.expectEqual(@as(usize, copy_start), guard.copy_offset);
    try std.testing.expect(matchesIndexedDword(code[guard.copy_offset..rejoin], "yarn"));
    try std.testing.expect(!matchesIndexedDword(code[guard.copy_offset .. rejoin - 1], "yarn"));
}

test "elf_branch_mutation: indexed dword copy must match all four original bytes" {
    const copy = x86.MOV_DWORD_RAX_RBP_IMM32_PREFIX ++ "yarn" ++ x86.NOP_5_BYTES;
    try std.testing.expect(matchesIndexedDword(copy, "yarn"));
    try std.testing.expect(!matchesIndexedDword(copy, "yars"));
    try std.testing.expect(!matchesIndexedDword(copy ++ "\xc3", "yarn"));
}

test "elf_branch_mutation: indexed append finalizes in the stub and skips the original shared stores" {
    const length = 5;
    const size = length * BYTE_STORE_SIZE + INDEXED_FINAL_SIZE + JUMP_SIZE;
    var code: [size]u8 = undefined;
    const start = 0x1000;
    const rejoin = 0x2000;
    const finish = try writeIndexedPayload(&code, start, "abcde", rejoin);
    const final_offset = finish - start;
    try std.testing.expectEqual(@as(usize, length * BYTE_STORE_SIZE), final_offset);
    const final = RSI_INDEXED_FINALIZE ++ "\x05\x00";
    try std.testing.expectEqualSlices(u8, final, code[final_offset..][0..final.len]);
    const jump_offset = final_offset + final.len;
    const jump = try decoder.decode(code[jump_offset..], start + jump_offset);
    try std.testing.expectEqual(@as(?u64, rejoin + INDEXED_FINAL_SIZE), jump.branch_target);
}

test "elf_branch_mutation: mirrors a bounded fast copy after its final vector load and store" {
    const last_load = x86.MOVDQA_XMM0_RIP_PREFIX ++ "\x00\x00\x00\x00"; // movdqa xmm0, [rip]
    const store = "\x0f\x11\x40\x10"; // movups [rax+16], xmm0
    const fast = encoder.addReg(.rax, .r13) ++ last_load ++ store;
    const hook = stackMirrorHook(fast, 0x1000, 32, .rax).?;
    try std.testing.expectEqual(encoder.addReg(.rax, .r13).len, hook.offset);
    try std.testing.expectEqual(@as(?u64, 0x1000 + encoder.addReg(.rax, .r13).len + last_load.len), hook.load_target);
    const scalar = "\xc6\x40\x20x"; // mov byte ptr [rax+32], 'x'
    const interleaved = encoder.addReg(.rax, .r13) ++ last_load ++ scalar ++ store;
    try std.testing.expectEqual(hook.offset, stackMirrorHook(interleaved, 0x1000, 33, .rax).?.offset);
    try std.testing.expect(stackMirrorHook(fast, 0x1000, 31, .rax) == null);
    try std.testing.expect(stackMirrorHook(last_load ++ store, 0x1000, 32, .rax) == null);
    try std.testing.expect(stackMirrorHook(fast ++ "\xc3", 0x1000, 32, .rax) == null); // ret
}

test "elf_branch_mutation: mirrors scalar stack appends without relocating RIP operands" {
    const fast =
        "\x48\xb8abcdefgh" ++ // movabs rax, 0x6867666564636261
        encoder.addReg(.rdx, .r13) ++ // add rdx, r13
        "\x48\x89\x02" ++ // mov [rdx], rax
        "\xc6\x42\x08i"; // mov byte [rdx+8], 'i'
    const hook = stackMirrorHook(fast, 0x1000, 9, .rdx).?;
    try std.testing.expectEqual(@as(usize, 0), hook.offset);
    try std.testing.expectEqual(@as(?u64, null), hook.load_target);
    try std.testing.expect(stackMirrorHook(fast, 0x1000, 8, .rdx) == null);
    try std.testing.expect(stackMirrorHook(fast, 0x1000, 9, .rax) == null);
    const wide: StackMirror = .{ .width = 139, .load_target = null, .span = 0 };
    try std.testing.expectEqual(128 * BYTE_STORE_SIZE + 11 * WIDE_BYTE_STORE_SIZE, wide.overwriteSize());
}

test "elf_branch_mutation: general mutation matches [rbp-disp32] append with _M_mutate" {
    const fixture = @import("elf_fixture.zig");
    const rel32 = "\x00\x00\x00\x00";
    // Pad before rejoin so rejoin >= ENCODING_WINDOW (128).
    const pad: [100]u8 = @splat(0x90);
    const guard =
        "\x48\x8b\x8d\x58\xfe\xff\xff" ++ // mov rcx, [rbp-0x1a8]
        "\x4d\x8d\x75\x18" ++ // lea r14, [r13+0x18]
        "\x48\x8b\x01" ++ // mov rax, [rcx]
        "\x48\x8d\x51\x10" ++ // lea rdx, [rcx+0x10]
        "\x48\x39\xd0" ++ // cmp rax, rdx
        "\x0f\x84" ++ rel32 ++ // je sso
        "\x48\x8b\x51\x10" ++ // mov rdx, [rcx+0x10]
        "\x49\x39\xd6" ++ // cmp r14, rdx
        "\x0f\x87" ++ rel32; // ja slow
    const fast =
        "\x4c\x01\xe8" ++ // add rax, r13
        "\x48\xbe" ++ "12345678" ++ // movabs rsi, ...
        "\x48\x89\x30" ++ // mov [rax], rsi
        "\x48\x89\x70\x08" ++ // mov [rax+8], rsi
        "\x48\x89\x70\x10"; // mov [rax+16], rsi
    const rejoin_code =
        "\x48\x8b\x8d\x58\xfe\xff\xff" ++ // mov rcx, [rbp-0x1a8]
        "\x48\x8b\x01" ++ // mov rax, [rcx]
        "\x4c\x89\x71\x08" ++ // mov [rcx+0x8], r14
        "\x42\xc6\x44\x28\x18\x00" ++ // mov byte [rax+r13*1+0x18], 0x0
        "\x66\x0f\x6f\x05\x00\x00\x00\x00" ++ // movdqa xmm0, [rip+0]
        "\xc3"; // ret
    const slow_code =
        "\x48\x8b\xbd\x58\xfe\xff\xff" ++ // mov rdi, [rbp-0x1a8]
        "\x41\xb8\x18\x00\x00\x00" ++ // mov r8d, 0x18
        "\x31\xd2" ++ // xor edx, edx
        "\x4c\x89\xee" ++ // mov rsi, r13
        "\x48\x8d\x0d" ++ rel32 ++ // lea rcx, [rip+...]
        "\xe8" ++ rel32 ++ // call _M_mutate
        "\xe9" ++ rel32; // jmp rejoin
    const sso_code = "\xba\x0f\x00\x00\x00\xe9" ++ rel32; // mov edx, 0xf; jmp sso_return
    const body = pad ++ guard ++ fast ++ rejoin_code ++ slow_code ++ sso_code ++ padding.ELF_CONSUMER;

    var bytes: [1024]u8 = @splat(0);
    try fixture.buildCStringCandidate(&bytes, body, false, false);
    const base: u64 = 0x1014;
    const code = bytes[564..][0..body.len];
    const guard_off = pad.len;
    const ja_off = guard_off + guard.len - 6;
    const fast_off = guard_off + guard.len;
    const rejoin_off = fast_off + fast.len;
    const slow_off = rejoin_off + rejoin_code.len;
    const lea_off = slow_off + 18;
    const call_off = lea_off + 7;
    const exit_off = call_off + 5;
    const sso_off = slow_off + slow_code.len;
    const mutate_off = sso_off + sso_code.len;
    const je_off = guard_off + 21;
    const sso_ret_off = guard_off + 27 + 4;

    try encoder.writeNearConditionalJump(.equal, code[je_off..][0..6], base + je_off, base + sso_off);
    try encoder.writeNearConditionalJump(.above, code[ja_off..][0..6], base + ja_off, base + slow_off);
    try copied.writeJump(code[exit_off..][0..5], base + exit_off, base + rejoin_off);
    try copied.writeJump(code[sso_off + 5 ..][0..5], base + sso_off + 5, base + sso_ret_off);
    const call_rel: i32 = @intCast(@as(i64, @intCast(mutate_off)) - @as(i64, @intCast(call_off + 5)));
    std.mem.writeInt(i32, code[call_off + 1 ..][0..4], call_rel, .little);
    code[call_off] = 0xe8;

    const ref: padding.Reference = .{
        .kind = .rip_relative,
        .source = base + lea_off,
        .file_offset = 564 + lea_off,
        .target = 0x2000,
        .instruction_length = 7,
        .code_remaining = body.len - lea_off,
    };
    const branches = [_]branch_index.DirectBranch{
        .{ .source = base + je_off, .target = base + sso_off },
        .{ .source = base + ja_off, .target = base + slow_off },
        .{ .source = base + exit_off, .target = base + rejoin_off },
        .{ .source = base + sso_off + 5, .target = base + sso_ret_off },
    };
    var index: intersections.Index = .{};
    defer index.deinit(std.testing.allocator);
    const original_text = "123456781234567812345678";
    const load_csv = @import("../../dictionary/load_csv_dictionary.zig");
    var dictionary = try load_csv.loadFromBytes(
        std.testing.allocator,
        "\"" ++ original_text ++ "\",\"1234567890123456789012345678901234567890\"\n",
        .context_free,
    );
    defer dictionary.deinit();
    const strings_sec: executable_layout.Section = .{ .offset = 0, .address = 0x2000, .size = 64 };

    const candidate = (try findGeneralMutation(
        std.testing.allocator,
        &bytes,
        strings_sec,
        ref,
        original_text,
        40,
        &dictionary,
        &index,
        &branches,
    )).?;
    try std.testing.expectEqual(base + fast_off + 3, candidate.fast_copy);
    try std.testing.expectEqual(base + rejoin_off, candidate.rejoin);
    try std.testing.expect(candidate.blocksBranch(base + 4, base + sso_off));
    try std.testing.expect(!candidate.blocksBranch(base + je_off, base + sso_off));

    const alt_branches = [_]branch_index.DirectBranch{
        .{ .source = base + 4, .target = base + sso_off },
        .{ .source = base + je_off, .target = base + sso_off },
        .{ .source = base + ja_off, .target = base + slow_off },
        .{ .source = base + exit_off, .target = base + rejoin_off },
        .{ .source = base + sso_off + 5, .target = base + sso_ret_off },
    };
    var rejection: ?RejectionReason = null;
    try std.testing.expect(try findGeneralMutationDiagnosed(
        null,
        std.testing.allocator,
        &bytes,
        strings_sec,
        ref,
        original_text,
        40,
        &dictionary,
        &index,
        &alt_branches,
        &rejection,
    ) == null);
    try std.testing.expectEqual(@as(?RejectionReason, .interior_entry), rejection);

    // Reversed `cmp capacity, new_len` (`cmp rdx, r14`) before `ja slow` must be rejected.
    @memcpy(code[ja_off - 3 ..][0..3], "\x4c\x39\xf2");
    rejection = null;
    try std.testing.expect(try findGeneralMutationDiagnosed(
        null,
        std.testing.allocator,
        &bytes,
        strings_sec,
        ref,
        original_text,
        40,
        &dictionary,
        &index,
        &branches,
        &rejection,
    ) == null);
    try std.testing.expectEqual(@as(?RejectionReason, .capacity_check_not_found), rejection);
}

test "elf_branch_mutation: general indexed stub setup uses LEA to preserve flags" {
    const cases = [_]struct { base: Gpr, index: Gpr, expected_len: usize }{
        .{ .base = .rax, .index = .r13, .expected_len = 4 },
        .{ .base = .rbp, .index = .r13, .expected_len = 5 },
        .{ .base = .r12, .index = .rsp, .expected_len = 4 },
    };
    for (cases) |tc| {
        const gm: GeneralMutation = .{
            .argument_file_offset = 0,
            .new_len_disp_file_offset = 0,
            .rejoin_nul_disp_file_offset = 0,
            .rejoin_end = 0,
            .addr_base = tc.base,
            .addr_index = tc.index,
        };
        try std.testing.expectEqual(tc.expected_len, gm.stubSetupLen());
        var buf: [8]u8 = @splat(0);
        const written = gm.writeStubSetup(&buf);
        try std.testing.expectEqual(tc.expected_len, written);
        const inst = try decoder.decode(buf[0..written], 0x1000);
        try std.testing.expectEqual(@as(u8, @intCast(written)), inst.length);
        try std.testing.expectEqual(Gpr.rax.slot(), inst.effects.destination_register);
        try std.testing.expectEqual(Gpr.rax.mask(), inst.effects.registers_written);
        try std.testing.expect(!inst.effects.reads_memory);
        try std.testing.expect(!inst.effects.writes_memory);
        try std.testing.expectEqual(
            tc.base.mask() | tc.index.mask(),
            inst.effects.registers_used_as_values & (tc.base.mask() | tc.index.mask()),
        );
    }
}

test "elf_branch_mutation: isMutateTargetCached matches uncached checks for recognized, rejected, and unavailable targets" {
    const elf_fixture = @import("elf_fixture.zig");
    const allocator = std.testing.allocator;
    const prologue =
        "\x53" ++ // push rbx
        "\x48\x89\xfb" ++ // mov rbx, rdi
        "\x48\x8b\x43\x08" ++ // mov rax, [rbx+0x8]
        "\x4c\x8d\x63\x10" ++ // lea r12, [rbx+0x10]
        "\x48\x01\xd6" ++ // add rsi, rdx
        "\x4c\x01\xc0" ++ // add rax, r8
        "\x48\x29\xd0" ++ // sub rax, rdx
        "\xc3"; // ret
    const rejected = "\xc3"; // ret
    var bytes: [1024]u8 = undefined;
    try elf_fixture.buildCStringCandidate(&bytes, prologue ++ rejected, false, false);

    const recognized_target: u64 = 0x1014;
    const rejected_target: u64 = recognized_target + prologue.len;
    const unavailable_target: u64 = 0x9000;

    var cache: MutatePrologueCache = .empty;
    defer cache.deinit(allocator);

    const cases = [_]struct { target: u64, expected: bool }{
        .{ .target = recognized_target, .expected = true },
        .{ .target = rejected_target, .expected = false },
        .{ .target = unavailable_target, .expected = false },
    };
    for (cases) |tc| {
        try std.testing.expectEqual(tc.expected, try isMutateTargetCached(null, null, &bytes, tc.target));
        try std.testing.expectEqual(tc.expected, try isMutateTargetCached(&cache, allocator, &bytes, tc.target));
        try std.testing.expectEqual(@as(?bool, tc.expected), cache.prologues.get(tc.target));
        try std.testing.expectEqual(tc.expected, try isMutateTargetCached(&cache, allocator, &bytes, tc.target));
    }
}

test "elf_branch_mutation: preserved general stub decodes cleanly and restores saved registers" {
    const gm: GeneralMutation = .{
        .argument_file_offset = 0,
        .new_len_disp_file_offset = 0,
        .rejoin_nul_disp_file_offset = 0,
        .rejoin_end = 0,
        .addr_base = .rbp,
        .addr_index = .r13,
        .preserve_registers = true,
    };
    const cand: Candidate = .{
        .ref = .{
            .source = 0x1000,
            .target = 0x2000,
            .file_offset = 0,
            .instruction_length = 7,
            .code_remaining = 0,
            .kind = .rip_relative,
        },
        .slow = 0x1020,
        .slow_end = 0x1030,
        .guard = 0x1008,
        .guard_file_offset = 0,
        .branch = 0x1010,
        .sso_exit = 0,
        .slow_exit = 0x1040,
        .fast_copy = 0x1012,
        .rejoin = 0x1040,
        .general = gm,
    };
    const stub_len = cand.stubSize(20);
    try std.testing.expectEqual(copied.PRESERVED_COPY_SIZE + 5, stub_len);
    var buf: [64]u8 = @splat(0);
    copied.writePreservedPush(buf[0..copied.PRESERVED_PUSH_LEN]);
    const setup_len = gm.writeStubSetup(buf[copied.PRESERVED_PUSH_LEN..stub_len]);
    try std.testing.expectEqual(@as(usize, 5), setup_len);
    try copied.writePreservedPayloadCopy(
        buf[copied.PRESERVED_PUSH_LEN + setup_len .. stub_len],
        0x3000 + copied.PRESERVED_PUSH_LEN + setup_len,
        0x2000,
        20,
        0x1040,
    );
    var cursor: usize = 0;
    var count: usize = 0;
    while (cursor < stub_len) : (count += 1) {
        const inst = try decoder.decode(buf[cursor..stub_len], 0x3000 + cursor);
        cursor += inst.length;
    }
    try std.testing.expectEqual(stub_len, cursor);
    try std.testing.expectEqual(@as(usize, 14), count);
}

test "elf_branch_mutation: private rejoin stub leaves shared rejoin untouched and redirects slow_exit" {
    const elf_fixture = @import("elf_fixture.zig");
    var bytes: [2048]u8 = @splat(0);
    try elf_fixture.buildCStringCandidate(&bytes, "\xc3", false, false);

    // Place a minimal guard + fast_copy at 0x1020 (file offset 544 + 32 = 576),
    // rejoin at 0x1040 (offset 608): mov byte ptr [rax+rdx], 0 (4 bytes: c6 04 10 00) -> rejoin_end = 0x1044
    // slow_exit at 0x1050 (offset 624): jmp 0x1040 (5 bytes)
    // lea rcx, [rip+disp] at 0x1060 (offset 640)
    const guard_addr: u64 = 0x1020;
    const guard_off: usize = 576;
    const fast_copy_addr: u64 = 0x1028;
    const rejoin_addr: u64 = 0x1040;
    const rejoin_off: usize = 608;
    const rejoin_end: u64 = 0x1044;
    const slow_exit_addr: u64 = 0x1050;
    const slow_exit_off: usize = 624;
    const ref_addr: u64 = 0x1060;
    const ref_off: usize = 640;
    const stub_addr: u64 = 0x1200;
    const stub_off: usize = 1056;

    // mov byte ptr [rax+rdx+5], 0 (5 bytes: c6 44 10 05 00) -> rejoin_end = 0x1045
    @memcpy(bytes[rejoin_off..][0..5], "\xc6\x44\x10\x05\x00");
    try copied.writeJump(bytes[slow_exit_off..][0..JUMP_SIZE], slow_exit_addr, rejoin_addr);
    // guard: cmp rax, 5 (4) + nop (4) + fast_copy (24)
    bytes[guard_off + 2] = 5;
    // argument_file_offset (u32) at offset 636
    std.mem.writeInt(u32, bytes[636..640], 5, .little);
    // lea rcx, [rip + disp32] at ref_off targeting 0x2000 (string section)
    @memcpy(bytes[ref_off..][0..3], "\x48\x8d\x0d");
    const target_str: u64 = 0x2000;
    std.mem.writeInt(i32, bytes[ref_off + 3 ..][0..4], @intCast(@as(i64, @intCast(target_str)) - @as(i64, @intCast(ref_addr + 7))), .little);

    const gm: GeneralMutation = .{
        .argument_file_offset = 636,
        .new_len_disp_file_offset = guard_off + 2,
        .rejoin_nul_disp_file_offset = rejoin_off + 3,
        .rejoin_file_offset = rejoin_off,
        .private_rejoin_len = 5,
        .rejoin_end = rejoin_end + 1,
        .addr_base = .rax,
    };
    const cand: Candidate = .{
        .ref = .{
            .source = ref_addr,
            .target = target_str,
            .file_offset = ref_off,
            .instruction_length = 7,
            .code_remaining = 64,
            .kind = .rip_relative,
        },
        .slow = 0x1048,
        .slow_end = slow_exit_addr + JUMP_SIZE,
        .guard = guard_addr,
        .guard_file_offset = guard_off,
        .branch = guard_addr + 4,
        .sso_exit = 0,
        .slow_exit = slow_exit_addr,
        .fast_copy = fast_copy_addr,
        .rejoin = rejoin_addr,
        .general = gm,
    };
    const stub_len = cand.stubSize(12);
    try std.testing.expectEqual(copied.copyStubSize(12) + 5 + JUMP_SIZE, stub_len);
    const stub: executable_layout.Section = .{ .address = stub_addr, .offset = stub_off, .size = stub_len };
    try write(
        &bytes,
        cand,
        0x2020,
        "twelve bytes",
        stub,
    );

    // Original rejoin NUL displacement (5) must remain untouched; stub copy has 12.
    try std.testing.expectEqual(@as(u8, 5), bytes[rejoin_off + 3]);
    const finish_off = stub_off + stub_len - 5 - JUMP_SIZE;
    const finish_addr = stub_addr + stub_len - 5 - JUMP_SIZE;
    const copied_store = try decoder.decode(bytes[finish_off..][0..5], finish_addr);
    const iw = copied_store.effects.indexed_write.?;
    try std.testing.expectEqual(@as(i64, 12), iw.displacement);
    try std.testing.expectEqual(Gpr.rax.slot(), iw.base);
    try std.testing.expectEqual(Gpr.rdx.slot(), iw.index);
    const slow_step = try decoder.decode(bytes[slow_exit_off..], slow_exit_addr);
    try std.testing.expectEqual(finish_addr, slow_step.branch_target.?);
}

test "elf_branch_mutation: write handles fast_copy_len when rejoin precedes guard" {
    const elf_fixture = @import("elf_fixture.zig");
    var bytes: [2048]u8 = undefined;
    try elf_fixture.buildReferenceImage(&bytes, 0);
    @memset(bytes[544..1280], x86.NOP_OPCODE);

    // Place rejoin BEFORE guard + fast_copy (like shared epilogues in Dwarfort).
    const rejoin_addr: u64 = 0x1010;
    const rejoin_off: usize = 560;
    const guard_addr: u64 = 0x1040;
    const guard_off: usize = 608;
    const fast_copy_addr: u64 = 0x1048;
    const fast_copy_off: usize = 616;
    const fast_copy_len: u8 = 8;
    const slow_exit_addr: u64 = 0x1070;
    const slow_exit_off: usize = 656;
    const ref_addr: u64 = 0x1060;
    const ref_off: usize = 640;
    const stub_addr: u64 = 0x1200;
    const stub_off: usize = 1056;

    @memcpy(bytes[rejoin_off..][0..5], "\xc6\x44\x10\x05\x00");
    try copied.writeJump(bytes[slow_exit_off..][0..JUMP_SIZE], slow_exit_addr, rejoin_addr);
    bytes[guard_off + 2] = 5;
    std.mem.writeInt(u32, bytes[636..640], 5, .little);
    @memcpy(bytes[ref_off..][0..3], "\x48\x8d\x0d");
    const target_str: u64 = 0x2000;
    std.mem.writeInt(
        i32,
        bytes[ref_off + 3 ..][0..4],
        @intCast(@as(i64, @intCast(target_str)) - @as(i64, @intCast(ref_addr + 7))),
        .little,
    );

    const cand: Candidate = .{
        .ref = .{
            .source = ref_addr,
            .target = target_str,
            .file_offset = ref_off,
            .instruction_length = 7,
            .code_remaining = 64,
            .kind = .rip_relative,
        },
        .slow = 0x1058,
        .slow_end = slow_exit_addr + JUMP_SIZE,
        .guard = guard_addr,
        .guard_file_offset = guard_off,
        .branch = guard_addr + 4,
        .sso_exit = 0,
        .slow_exit = slow_exit_addr,
        .fast_copy = fast_copy_addr,
        .rejoin = rejoin_addr,
        .general = .{
            .argument_file_offset = 636,
            .new_len_disp_file_offset = guard_off + 2,
            .rejoin_nul_disp_file_offset = rejoin_off + 3,
            .rejoin_file_offset = rejoin_off,
            .fast_copy_len = fast_copy_len,
            .private_rejoin_len = 5,
            .rejoin_end = rejoin_addr + 6,
            .addr_base = .rax,
        },
    };
    const stub_len = cand.stubSize(12);
    const stub: executable_layout.Section = .{ .address = stub_addr, .offset = stub_off, .size = stub_len };
    try write(
        &bytes,
        cand,
        0x2020,
        "twelve bytes",
        stub,
    );

    const jmp_step = try decoder.decode(bytes[fast_copy_off..], fast_copy_addr);
    try std.testing.expectEqual(stub_addr, jmp_step.branch_target.?);
    for (bytes[fast_copy_off + JUMP_SIZE .. fast_copy_off + fast_copy_len]) |b| {
        try std.testing.expectEqual(x86.NOP_OPCODE, b);
    }
}
