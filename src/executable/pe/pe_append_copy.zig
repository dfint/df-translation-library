//! Translates a bounded prefix and the branches that append to it in a PE scratch buffer.

const std = @import("std");
const BranchIndex = @import("../common/branch_index.zig").BranchIndex;
const x86_constants = @import("../x86/x86_constants.zig");
const decoder = @import("../x86/x86_decoder.zig");
const encoder = @import("../x86/x86_encoder.zig");
const registers = @import("../x86/x86_registers.zig");
const Gpr = registers.Gpr;
const Dictionary = @import("../../dictionary/Dictionary.zig");
const executable_layout = @import("../common/executable_layout.zig");
const pe = @import("pe.zig");

const LEA_RCX_AT_RBX_MINUS_ONE = encoder.leaBase(.rcx, .rbx, @as(i8, -1));
const LEA_RAX_AT_RBX_MINUS_ONE = encoder.leaBase(.rax, .rbx, @as(i8, -1));

const NUL_SCAN_RCX =
    "\x48\x8d\x49\x01" ++ // lea rcx, [rcx + 1]
    "\x80\x39\x00" ++ // cmp byte ptr [rcx], 0
    "\x75\xf7"; // jne to the lea
const NUL_SCAN_RAX =
    "\x48\x8d\x40\x01" ++ // lea rax, [rax + 1]
    "\x80\x38\x00" ++ // cmp byte ptr [rax], 0
    "\x75\xf7"; // jne to the lea
const NUL_SCAN_RBX =
    "\x48\x8d\x5b\x01" ++ // lea rbx, [rbx + 1]
    "\x80\x3b\x00" ++ // cmp byte ptr [rbx], 0
    "\x75\xf7"; // jne to the lea

const BUFFER_BASE_LEA = encoder.leaBasePrefix(.rbx, .r14, i32);
const BUFFER_BASE_LEA_SIZE = BUFFER_BASE_LEA.len + @sizeOf(i32);
const RANDOM_FUNCTION_PREFIX =
    "\x40\x53" ++ // rex push rbx
    "\x48\x83\xec\x10" ++ // sub rsp, 0x10
    "\x48\x0f\xbf\x05"; // movsx rax, WORD PTR [rip + disp32] (operand follows)
const REDUCE_RANDOM =
    "\x8b\xc8" ++ // mov ecx, eax
    "\xb8\x03\x00\x00\x00" ++ // mov eax, 0x3
    "\xf7\xe1" ++ // mul ecx
    "\x8b\xc1" ++ // mov eax, ecx
    "\x2b\xc2" ++ // sub eax, edx
    "\xd1\xe8" ++ // shr eax, 1
    "\x03\xc2" ++ // add eax, edx
    "\xc1\xe8\x1e" ++ // shr eax, 0x1e
    "\x69\xc0\x01\x00\x00\x80" ++ // imul eax, eax, 0x80000001
    "\x03\xc8"; // add ecx, eax
const CHOICE = REDUCE_RANDOM ++
    "\xb8\xff\xff\xff\x4f" ++ // mov eax, 0x4fffffff
    "\xf7\xe1" ++ // mul ecx
    "\xc1\xea\x1b" ++ // shr edx, 0x1b
    "\x85\xd2"; // test edx, edx
const ARMS = 5;
const SECOND_ARMS = 12;
const SECOND_TABLE_SIZE = SECOND_ARMS * @sizeOf(u32);
const MAX_SPAN = 1024;
const SECOND_BOUNDS =
    "\x81\xf9\x04\x00\x00\x80"; // cmp ecx, 0x80000004
// Maps ECX below the unsigned bound to indices 0 through 11.
const SECOND_INDEX =
    "\xb8\xf5\xff\xff\x7f" ++ // mov eax, 0x7ffffff5
    "\xf7\xe1" ++ // mul ecx
    "\x2b\xca" ++ // sub ecx, edx
    "\xd1\xe9" ++ // shr ecx, 1
    "\x8d\x04\x0a" ++ // lea eax, [rdx+rcx]
    "\xc1\xe8\x1b"; // shr eax, 27
const SECOND_TABLE_LOAD = "\x8b\x8c\x82"; // mov ecx, [rdx+rax*4+disp32]
const SECOND_TABLE_JUMP =
    "\x48\x03\xca" ++ // add rcx, rdx
    "\xff\xe1"; // jmp rcx
const CALL_SIZE = 5;
const FRAGMENT_BUFFER_SIZE = 20;
const MAX_FRAGMENT_CODE_SIZE = 40;
const JUMP_SIZE = x86_constants.NEAR_JUMP_SIZE;

const Load = struct { prefix: []const u8, width: usize };
const loads = [_]Load{
    .{ .prefix = encoder.movXmmRipPrefix(.xmm0, false), .width = 16 },
    .{ .prefix = x86_constants.MOVSD_XMM0_RIP_PREFIX, .width = 8 },
    .{ .prefix = x86_constants.MOV_EAX_RIP_PREFIX, .width = 4 },
    .{ .prefix = encoder.movzxRipPrefix(.rax, 2), .width = 2 },
    .{ .prefix = encoder.movzxRipPrefix(.rax, 1), .width = 1 },
};

const Fragment = struct {
    offset: usize,
    span: usize,
    register: Gpr,
    text: [FRAGMENT_BUFFER_SIZE]u8,
    len: usize,
    uses_xmm0: bool = false,
};

const Edge = struct { source: u64, target: u64 };
const Family = struct {
    address: u64,
    file_offset: usize,
    end: u64,
    prefix: Fragment,
    arms: [ARMS]Fragment,
    separator: ?Fragment = null,
    second: ?[SECOND_ARMS]Fragment = null,
    first_end: ?u64 = null,
    edges: [3 * ARMS + 2 + 2 * SECOND_ARMS + 1]Edge = @splat(.{ .source = 0, .target = 0 }),
    edge_count: usize = 0,
    blocked: bool = false,

    /// Returns the half-open `[start, end)` target range checked by `blocksBranch`.
    pub fn branchTargetRange(self: Family) struct { start: u64, end: u64 } {
        return .{ .start = self.address + 1, .end = self.end };
    }

    /// Blocks any direct entry that can bypass the shortened prefix or the scans.
    pub fn blocksBranch(self: Family, source: u64, target: u64) bool {
        if (target <= self.address or target >= self.end) return false;
        for (self.edges[0..self.edge_count]) |edge| {
            if (edge.source == source and edge.target == target) return false;
        }
        return true;
    }

    /// Keeps the first selection eligible when the extended range has an unverified entry.
    /// A table RVA may decode as a branch, but the matcher cannot prove that no code executes it.
    fn firstOnly(self: *Family) bool {
        if (!self.blocked) return false;
        const end = self.first_end orelse return false;
        self.end = end;
        self.first_end = null;
        self.second = null;
        self.blocked = false;
        return true;
    }
};

/// Planned inline replacement for a PE string append sequence and optional payload load.
pub const Edit = struct {
    original: [FRAGMENT_BUFFER_SIZE]u8,
    original_len: usize,
    offset: usize,
    address: u64,
    span: usize,
    code_size: usize,
    code: [MAX_FRAGMENT_CODE_SIZE]u8,
    payload: ?[16]u8 = null,

    /// Resolves the optional inline vector load against the PE payload address.
    pub fn bindPayload(self: *Edit, target: u64) bool {
        const displacement = encoder.ripLeaDisplacement(self.address, target) orelse return false;
        const prefix_len = encoder.movXmmRipPrefix(.xmm0, false).len;
        std.mem.writeInt(i32, self.code[prefix_len..][0..4], displacement, .little);
        return true;
    }

    /// Returns whether a direct jump to a separate code block is required.
    pub fn needsStub(self: Edit) bool {
        return self.code_size > self.span;
    }

    /// Returns the analysis strategy label for this edit.
    pub fn strategyName(self: Edit) []const u8 {
        if (self.needsStub()) return "stub";
        if (self.payload != null) return "inline_load";
        return "inline_stores";
    }
};

/// Discovers bounded append chains and stages only replacements that fit each original path.
pub fn plan(
    allocator: std.mem.Allocator,
    branches: *BranchIndex,
    executable: []const u8,
    section: executable_layout.Section,
    dictionary: *const Dictionary,
    can_write_stub: bool,
) ![]Edit {
    const families = try findFamilies(allocator, branches, executable, section);
    defer allocator.free(families);
    var edits: std.ArrayList(Edit) = .empty;
    defer edits.deinit(allocator);
    for (families) |family| try planFamily(
        allocator,
        family,
        dictionary,
        can_write_stub,
        &edits,
    );
    return edits.toOwnedSlice(allocator);
}

/// Finds append families and checks their incoming branches using the patcher's rules.
fn findFamilies(
    allocator: std.mem.Allocator,
    branches: *BranchIndex,
    executable: []const u8,
    section: executable_layout.Section,
) ![]Family {
    const text = (try pe.namedCodeSection(executable, ".text")) orelse return allocator.alloc(Family, 0);
    const code = executable[text.offset..][0..text.size];
    const data = executable[section.offset..][0..section.size];
    var families: std.ArrayList(Family) = .empty;
    errdefer families.deinit(allocator);
    var cursor: usize = 0;
    while (std.mem.indexOfPos(u8, code, cursor, BUFFER_BASE_LEA)) |start| {
        cursor = start + BUFFER_BASE_LEA.len;
        const body = code[start..][0..@min(MAX_SPAN, code.len - start)];
        const family = try matchFamily(
            executable,
            body,
            text.address + start,
            text.offset +
                start,
            data,
            section.address,
        ) orelse continue;
        try families.append(allocator, family);
        cursor = @intCast(family.end - text.address);
    }
    if (families.items.len != 0) try branches.markInlineBranchEntries(allocator, executable, Family, families.items);

    for (families.items, 0..) |*family, i| {
        if (family.firstOnly())
            try branches.markInlineBranchEntries(allocator, executable, Family, families.items[i..][0..1]);
    }
    return families.toOwnedSlice(allocator);
}

/// Visits the original fragments of recognized append families in discovery order.
pub fn collectOriginals(
    allocator: std.mem.Allocator,
    branches: *BranchIndex,
    executable: []const u8,
    section: executable_layout.Section,
    sink: anytype,
) !void {
    const families = try findFamilies(allocator, branches, executable, section);
    defer allocator.free(families);
    for (families) |*family| {
        if (family.blocked) continue;
        if (@hasDecl(@TypeOf(sink.*), "isProtectedCode") and sink.isProtectedCode(family.address)) continue;
        try collectFragment(sink, family.file_offset, &family.prefix);
        for (&family.arms) |*arm| try collectFragment(sink, family.file_offset, arm);
        if (family.separator) |*separator| try collectFragment(sink, family.file_offset, separator);
        if (family.second) |*second| {
            for (second) |*arm| try collectFragment(sink, family.file_offset, arm);
        }
    }
}

/// Reports the bytes and instruction position of a reconstructed fragment.
fn collectFragment(sink: anytype, file_offset: usize, fragment: *const Fragment) !void {
    try sink.add(file_offset + fragment.offset, fragment.text[0..fragment.len]);
}

/// Plans edits using the longest original write and all possible first selections.
fn planFamily(
    allocator: std.mem.Allocator,
    family: Family,
    dictionary: *const Dictionary,
    can_write_stub: bool,
    edits: *std.ArrayList(Edit),
) !void {
    if (family.blocked) return;
    const prefix = family.prefix;
    const separator = family.separator.?;
    const prefix_length = try planFixedFragment(
        allocator,
        family,
        prefix,
        dictionary,
        edits,
    );
    const separator_length = try planFixedFragment(
        allocator,
        family,
        separator,
        dictionary,
        edits,
    );
    const second = if (family.second) |*arms| arms else @as([]const Fragment, &.{});
    const capacity = prefix.len + maxLength(&family.arms) + separator.len + maxLength(second) + 1;
    const before_second = prefix_length + separator_length;
    var max_first: usize = maxLength(&family.arms);
    for (family.arms) |arm| {
        const value = (try dictionary.get(.{ .original_string = arm.text[0..arm.len] })) orelse continue;
        const fits = if (second.len != 0)
            before_second + value.len + maxLength(second) < capacity
        else
            fitsPath(
                prefix.len,
                arm.len,
                separator.len,
                prefix_length,
                value.len,
                separator_length,
            );
        if (!fits) continue;
        if (encodeArm(
            family,
            arm,
            value,
            capacity - prefix_length,
            can_write_stub,
        )) |edit| {
            try edits.append(allocator, edit);
            max_first = @max(max_first, value.len);
        }
    }
    for (second) |arm| {
        const value = (try dictionary.get(.{ .original_string = arm.text[0..arm.len] })) orelse continue;
        const remaining = capacity - before_second - max_first;
        if (encodeArm(
            family,
            arm,
            value,
            remaining,
            can_write_stub,
        )) |edit|
            try edits.append(allocator, edit);
    }
}

/// Stages a prefix or separator only when its replacement is guaranteed to fit inline.
fn planFixedFragment(
    allocator: std.mem.Allocator,
    family: Family,
    fragment: Fragment,
    dictionary: *const Dictionary,
    edits: *std.ArrayList(Edit),
) !usize {
    const value = (try dictionary.get(.{ .original_string = fragment.text[0..fragment.len] })) orelse
        return fragment.len;
    if (value.len > fragment.len) return fragment.len;
    const edit = encode(family.file_offset, family.address, fragment, value) orelse return fragment.len;
    if (edit.needsStub()) return fragment.len;
    try edits.append(allocator, edit);
    return value.len;
}

/// Bounds the intermediate and completed strings by the original write including the separator.
fn fitsPath(
    old_prefix: usize,
    old_arm: usize,
    old_separator: usize,
    new_prefix: usize,
    new_arm: usize,
    new_separator: usize,
) bool {
    return new_prefix <= old_prefix and new_separator <= old_separator and new_prefix + new_arm + new_separator <= old_prefix + old_arm + old_separator;
}

/// Verifies the prefix, selection edges and all paths through the common separator.
fn matchFamily(
    executable: []const u8,
    code: []const u8,
    address: u64,
    file_offset: usize,
    data: []const u8,
    data_address: u64,
) !?Family {
    if (code.len < BUFFER_BASE_LEA_SIZE) return null;
    const prefix = recover(
        code,
        address,
        BUFFER_BASE_LEA_SIZE,
        .rbx,
        &.{ 8, 4, 2 },
        data,
        data_address,
    ) orelse
        return null;
    var cursor = prefix.offset + prefix.span;
    const random = callTarget(code, address, cursor) orelse return null;
    const implementation = (try pe.codeAt(executable, random)) orelse return null;
    if (!std.mem.startsWith(u8, implementation, RANDOM_FUNCTION_PREFIX)) return null;
    cursor += CALL_SIZE;
    if (!std.mem.startsWith(u8, code[cursor..], CHOICE)) return null;
    cursor += CHOICE.len;
    var family: Family = .{ .address = address, .file_offset = file_offset, .end = 0, .prefix = prefix, .arms = @splat(
        prefix,
    ) };
    var targets: [ARMS]usize = undefined;
    for (0..ARMS - 1) |i| {
        if (i != 0) {
            const decrement = "\x83\xea\x01";
            if (!std.mem.startsWith(u8, code[cursor..], decrement)) return null;
            cursor += decrement.len;
        }
        targets[i] = conditional(
            code,
            &cursor,
            address,
            x86_constants.JE_REL8_OPCODE,
            &family,
        ) orelse return null;
    }
    const last_check = "\x83\xfa\x01";
    if (!std.mem.startsWith(u8, code[cursor..], last_check)) return null;
    cursor += last_check.len;
    const join = conditional(
        code,
        &cursor,
        address,
        x86_constants.JNZ_REL8_OPCODE,
        &family,
    ) orelse return null;
    targets[ARMS - 1] = cursor;
    if (join <= cursor or join >= code.len) return null;
    std.mem.sort(usize, &targets, {}, std.sort.asc(usize));

    for (targets, 0..) |start, i| {
        if (start < cursor or start >= join) return null;
        const limit = if (i + 1 < targets.len) targets[i + 1] else join;
        const scan = scanEnd(code[0..limit], address, start, &family) orelse return null;
        const fragment = recoverArm(
            code[0..limit],
            address,
            scan.end,
            scan.register,
            data,
            data_address,
        ) orelse
            return null;
        if (!merges(
            code[0..limit],
            address,
            fragment.offset + fragment.span,
            join,
            &family,
        )) return null;
        family.arms[i] = fragment;
    }

    const scan = scanEnd(code, address, join, &family) orelse return null;
    if (scan.register != .rcx) return null;
    const separator = recover(
        code,
        address,
        scan.end,
        .rcx,
        &.{ 4, 2 },
        data,
        data_address,
    ) orelse return null;
    const end = separator.offset + separator.span;
    if (callTarget(code, address, end) != random) return null;
    family.separator = separator;
    family.end = address + end + CALL_SIZE;
    var extended = family;
    if (try matchSecond(
        executable,
        code,
        end + CALL_SIZE,
        data,
        data_address,
        &extended,
    )) return extended;
    return family;
}

/// Resolves the bounded second dispatch and verifies all appends up to its default target.
fn matchSecond(
    executable: []const u8,
    code: []const u8,
    start: usize,
    data: []const u8,
    data_address: u64,
    family: *Family,
) !bool {
    const address = family.address;
    if (!std.mem.startsWith(u8, code[start..], REDUCE_RANDOM ++ SECOND_BOUNDS)) return false;
    var cursor = start + REDUCE_RANDOM.len + SECOND_BOUNDS.len;
    const join = conditional(
        code,
        &cursor,
        address,
        x86_constants.JAE_REL8_OPCODE,
        family,
    ) orelse return false;
    if (!std.mem.startsWith(u8, code[cursor..], SECOND_INDEX)) return false;
    cursor += SECOND_INDEX.len;
    const lea = decoder.decode(code[cursor..], address + cursor) catch return false;
    if (!std.mem.startsWith(u8, code[cursor..], encoder.leaRipPrefix(.rdx)) or lea.rip_relative_address != 0) return false;
    cursor += lea.length;
    const tail = code[cursor..];
    const operand = SECOND_TABLE_LOAD.len;
    const jump = operand + @sizeOf(u32);
    if (tail.len < jump + SECOND_TABLE_JUMP.len or !std.mem.startsWith(u8, tail, SECOND_TABLE_LOAD) or !std.mem.startsWith(u8, tail[jump..], SECOND_TABLE_JUMP)) return false;
    const first_arm = cursor + jump + SECOND_TABLE_JUMP.len;
    if (join <= first_arm) return false;

    const table_rva = std.mem.readInt(u32, tail[operand..][0..4], .little);
    if (table_rva < address + join and @as(u64, table_rva) + SECOND_TABLE_SIZE > address) return false;
    const table = (try pe.codeAt(executable, table_rva)) orelse return false;
    if (table.len < SECOND_TABLE_SIZE) return false;
    var targets: [SECOND_ARMS]usize = undefined;
    for (&targets, 0..) |*target, i| {
        const rva = std.mem.readInt(u32, table[i * 4 ..][0..4], .little);
        if (rva < address + first_arm or rva >= address + join) return false;
        target.* = @intCast(rva - address);
    }
    std.mem.sort(usize, &targets, {}, std.sort.asc(usize));
    var arms: [SECOND_ARMS]Fragment = undefined;
    for (targets, 0..) |target, i| {
        const limit = if (i + 1 < targets.len) targets[i + 1] else join;
        if (target >= limit) return false;
        const body = code[0..limit];
        const scan = scanEnd(body, address, target, family) orelse return false;
        if (scan.register != .rbx) return false;
        const layouts = [_][]const usize{ &.{16}, &.{ 8, 4, 2 }, &.{ 8, 4, 1 }, &.{ 8, 2, 1 }, &.{ 8, 2 }, &.{ 8, 1 }, &.{ 4, 2, 1 }, &.{ 4, 2 }, &.{ 4, 1 } };
        arms[i] = for (layouts) |widths| {
            if (recover(
                body,
                address,
                scan.end,
                .rbx,
                widths,
                data,
                data_address,
            )) |arm| break arm;
        } else return false;
        if (!merges(
            body,
            address,
            arms[i].offset + arms[i].span,
            join,
            family,
        )) return false;
    }
    family.second = arms;
    family.first_end = family.end;
    family.end = address + join;
    return true;
}

/// Returns the longest original fragment in a selection.
fn maxLength(arms: []const Fragment) usize {
    var longest: usize = 0;
    for (arms) |arm| longest = @max(longest, arm.len);
    return longest;
}

/// Resolves a near call without following it.
fn callTarget(code: []const u8, address: u64, offset: usize) ?u64 {
    if (offset >= code.len or code[offset] != x86_constants.CALL_REL32_OPCODE) return null;
    const instruction = decoder.decode(code[offset..], address + offset) catch return null;
    return instruction.branch_target;
}

/// Records a verified conditional edge and returns its target within the code window.
fn conditional(
    code: []const u8,
    cursor: *usize,
    address: u64,
    short: u8,
    family: *Family,
) ?usize {
    const tail = code[cursor.*..];
    if (tail.len < 2 or (tail[0] != short and !(tail[0] == 0x0f and tail[1] == short + 0x10))) return null;
    const source = address + cursor.*;
    const instruction = decoder.decode(tail, source) catch return null;
    const target = instruction.branch_target orelse return null;
    if (target < address or target - address >= code.len) return null;
    addEdge(family, source, target);
    cursor.* += instruction.length;
    return @intCast(target - address);
}

const Scan = struct { end: usize, register: Gpr };

/// Checks the loop that finds NUL from the unchanged shared buffer base.
fn scanEnd(code: []const u8, address: u64, start: usize, family: *Family) ?Scan {
    const tail = code[start..];
    const dec_rbx = "\x48\xff\xcb"; // dec rbx
    const register: Gpr = if (std.mem.startsWith(
        u8,
        tail,
        &LEA_RCX_AT_RBX_MINUS_ONE,
    )) .rcx else if (std.mem.startsWith(u8, tail, &LEA_RAX_AT_RBX_MINUS_ONE))
        .rax
    else if (std.mem.startsWith(u8, tail, dec_rbx))
        .rbx
    else
        return null;
    var cursor = start + if (register == .rbx) dec_rbx.len else LEA_RCX_AT_RBX_MINUS_ONE.len;
    const nop_encodings = [_][]const u8{
        x86_constants.NOP_1_BYTE,
        x86_constants.NOP_2_BYTES,
        x86_constants.NOP_5_BYTES,
        x86_constants.NOP_6_BYTES,
        x86_constants.NOP_7_BYTES,
        x86_constants.NOP_8_BYTES,
    };
    for (nop_encodings) |nop| {
        if (std.mem.startsWith(u8, code[cursor..], nop)) {
            cursor += nop.len;
            break;
        }
    }
    const loop = switch (register) {
        .rcx => NUL_SCAN_RCX,
        .rax => NUL_SCAN_RAX,
        .rbx => NUL_SCAN_RBX,
        else => unreachable,
    };
    if (!std.mem.startsWith(u8, code[cursor..], loop)) return null;
    addEdge(family, address + cursor + loop.len - 2, address + cursor);
    return .{ .end = cursor + loop.len, .register = register };
}

/// Verifies that a branch jumps or falls through to the same separator.
fn merges(
    code: []const u8,
    address: u64,
    offset: usize,
    join: usize,
    family: *Family,
) bool {
    if (offset == join) return true;
    if (offset >= code.len) return false;
    const instruction = decoder.decode(code[offset..], address + offset) catch return false;
    if (instruction.flow != .jump or instruction.branch_target != address + join) return false;
    addEdge(family, address + offset, address + join);
    return true;
}

/// Records an edge proven by the local matcher.
fn addEdge(family: *Family, source: u64, target: u64) void {
    family.edges[family.edge_count] = .{ .source = source, .target = target };
    family.edge_count += 1;
}

/// Matches the supported fragment widths in one selection arm.
fn recoverArm(
    code: []const u8,
    address: u64,
    offset: usize,
    register: Gpr,
    data: []const u8,
    data_address: u64,
) ?Fragment {
    if (register == .rax) return recover(
        code,
        address,
        offset,
        register,
        &.{8},
        data,
        data_address,
    );
    return recover(
        code,
        address,
        offset,
        register,
        &.{ 8, 1 },
        data,
        data_address,
    ) orelse
        recover(
            code,
            address,
            offset,
            register,
            &.{ 4, 2 },
            data,
            data_address,
        );
}

/// Reconstructs a NUL-terminated fragment copied from verified read-only section addresses.
fn recover(
    code: []const u8,
    address: u64,
    start: usize,
    register: Gpr,
    widths: []const usize,
    data: []const u8,
    data_address: u64,
) ?Fragment {
    var fragment: Fragment = .{ .offset = start, .span = 0, .register = register, .text = @splat(0), .len = 0 };
    var offset = start;
    for (widths) |width| {
        const load = for (loads) |item| {
            if (item.width == width) break item;
        } else return null;
        const tail = code[offset..];
        if (!std.mem.startsWith(u8, tail, load.prefix)) return null;
        const instruction = decoder.decode(tail, address + offset) catch return null;
        const target = instruction.rip_relative_address orelse return null;
        if (target < data_address or target - data_address > data.len or width > data.len - (target - data_address) or width > fragment.text.len - fragment.len) return null;
        const store = tail[instruction.length..];
        const next = storeSize(store, register, width, fragment.len) orelse return null;
        @memcpy(fragment.text[fragment.len..][0..width], data[@intCast(target - data_address)..][0..width]);
        offset += instruction.length + next;
        fragment.len += width;
        fragment.uses_xmm0 = fragment.uses_xmm0 or width >= 8;
    }
    if (fragment.len == 0 or fragment.text[fragment.len - 1] != 0) return null;
    fragment.len -= 1;
    if (std.mem.indexOfScalar(u8, fragment.text[0..fragment.len], 0) != null) return null;
    fragment.span = offset - start;
    return fragment;
}

/// Matches a store to the expected base register and byte displacement.
fn storeSize(code: []const u8, register: Gpr, width: usize, displacement: usize) ?usize {
    const op = switch (width) {
        16 => x86_constants.MOVUPS_STORE_PREFIX,
        8 => x86_constants.MOVSD_STORE_PREFIX,
        4 => x86_constants.MOV_REG_TO_RM_PREFIX,
        2 => x86_constants.MOV_WORD_REG_TO_RM_PREFIX,
        1 => x86_constants.MOV_BYTE_REG_TO_RM_PREFIX,
        else => return null,
    };
    const size = op.len + 1 + @as(usize, @intFromBool(displacement != 0));
    if (code.len < size or !std.mem.startsWith(u8, code, op)) return null;
    const mode: u8 = if (displacement == 0) 0 else 0x40;
    if (code[op.len] != mode | register.encoding() or (displacement != 0 and code[op.len + 1] != displacement)) return null;
    return size;
}

/// Uses a bounded inline vector copy when immediate stores would require a stub.
fn encodeArm(
    family: Family,
    arm: Fragment,
    value: []const u8,
    capacity: usize,
    can_write_stub: bool,
) ?Edit {
    if (value.len >= capacity) return null;
    var edit = encode(family.file_offset, family.address, arm, value) orelse return null;
    if (!edit.needsStub()) return edit;
    const vector = encoder.movXmmRipPrefix(.xmm0, false);
    const store = x86_constants.MOVUPS_STORE_PREFIX;
    const copy_size = vector.len + @sizeOf(i32) + store.len + 1;
    const width = @max(16, value.len + 1);
    if (arm.uses_xmm0 and width <= capacity and value.len <= 16 and arm.span >= copy_size + @as(usize, if (value.len == 16) 4 else 0)) {
        edit.code = @splat(x86_constants.NOP_OPCODE);
        @memcpy(edit.code[0..vector.len], vector);
        @memcpy(edit.code[copy_size - store.len - 1 ..][0..store.len], store);
        edit.code[copy_size - 1] = arm.register.encoding();
        var payload: [16]u8 = @splat(0);
        const count = @min(payload.len, value.len);
        @memcpy(payload[0..count], value[0..count]);
        edit.payload = payload;
        edit.code_size = copy_size;
        if (value.len == 16) {
            edit.code_size += switch (arm.register) {
                inline .rax, .rbx, .rcx => |base| writeStore(base, edit.code[copy_size..], 16, @as(u8, 0)).?,
                else => unreachable,
            };
        }
        return edit;
    }
    return if (can_write_stub and edit.span >= JUMP_SIZE) edit else null;
}

/// Encodes exact-width stores so even the final NUL stays within the path's write budget.
fn encode(base_offset: usize, address: u64, fragment: Fragment, translation: []const u8) ?Edit {
    if (translation.len == 0 or translation.len >= FRAGMENT_BUFFER_SIZE or fragment.span > MAX_FRAGMENT_CODE_SIZE or std.mem.indexOfScalar(u8, translation, 0) != null) return null;
    var bytes: [FRAGMENT_BUFFER_SIZE]u8 = @splat(0);
    @memcpy(bytes[0..translation.len], translation);
    var edit: Edit = .{
        .original = fragment.text,
        .original_len = fragment.len,
        .offset = base_offset + fragment.offset,
        .address = address + fragment.offset,
        .span = fragment.span,
        .code_size = 0,
        .code = @splat(x86_constants.NOP_OPCODE),
    };
    var cursor: usize = 0;
    var offset: usize = 0;
    const end = translation.len + 1;
    while (offset < end) {
        const remaining = end - offset;
        const width: usize = if (remaining >= 4) 4 else if (remaining >= 2) 2 else 1;
        const written = switch (fragment.register) {
            inline .rax, .rbx, .rcx => |base| switch (width) {
                4 => writeStore(base, edit.code[cursor..], offset, std.mem.readInt(u32, bytes[offset..][0..4], .little)),
                2 => writeStore(base, edit.code[cursor..], offset, std.mem.readInt(u16, bytes[offset..][0..2], .little)),
                1 => writeStore(base, edit.code[cursor..], offset, bytes[offset]),
                else => unreachable,
            },
            else => return null,
        } orelse return null;
        cursor += written;
        offset += width;
    }
    edit.code_size = cursor;
    return edit;
}

/// Emits a store with the same displacement form used by the verified fragment.
fn writeStore(comptime base: Gpr, code: []u8, offset: usize, immediate: anytype) ?usize {
    if (offset == 0) {
        const instruction = encoder.movImmediate(base, {}, immediate);
        if (code.len < instruction.len) return null;
        @memcpy(code[0..instruction.len], &instruction);
        return instruction.len;
    }
    const instruction = encoder.movImmediate(base, @as(i8, @intCast(offset)), immediate);
    if (code.len < instruction.len) return null;
    @memcpy(code[0..instruction.len], &instruction);
    return instruction.len;
}

/// Returns the executable space needed for the stores and the jump back.
pub fn stubSize(edit: Edit) usize {
    return edit.code_size + JUMP_SIZE;
}

/// Emits the stores out of line and resumes at the original branch continuation.
pub fn writeStub(bytes: []u8, edit: Edit, stub: executable_layout.Section) !void {
    const original = bytes[edit.offset..][0..edit.span];
    const code = bytes[stub.offset..][0..stub.size];
    @memcpy(code[0..edit.code_size], edit.code[0..edit.code_size]);
    try encoder.writeNearJump(
        code[edit.code_size..][0..JUMP_SIZE],
        stub.address + edit.code_size,
        edit.address + edit.span,
    );
    try encoder.writeNearJump(original[0..JUMP_SIZE], edit.address, stub.address);
    @memset(original[JUMP_SIZE..], x86_constants.NOP_OPCODE);
}

test "pe_append_copy: a shorter prefix can pay for growth on that same path" {
    try std.testing.expect(fitsPath(
        13,
        8,
        5,
        10,
        11,
        5,
    ));
    try std.testing.expect(!fitsPath(
        13,
        7,
        5,
        10,
        11,
        5,
    ));
    try std.testing.expect(fitsPath(
        13,
        7,
        5,
        10,
        11,
        3,
    ));
    try std.testing.expect(!fitsPath(
        13,
        8,
        5,
        14,
        7,
        3,
    ));
}

test "pe_append_copy: emits three bounded stores for eleven translated bytes and NUL" {
    const fragment: Fragment = .{ .offset = 12, .span = 20, .register = .rcx, .text = @splat(0), .len = 8 };
    const edit = encode(5, 0x1000, fragment, "ABCDEFGHIJK").?;
    try std.testing.expectEqual(@as(usize, 17), edit.offset);
    try std.testing.expectEqualSlices(
        u8,
        "\xc7\x01ABCD\xc7\x41\x04EFGH\xc7\x41\x08IJK\x00",
        edit.code[0..edit.code_size],
    );
    var smaller = fragment;
    smaller.span -= 1;
    try std.testing.expect(encode(5, 0x1000, smaller, "ABCDEFGHIJK").?.needsStub());
}

test "pe_append_copy: moves a fragment out of line and returns after its stores" {
    const fragment: Fragment = .{ .offset = 0, .span = 12, .register = .rax, .text = @splat(0), .len = 7 };
    const edit = encode(0, 0x1000, fragment, "ABCDEFGHIJK").?;
    const original_size = 12;
    const code_size = 25;
    var image: [original_size + code_size]u8 = @splat(0);
    try std.testing.expect(edit.needsStub());
    try std.testing.expectEqual(@as(usize, code_size), stubSize(edit));
    try writeStub(&image, edit, .{ .address = 0x3000, .offset = original_size, .size = code_size });
    const entry = try decoder.decode(&image, 0x1000);
    try std.testing.expectEqual(@as(?u64, 0x3000), entry.branch_target);
    try std.testing.expectEqualSlices(
        u8,
        "\xc7\x00ABCD\xc7\x40\x04EFGH\xc7\x40\x08IJK\x00",
        image[original_size..][0..20],
    );
    const continuation = try decoder.decode(image[original_size + 20 ..], 0x3000 + 20);
    try std.testing.expectEqual(@as(?u64, 0x1000 + original_size), continuation.branch_target);
}

test "pe_append_copy: emits the final single-byte terminator at its original displacement" {
    var fragment: Fragment = .{ .offset = 0, .span = 12, .register = .rax, .text = @splat(0), .len = 7 };
    const through_rax = encode(0, 0x1000, fragment, "ABCD").?;
    try std.testing.expectEqualSlices(u8, "\xc7\x00ABCD\xc6\x40\x04\x00", through_rax.code[0..through_rax.code_size]);
    fragment.register = .rcx;
    const through_rcx = encode(0, 0x1000, fragment, "ABCD").?;
    try std.testing.expectEqualSlices(u8, "\xc7\x01ABCD\xc6\x41\x04\x00", through_rcx.code[0..through_rcx.code_size]);
    fragment.register = .rbx;
    const through_rbx = encode(0, 0x1000, fragment, "ABCD").?;
    try std.testing.expectEqualSlices(u8, "\xc7\x03ABCD\xc6\x43\x04\x00", through_rbx.code[0..through_rbx.code_size]);
}

/// Builds a fragment with the specified original bytes and copy span for planning tests.
fn fixtureFragment(original: []const u8, offset: usize, span: usize, register: Gpr) Fragment {
    var text: [FRAGMENT_BUFFER_SIZE]u8 = @splat(0);
    @memcpy(text[0..original.len], original);
    return .{
        .offset = offset,
        .span = span,
        .register = register,
        .text = text,
        .len = original.len,
        .uses_xmm0 = true,
    };
}

test "pe_append_copy: both groups use exact CSV bytes within the original write budget" {
    const load = @import("../../dictionary/load_csv_dictionary.zig");
    const allocator = std.testing.allocator;
    const csv =
        "\"Histories of \",\"Histories\"\n" ++
        "\"Avarice\",\"  of greed\"\n" ++
        "\"Diligence\",\" hard work here \"\n" ++
        "\"TooLong\",\"abcdefghijklmnopqrs\"\n";
    var dictionary = try load.loadFromBytes(allocator, csv, .context_free);
    defer dictionary.deinit();
    const first = fixtureFragment("Avarice", 32, 12, .rax);
    var family: Family = .{
        .address = 0x1000,
        .file_offset = 0,
        .end = 0x1300,
        .prefix = fixtureFragment("Histories of ", 0, 32, .rbx),
        .arms = @splat(fixtureFragment("Missing", 64, 12, .rcx)),
        .separator = fixtureFragment(" and ", 80, 16, .rcx),
        .second = @splat(fixtureFragment("Resourcefulness", 144, 10, .rbx)),
    };
    family.arms[0] = first;
    family.second.?[0] = fixtureFragment("Diligence", 96, 24, .rbx);
    family.second.?[1] = fixtureFragment("TooLong", 120, 12, .rbx);
    var edits: std.ArrayList(Edit) = .empty;
    defer edits.deinit(allocator);
    try planFamily(
        allocator,
        family,
        &dictionary,
        false,
        &edits,
    );
    try std.testing.expectEqual(@as(usize, 3), edits.items.len);
    try std.testing.expectEqualStrings("Avarice", edits.items[1].original[0..first.len]);
    try std.testing.expectEqualStrings("  of greed\x00\x00\x00\x00\x00\x00", &edits.items[1].payload.?);
    try std.testing.expectEqualStrings(" hard work here ", &edits.items[2].payload.?);
    try std.testing.expect(!edits.items[2].needsStub());

    // A padded vector write must fit even when its logical string would fit.
    try std.testing.expect(encodeArm(
        family,
        first,
        "  of greed",
        15,
        false,
    ) == null);
}

test "pe_append_copy: validates every RVA in the second selection table" {
    const fixture = @import("pe_fixture.zig");
    const address = 0x1000;
    const data_address = 0x2000;
    const data = "Resourcefulness\x00";
    const scan =
        "\x48\xff\xcb" ++ // dec rbx
        x86_constants.NOP_7_BYTES ++
        NUL_SCAN_RBX;
    const head = REDUCE_RANDOM ++ SECOND_BOUNDS ++ "\x0f\x83" ++ "\x00\x00\x00\x00" ++ SECOND_INDEX;
    const dispatch = head ++ encoder.leaRipPrefix(.rdx) ++ "\x00\x00\x00\x00" ++
        SECOND_TABLE_LOAD ++ "\x00\x00\x00\x00" ++ SECOND_TABLE_JUMP;
    const table_operand = head.len + x86_constants.RIP_LEA_SIZE + SECOND_TABLE_LOAD.len;
    const arm_size = scan.len + 10 + x86_constants.NEAR_JUMP_SIZE;
    const join = dispatch.len + SECOND_ARMS * arm_size;
    const table_size = SECOND_ARMS * @sizeOf(u32);
    var image: [1200]u8 = undefined;
    try fixture.buildWithReferences(&image);
    const coff = std.coff;
    const text_header = 64 + coff.pe_signature.len + @sizeOf(coff.Header) +
        @sizeOf(coff.OptionalHeader.@"PE32+") + 6 * @sizeOf(coff.ImageDataDirectory) + @sizeOf(coff.SectionHeader);
    var section = try executable_layout.read(coff.SectionHeader, &image, text_header);
    section.virtual_size = join + 1 + table_size;
    section.size_of_raw_data = section.virtual_size;
    executable_layout.writeFixture(coff.SectionHeader, &image, text_header, section);
    const code = image[section.pointer_to_raw_data..][0..section.virtual_size];
    @memcpy(code[0..dispatch.len], dispatch);
    const default_operand = REDUCE_RANDOM.len + SECOND_BOUNDS.len + 2;
    std.mem.writeInt(u32, code[default_operand..][0..4], join - default_operand - 4, .little);
    const lea_disp = encoder.ripLeaDisplacement(address + head.len, 0).?;
    std.mem.writeInt(i32, code[head.len + 3 ..][0..4], lea_disp, .little);
    std.mem.writeInt(u32, code[table_operand..][0..4], address + join + 1, .little);
    code[join] = x86_constants.NOP_OPCODE;
    for (0..SECOND_ARMS) |i| {
        const offset = dispatch.len + i * arm_size;
        @memcpy(code[offset..][0..scan.len], scan);
        const load = offset + scan.len;
        @memcpy(code[load..][0..3], encoder.movXmmRipPrefix(.xmm0, false));
        const disp = encoder.ripLeaDisplacement(address + load, data_address).?;
        std.mem.writeInt(i32, code[load + 3 ..][0..4], disp, .little);
        @memcpy(code[load + 7 ..][0..3], "\x0f\x11\x03"); // movups [rbx], xmm0
        try encoder.writeNearJump(code[load + 10 ..][0..x86_constants.NEAR_JUMP_SIZE], address + load + 10, address + join);
        std.mem.writeInt(u32, code[join + 1 + i * 4 ..][0..4], @intCast(address + offset), .little);
    }
    const empty = fixtureFragment("", 0, 0, .rbx);
    const initial: Family = .{ .address = address, .file_offset = 0, .end = address, .prefix = empty, .arms = @splat(empty) };
    var family = initial;
    try std.testing.expect(try matchSecond(
        &image,
        code,
        0,
        data,
        data_address,
        &family,
    ));
    try std.testing.expectEqualStrings(data[0 .. data.len - 1], family.second.?[0].text[0 .. data.len - 1]);
    const table_rva = address + join + 1;
    const branch_target = address + dispatch.len;
    try std.testing.expect(family.blocksBranch(table_rva, branch_target));
    family.first_end = address + head.len;
    family.blocked = true;
    try std.testing.expect(family.firstOnly());
    try std.testing.expect(!family.blocksBranch(table_rva, branch_target));
    try std.testing.expect(family.blocksBranch(table_rva, address + 1));
    try std.testing.expect(family.second == null);

    std.mem.writeInt(u32, code[join + 1 ..][0..4], address + join, .little);
    family = initial;
    try std.testing.expect(!try matchSecond(
        &image,
        code,
        0,
        data,
        data_address,
        &family,
    ));
}
