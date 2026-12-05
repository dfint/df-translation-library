//! Translates a bounded prefix and the branches that append to it in a PE scratch buffer.

const x86_constants = @import("../x86/x86_constants.zig");
const BranchIndex = @import("../common/branch_index.zig").BranchIndex;
const std = @import("std");
const decoder = @import("../x86/x86_decoder.zig");
const registers = @import("../x86/x86_registers.zig");
const encoding = @import("../x86/x86_encoding_common.zig");
const encoder = @import("../x86/x86_encoder.zig");
const Gpr = registers.Gpr;
const pe = @import("pe.zig");
const executable_layout = @import("../common/executable_layout.zig");
const Dictionary = @import("../../Dictionary.zig");

const LEA_RCX_AT_RBX_MINUS_ONE = encoder.leaBase(.rcx, .rbx, @as(i8, -1));
const LEA_RAX_AT_RBX_MINUS_ONE = encoder.leaBase(.rax, .rbx, @as(i8, -1));

const BUFFER_BASE_LEA = encoder.leaBasePrefix(.rbx, .r14, i32);
const BUFFER_BASE_LEA_SIZE = BUFFER_BASE_LEA.len + @sizeOf(i32);
const RANDOM_FUNCTION_PREFIX =
    "\x40\x53" ++ // rex push rbx
    "\x48\x83\xec\x10" ++ // sub rsp, 0x10
    "\x48\x0f\xbf\x05"; // movsx rax, WORD PTR [rip + disp32] (operand follows)
const CHOICE =
    "\x8b\xc8" ++ // mov ecx, eax
    "\xb8\x03\x00\x00\x00" ++ // mov eax, 0x3
    "\xf7\xe1" ++ // mul ecx
    "\x8b\xc1" ++ // mov eax, ecx
    "\x2b\xc2" ++ // sub eax, edx
    "\xd1\xe8" ++ // shr eax, 1
    "\x03\xc2" ++ // add eax, edx
    "\xc1\xe8\x1e" ++ // shr eax, 0x1e
    "\x69\xc0\x01\x00\x00\x80" ++ // imul eax, eax, 0x80000001
    "\x03\xc8" ++ // add ecx, eax
    "\xb8\xff\xff\xff\x4f" ++ // mov eax, 0x4fffffff
    "\xf7\xe1" ++ // mul ecx
    "\xc1\xea\x1b" ++ // shr edx, 0x1b
    "\x85\xd2"; // test edx, edx
const ARMS = 5;
const MAX_SPAN = 512;
const CALL_SIZE = 5;
const FRAGMENT_BUFFER_SIZE = 14;
const MAX_FRAGMENT_CODE_SIZE = 32;
const JUMP_SIZE = encoding.NEAR_JUMP_SIZE;

const Load = struct { prefix: []const u8, width: usize };
const loads = [_]Load{
    .{ .prefix = x86_constants.MOVSD_XMM0_RIP_PREFIX, .width = 8 },
    .{ .prefix = x86_constants.MOV_EAX_RIP_PREFIX, .width = 4 },
    .{ .prefix = x86_constants.MOVZX_EAX_WORD_RIP_PREFIX, .width = 2 },
    .{ .prefix = x86_constants.MOVZX_EAX_BYTE_RIP_PREFIX, .width = 1 },
};

const Fragment = struct {
    offset: usize,
    span: usize,
    register: Gpr,
    text: [FRAGMENT_BUFFER_SIZE]u8,
    len: usize,
};

const Edge = struct { source: u64, target: u64 };
const Family = struct {
    address: u64,
    file_offset: usize,
    end: u64,
    prefix: Fragment,
    arms: [ARMS]Fragment,
    separator: ?Fragment = null,
    edges: [3 * ARMS + 2]Edge = @splat(.{ .source = 0, .target = 0 }),
    edge_count: usize = 0,
    blocked: bool = false,

    /// Blocks any direct entry that can bypass the shortened prefix or the scans.
    pub fn blocksBranch(self: Family, source: u64, target: u64) bool {
        if (target <= self.address or target >= self.end) return false;
        for (self.edges[0..self.edge_count]) |edge| {
            if (edge.source == source and edge.target == target) return false;
        }
        return true;
    }
};

pub const Edit = struct {
    original: [FRAGMENT_BUFFER_SIZE]u8,
    original_len: usize,
    offset: usize,
    address: u64,
    span: usize,
    code_size: usize,
    code: [MAX_FRAGMENT_CODE_SIZE]u8,

    /// Returns whether a direct jump to a separate code block is required.
    pub fn needsStub(self: Edit) bool {
        return self.code_size > self.span;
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
    const text = (try pe.namedCodeSection(executable, ".text")) orelse return allocator.alloc(Edit, 0);
    const code = executable[text.offset..][0..text.size];
    const data = executable[section.offset..][0..section.size];
    var families: std.ArrayList(Family) = .empty;
    defer families.deinit(allocator);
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

    var edits: std.ArrayList(Edit) = .empty;
    defer edits.deinit(allocator);
    for (families.items) |family| {
        if (family.blocked) continue;
        const prefix = family.prefix;
        const translation = (try dictionary.get(.{ .original_string = prefix.text[0..prefix.len] })) orelse continue;
        if (translation.len > prefix.len) continue;
        const prefix_edit = encode(family.file_offset, family.address, prefix, translation) orelse continue;
        if (prefix_edit.needsStub()) continue;
        try edits.append(allocator, prefix_edit);
        const separator = family.separator.?;
        var separator_length = separator.len;
        if (try dictionary.get(.{ .original_string = separator.text[0..separator.len] })) |value| {
            if (value.len <= separator.len) {
                if (encode(family.file_offset, family.address, separator, value)) |edit| {
                    if (!edit.needsStub()) {
                        try edits.append(allocator, edit);
                        separator_length = value.len;
                    }
                }
            }
        }
        for (family.arms) |arm| {
            const value = (try dictionary.get(.{ .original_string = arm.text[0..arm.len] })) orelse continue;
            if (!fitsPath(
                prefix.len,
                arm.len,
                separator.len,
                translation.len,
                value.len,
                separator_length,
            )) continue;
            if (encode(family.file_offset, family.address, arm, value)) |edit| {
                if (edit.needsStub() and (!can_write_stub or edit.span < JUMP_SIZE)) continue;
                try edits.append(allocator, edit);
            }
        }
    }
    return edits.toOwnedSlice(allocator);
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
    return new_prefix <= old_prefix and new_separator <= old_separator and
        new_prefix + new_arm + new_separator <= old_prefix + old_arm + old_separator;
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
    return family;
}

/// Resolves a near call without following it.
fn callTarget(code: []const u8, address: u64, offset: usize) ?u64 {
    if (offset >= code.len or code[offset] != x86_constants.CALL_REL32_OPCODE) return null;
    const instruction = decoder.decode(code[offset..], address + offset) catch return null;
    return instruction.branch_target;
}

/// Records a verified JE/JNE edge and returns its target within the code window.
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
    const register: Gpr = if (std.mem.startsWith(
        u8,
        tail,
        &LEA_RCX_AT_RBX_MINUS_ONE,
    )) .rcx else if (std.mem.startsWith(u8, tail, &LEA_RAX_AT_RBX_MINUS_ONE)) .rax else return null;
    var cursor = start + LEA_RCX_AT_RBX_MINUS_ONE.len;
    const nop_encodings = [_][]const u8{
        x86_constants.NOP_2_BYTES,
        x86_constants.NOP_5_BYTES,
        x86_constants.NOP_6_BYTES,
        x86_constants.NOP_8_BYTES,
    };
    for (nop_encodings) |nop| {
        if (std.mem.startsWith(u8, code[cursor..], nop)) {
            cursor += nop.len;
            break;
        }
    }
    const loop = if (register == .rcx)
        "\x48\x8d\x49\x01\x80\x39\x00\x75\xf7"
    else
        "\x48\x8d\x40\x01\x80\x38\x00\x75\xf7";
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
        if (target < data_address or target - data_address > data.len or width > data.len - (target - data_address) or
            width > fragment.text.len - fragment.len) return null;
        const store = tail[instruction.length..];
        const next = storeSize(store, register, width, fragment.len) orelse return null;
        @memcpy(fragment.text[fragment.len..][0..width], data[@intCast(target - data_address)..][0..width]);
        offset += instruction.length + next;
        fragment.len += width;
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
        8 => x86_constants.MOVSD_STORE_PREFIX,
        4 => x86_constants.MOV_REG_TO_RM_PREFIX,
        2 => x86_constants.MOV_WORD_REG_TO_RM_PREFIX,
        1 => x86_constants.MOV_BYTE_REG_TO_RM_PREFIX,
        else => return null,
    };
    const size = op.len + 1 + @as(usize, @intFromBool(displacement != 0));
    if (code.len < size or !std.mem.startsWith(u8, code, op)) return null;
    const mode: u8 = if (displacement == 0) 0 else 0x40;
    if (code[op.len] != mode | register.encoding() or
        (displacement != 0 and code[op.len + 1] != displacement)) return null;
    return size;
}

/// Encodes exact-width stores so even the final NUL stays within the path's write budget.
fn encode(base_offset: usize, address: u64, fragment: Fragment, translation: []const u8) ?Edit {
    if (translation.len == 0 or translation.len >= FRAGMENT_BUFFER_SIZE or fragment.span > MAX_FRAGMENT_CODE_SIZE or
        std.mem.indexOfScalar(u8, translation, 0) != null) return null;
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
        if (width == 1) {
            // A single byte can only be the trailing NUL after at least one translated byte.
            const displacement: i8 = @intCast(offset);
            const store = switch (fragment.register) {
                inline .rax, .rbx, .rcx => |base| encoder.movByteImmediate(base, displacement, 0),
                else => return null,
            };
            if (store.len > edit.code.len - cursor) return null;
            @memcpy(edit.code[cursor..][0..store.len], &store);
            cursor += store.len;
            break;
        }
        const opcode: []const u8 = switch (width) {
            4 => x86_constants.MOV_IMM_TO_RM_PREFIX,
            2 => x86_constants.MOV_WORD_IMM_TO_RM_PREFIX,
            else => unreachable,
        };
        const mode: u8 = if (offset == 0) 0 else 0x40;
        const size = opcode.len + 1 + @as(usize, @intFromBool(offset != 0)) + width;
        if (size > edit.code.len - cursor) return null;
        @memcpy(edit.code[cursor..][0..opcode.len], opcode);
        cursor += opcode.len;
        edit.code[cursor] = mode | fragment.register.encoding();
        cursor += 1;
        if (offset != 0) {
            edit.code[cursor] = @intCast(offset);
            cursor += 1;
        }
        @memcpy(edit.code[cursor..][0..width], bytes[offset..][0..width]);
        cursor += width;
        offset += width;
    }
    edit.code_size = cursor;
    return edit;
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
