//! Recognizes an initialized C-string prefix followed by checked append branches.

const x86_constants = @import("../x86/x86_constants.zig");
const encoder = @import("../x86/x86_encoder.zig");
const BranchIndex = @import("../common/branch_index.zig").BranchIndex;
const std = @import("std");
const elf = @import("elf.zig");
const decoder = @import("../x86/x86_decoder.zig");
const registers = @import("../x86/x86_registers.zig");
const Gpr = registers.Gpr;
const trace = @import("../x86/x86_trace.zig");
const inline_copy = @import("elf_inline_copy.zig");
const executable_layout = @import("../common/executable_layout.zig");
const Dictionary = @import("../../dictionary/Dictionary.zig");
const Plan = @import("../common/relocation_patch.zig").Plan;

const STORE_AX_AT_RBP_PLUS_12 = "\x66\x89\x45\x0c";
const LOAD_RELATIVE_TABLE_ENTRY_AND_JUMP =
    "\x89\xd2" ++ // mov edx, edx
    "\x48\x63\x04\x91" ++ // movsxd rax, DWORD PTR [rcx+rdx*4]
    "\x48\x01\xc8" ++ // add rax, rcx
    "\x3e\xff\xe0"; // notrack jmp rax
const LOAD_RDI_FROM_RBX_AND_CALL_PREFIX =
    "\x48\x89\xdf" ++ // mov rdi, rbx
    x86_constants.CALL_REL32_PREFIX; // call rel32

const PREFIX_SIZE = 13;
const INIT_SIZE = 33;
const ARG_RBX = Gpr.rbx.mask();
const ARG_RBP = Gpr.rbp.mask();
const ARG_RDI = Gpr.rdi.mask();
const ARG_RSI = Gpr.rsi.mask();
const ARG_RDX = Gpr.rdx.mask();
const TRACE_WINDOW = 4096;

const Append = struct {
    source: u64,
    original_len: usize,
    source_offset: usize,
    capacity: u32,
    next: u64,
};
const Code = struct {
    bytes: []const u8,
    text: executable_layout.Section,
    strings: executable_layout.Section,
    append_slot: u64,
    random_slot: u64,

    /// Maps an instruction address into the verified executable section.
    fn offset(self: Code, address: u64) ?usize {
        if (address < self.text.address or address - self.text.address >= self.text.size) return null;
        return @intCast(address - self.text.address);
    }
};

/// Recovers an 8+4+1 byte initializer and checks that RBX and RBP alias its base.
fn matchPrefix(code: []const u8, base_displacement: []const u8) ?[32]u8 {
    if (code.len < INIT_SIZE or !std.mem.startsWith(u8, code, encoder.movImm64Prefix(.rax)) or
        !std.mem.eql(u8, code[10..13], x86_constants.MOV_RBX_DISP32_RAX_PREFIX) or
        !std.mem.eql(u8, code[13..17], base_displacement) or code[17] != 0xb8 or
        code[19] != 0 or code[20] != 0 or code[21] != 0 or
        !std.mem.eql(u8, code[22..25], x86_constants.MOV_DWORD_RBP_PLUS_8_IMM32_PREFIX) or
        !std.mem.eql(u8, code[29..33], STORE_AX_AT_RBP_PLUS_12)) return null;
    var text: [32]u8 = @splat(0);
    @memcpy(text[0..8], code[2..10]);
    @memcpy(text[8..12], code[25..29]);
    text[12] = code[18];
    return if (std.mem.indexOfScalar(u8, text[0..PREFIX_SIZE], 0) == null) text else null;
}

/// Verifies one path to a checked append without intervening writes to the buffer.
fn appendOnPath(
    executable: []const u8,
    path: trace.Path,
    code: []const u8,
    text: executable_layout.Section,
    strings: executable_layout.Section,
    slot: u64,
) !?Append {
    if (path.end != .call) return null;
    var capacity: ?u32 = null;
    var pointer: ?struct { source: u64, target: u64 } = null;
    var destination = false;
    for (path.steps[0 .. path.steps.len - 1]) |step| {
        const effects = step.instruction.effects;
        const instruction = code[@intCast(step.address - text.address)..][0..step.instruction.length];
        const loads_destination = std.mem.eql(u8, instruction, encoder.movRegToRm(.rdi, .rbp));
        if (effects.writes_memory or effects.registers_accessed & ARG_RBX != 0 or
            (effects.registers_accessed & ARG_RBP != 0 and !loads_destination) or
            (pointer != null and effects.registers_accessed & ARG_RSI != 0) or
            (destination and effects.registers_accessed & ARG_RDI != 0)) return null;
        if (effects.registers_written & ARG_RDX != 0) {
            capacity = if (instruction.len == 5 and instruction[0] == 0xba)
                std.mem.readInt(u32, instruction[1..5], .little)
            else
                null;
        }
        if (effects.registers_written & ARG_RSI != 0) {
            pointer = if (std.mem.startsWith(u8, instruction, encoder.leaRipPrefix(.rsi)))
                .{ .source = step.address, .target = step.instruction.rip_relative_address orelse return null }
            else
                null;
        }
        if (effects.registers_written & ARG_RDI != 0)
            destination = loads_destination;
    }
    const call = path.steps[path.steps.len - 1].instruction.branch_target orelse return null;
    if (!destination or !try elf.isImportThunk(executable, call, slot)) return null;
    const source = pointer orelse return null;
    if (source.target < strings.address or source.target - strings.address >= strings.size) return null;
    const offset: usize = @intCast(source.target - strings.address);
    const data = executable[strings.offset..][0..strings.size];
    const length = std.mem.indexOfScalar(u8, data[offset..], 0) orelse return null;
    const limit = capacity orelse return null;
    if (PREFIX_SIZE + length >= limit) return null;
    return .{
        .source = source.source,
        .original_len = length,
        .source_offset = strings.offset + offset,
        .capacity = limit,
        .next = path.end_address + path.steps[path.steps.len - 1].instruction.length,
    };
}

/// Confirms the initializer still has the object and buffer registers from its base load.
fn preservesBaseRegisters(bytes: []const u8, source: u64) bool {
    var cursor: usize = 0;
    while (cursor < bytes.len) {
        const instruction = decoder.decode(bytes[cursor..], source + cursor) catch return false;
        if (instruction.flow != .next or instruction.effects.registers_written & (ARG_RBP | ARG_RBX) != 0) return false;
        cursor += instruction.length;
    }
    return true;
}

/// Records both instruction boundaries and interior bytes for entry validation.
fn addPath(region: *std.AutoHashMap(u64, bool), path: trace.Path) !bool {
    for (path.steps) |step| {
        for (0..step.instruction.length) |offset| {
            const start = offset == 0;
            const entry = try region.getOrPut(step.address + offset);
            if (entry.found_existing and entry.value_ptr.* != start) return false;
            entry.value_ptr.* = start;
        }
    }
    return true;
}

/// Skips compiler padding and follows a direct jump after a checked append.
fn continuation(code: Code, start: u64, members: *std.AutoHashMap(u64, bool)) !?u64 {
    const bytes = code.bytes[code.text.offset..][0..code.text.size];
    var address = start;
    for (0..4) |_| {
        const offset = code.offset(address) orelse return null;
        const tail = bytes[offset..];
        const instruction = decoder.decode(tail, address) catch return null;
        const is_padding = tail[0] == x86_constants.NOP_OPCODE or
            std.mem.startsWith(u8, tail, x86_constants.NOP_4_BYTES);
        if (!is_padding and instruction.flow != .jump) return address;
        const steps = [_]trace.Step{.{ .address = address, .instruction = instruction }};
        if (!try addPath(members, .{ .steps = &steps, .end = .outside_code, .end_address = address })) return null;
        if (instruction.flow == .jump) return instruction.branch_target;
        address += instruction.length;
    }
    return null;
}

/// Checks the relative jump-table dispatch used after the second random choice.
fn switchTable(code: Code, address: u64) !?[]const u8 {
    const indirect_offset = 25;
    const table_lea_offset = 9;
    const offset = code.offset(address) orelse return null;
    if (offset < indirect_offset or code.text.size - offset < 3) return null;
    const start = offset - indirect_offset;
    const dispatch = code.bytes[code.text.offset + start ..][0..28];
    if (!std.mem.startsWith(u8, dispatch, x86_constants.CMP_EDX_IMM8_PREFIX) or
        !std.mem.eql(u8, dispatch[3..5], x86_constants.JA_REL32_PREFIX) or
        !std.mem.eql(u8, dispatch[9..12], encoder.leaRipPrefix(.rcx)) or
        !std.mem.eql(u8, dispatch[16..], LOAD_RELATIVE_TABLE_ENTRY_AND_JUMP)) return null;
    const count = @as(usize, dispatch[2]) + 1;
    if (count > 32) return null;
    const address_of_lea = code.text.address + start + table_lea_offset;
    const lea = decoder.decode(dispatch[table_lea_offset..], address_of_lea) catch return null;
    const table = lea.rip_relative_address orelse return null;
    if (table < code.strings.address or table - code.strings.address > code.strings.size) return null;
    const relative: usize = @intCast(table - code.strings.address);
    const length = count * @sizeOf(i32);
    if (length > code.strings.size - relative) return null;
    return code.bytes[code.strings.offset + relative ..][0..length];
}

/// Traces one or more local paths without crossing calls.
fn traceAt(
    allocator: std.mem.Allocator,
    code: Code,
    address: u64,
    low: usize,
    high: usize,
) !?trace.Trace {
    const offset = code.offset(address) orelse return null;
    if (offset < low or offset >= high) return null;
    return trace.trace(
        allocator,
        code.bytes[code.text.offset + low ..][0 .. high - low],
        code.text.address +
            low,
        address,
        .{},
    ) catch |err| switch (err) {
        error.PathLimitExceeded => null,
        else => return err,
    };
}

/// Confirms that a path reaches the parsed jump table without modifying the destination.
fn validDispatch(path: trace.Path) bool {
    if (path.steps.len < 7) return false;
    const dispatch = path.steps[path.steps.len - 7 ..];
    if (dispatch[0].address + 25 != path.end_address) return false;
    var next = dispatch[0].address;
    for (dispatch) |step| {
        if (step.address != next) return false;
        next += step.instruction.length;
    }
    for (path.steps) |step| {
        const effects = step.instruction.effects;
        if (effects.writes_memory or effects.registers_accessed & (ARG_RBX | ARG_RBP) != 0) return false;
    }
    return true;
}

/// Collects all cases of a bounded second append and validates the common continuation.
fn collectTail(
    allocator: std.mem.Allocator,
    code: Code,
    first: []const Append,
    appends: *std.ArrayList(Append),
    members: *std.AutoHashMap(u64, bool),
    low: usize,
    high: usize,
) !bool {
    const bytes = code.bytes[code.text.offset..][0..code.text.size];
    const join = (try continuation(code, first[0].next, members)) orelse return false;
    for (first[1..]) |append| {
        if ((try continuation(code, append.next, members)) != join) return false;
    }
    const separator_paths = (try traceAt(
        allocator,
        code,
        join,
        low,
        high,
    )) orelse return false;
    defer separator_paths.deinit(allocator);
    if (separator_paths.paths.len != 1) return false;
    const separator_path = separator_paths.paths[0];
    const separator = (try appendOnPath(
        code.bytes,
        separator_path,
        bytes,
        code.text,
        code.strings,
        code.append_slot,
    )) orelse return false;
    if (!try addPath(members, separator_path)) return false;
    try appends.append(allocator, separator);
    const rng_offset = code.offset(separator.next) orelse return false;
    const rng = decoder.decode(bytes[rng_offset..], separator.next) catch return false;
    if (rng.flow != .call or !try elf.isImportThunk(code.bytes, rng.branch_target orelse
        return false, code.random_slot)) return false;
    const steps = [_]trace.Step{.{ .address = separator.next, .instruction = rng }};
    if (!try addPath(members, .{ .steps = &steps, .end = .call, .end_address = separator.next })) return false;
    const dispatch = (try traceAt(
        allocator,
        code,
        separator.next + rng.length,
        low,
        high,
    )) orelse return false;
    defer dispatch.deinit(allocator);
    if (dispatch.paths.len != 2) return false;
    var exit: ?u64 = null;
    var table_seen = false;
    for (dispatch.paths) |path| {
        if (!try addPath(members, path)) return false;
        if (path.end == .call) {
            const append = (try appendOnPath(
                code.bytes,
                path,
                bytes,
                code.text,
                code.strings,
                code.append_slot,
            )) orelse
                return false;
            const next = (try continuation(code, append.next, members)) orelse return false;
            if (exit != null and exit.? != next) return false;
            exit = next;
            try appends.append(allocator, append);
            continue;
        }
        if (table_seen or path.end != .indirect_jump or !validDispatch(path)) return false;
        const table = (try switchTable(code, path.end_address)) orelse return false;
        const table_address = code.strings.address + (@intFromPtr(table.ptr) - @intFromPtr(
            code.bytes.ptr,
        ) - code.strings.offset);
        table_seen = true;
        var index: usize = 0;
        while (index < table.len) : (index += @sizeOf(i32)) {
            const target = @as(i128, table_address) + std.mem.readInt(i32, table[index..][0..4], .little);
            const case_address = std.math.cast(u64, target) orelse return false;
            const cases = (try traceAt(
                allocator,
                code,
                case_address,
                low,
                high,
            )) orelse return false;
            defer cases.deinit(allocator);
            if (cases.paths.len != 1) return false;
            const branch = cases.paths[0];
            const append = (try appendOnPath(
                code.bytes,
                branch,
                bytes,
                code.text,
                code.strings,
                code.append_slot,
            )) orelse return false;
            if (!try addPath(members, branch)) return false;
            const next = (try continuation(code, append.next, members)) orelse return false;
            if (exit != null and exit.? != next) return false;
            exit = next;
            try appends.append(allocator, append);
        }
    }
    const end = code.offset(exit orelse return false) orelse return false;
    return table_seen and std.mem.startsWith(u8, bytes[end..], LOAD_RDI_FROM_RBX_AND_CALL_PREFIX);
}

/// Bounds a stage by its longest original or translated alternative.
fn stageBound(executable: []const u8, dictionary: *const Dictionary, appends: []const Append) !usize {
    var maximum: usize = 0;
    for (appends) |append| {
        const original = executable[append.source_offset..][0..append.original_len];
        const translation = (try dictionary.get(.{ .original_string = original })) orelse original;
        maximum = @max(maximum, @max(original.len, translation.len));
    }
    return maximum;
}

/// Returns whether all combinations fit, including the terminating NUL.
fn fitsChain(
    prefix: usize,
    first: usize,
    separator: usize,
    last: usize,
    capacity: usize,
) bool {
    var remaining = capacity;
    for ([_]usize{ prefix, first, separator, last }) |length| {
        if (length >= remaining) return false;
        remaining -= length;
    }
    return true;
}

/// Plans matching initializers and checks how much each append may grow.
pub fn plan(
    allocator: std.mem.Allocator,
    branches: *BranchIndex,
    executable: []const u8,
    strings: executable_layout.Section,
    dictionary: *const Dictionary,
    result: *Plan,
) !void {
    const text = (try elf.namedCodeSection(executable, ".text")) orelse return;
    const append_slot = (try elf.findImportSlot(executable, "__strcat_chk")) orelse return;
    const random_slot = (try elf.findImportSlot(executable, "_Z10mt_trandomv")) orelse return;
    const code = executable[text.offset..][0..text.size];
    var cursor: usize = 0;
    while (std.mem.indexOfPos(u8, code, cursor, x86_constants.LEA_RBP_RBX_DISP32_PREFIX)) |base| {
        cursor = base + x86_constants.LEA_RBP_RBX_DISP32_PREFIX.len;
        if (code.len - base < 7) break;
        const recent = code[base + 7 ..][0..@min(code.len - base - 7, 32)];
        const offset = base + 7 + (std.mem.indexOf(u8, recent, encoder.movImm64Prefix(.rax)) orelse continue);
        const original = matchPrefix(code[offset..], code[base + 3 ..][0..4]) orelse continue;
        if (!preservesBaseRegisters(code[base + 7 .. offset], text.address + base + 7)) continue;
        const translation = (try dictionary.get(.{ .original_string = original[0..PREFIX_SIZE] })) orelse continue;
        if (translation.len > PREFIX_SIZE or std.mem.indexOfScalar(u8, translation, 0) != null) continue;
        const stop = offset + INIT_SIZE;
        const random = decoder.decode(code[stop..], text.address + stop) catch continue;
        if (random.flow != .call or !try elf.isImportThunk(executable, random.branch_target orelse
            continue, random_slot)) continue;
        const start = stop + random.length;
        const end = @min(code.len, start + TRACE_WINDOW);
        const paths = trace.trace(
            allocator,
            code[start..end],
            text.address +
                start,
            text.address + start,
            .{},
        ) catch |err| switch (err) {
            error.PathLimitExceeded => continue,
            else => return err,
        };
        defer paths.deinit(allocator);
        var members = std.AutoHashMap(u64, bool).init(allocator);
        defer members.deinit();
        var appends: std.ArrayList(Append) = .empty;
        defer appends.deinit(allocator);
        for (paths.paths) |path| {
            const append = (try appendOnPath(
                executable,
                path,
                code,
                text,
                strings,
                append_slot,
            )) orelse break;
            if (!try addPath(&members, path)) break;
            try appends.append(allocator, append);
        }
        if (appends.items.len == 0 or appends.items.len != paths.paths.len or
            try branches.hasExternalBranchEntry(allocator, executable, &members)) continue;

        const first_count = appends.items.len;
        var full_chain = false;
        var chain_members = try members.clone();
        defer chain_members.deinit();
        const context: Code = .{
            .bytes = executable,
            .text = text,
            .strings = strings,
            .append_slot = append_slot,
            .random_slot = random_slot,
        };
        const first = try allocator.dupe(Append, appends.items);
        defer allocator.free(first);
        if (try collectTail(
            allocator,
            context,
            first,
            &appends,
            &chain_members,
            start,
            end,
        )) {
            var capacity: usize = std.math.maxInt(usize);
            for (appends.items) |append| capacity = @min(capacity, append.capacity);
            full_chain = fitsChain(
                translation.len,
                try stageBound(executable, dictionary, first),
                try stageBound(executable, dictionary, appends.items[first_count..][0..1]),
                try stageBound(executable, dictionary, appends.items[first_count + 1 ..]),
                capacity,
            ) and !try branches.hasExternalBranchEntry(allocator, executable, &chain_members);
        }
        if (!full_chain) appends.shrinkRetainingCapacity(first_count);
        var candidate: inline_copy.Candidate = .{
            .block = text.address + base,
            .address = text.address + offset,
            .file_offset = text.offset + offset,
            .span = INIT_SIZE,
            .constructor = 0,
            .original = original,
            .original_len = PREFIX_SIZE,
            .kept = @splat(0),
            .kept_len = 0,
            .destination = .rbp,
        };
        const width = inline_copy.payloadWidth(candidate, translation.len) orelse continue;
        // The inline copy writes the full SIMD payload, including padding.
        var fits_payload = true;
        for (appends.items) |append| {
            if (append.capacity < width) {
                fits_payload = false;
                break;
            }
        }
        if (!fits_payload) continue;

        try branches.markInlineBranchEntries(allocator, executable, inline_copy.Candidate, (&candidate)[0..1]);
        if (!try result.recordInlineCopy(candidate, translation)) continue;
        for (appends.items) |append| {
            const original_append = executable[append.source_offset..][0..append.original_len];
            const limit = if (full_chain)
                ((try dictionary.get(.{ .original_string = original_append })) orelse original_append).len
            else
                append.original_len + PREFIX_SIZE - translation.len;
            const entry = try result.checked_appends.getOrPut(allocator, append.source);
            entry.value_ptr.* = if (entry.found_existing) @min(entry.value_ptr.*, limit) else limit;
        }
    }
}

test "elf_checked_append: recovers a prefix only when both stores use the same buffer" {
    const displacement = "\xb8\x01\x00\x00";
    const code =
        "\x48\xb8abcdefgh" ++ // movabs rax, 0x6867666564636261
        "\x48\x89\x83" ++ displacement ++ // mov [rbx+disp32], rax
        "\xb8m\x00\x00\x00" ++ // mov eax, 0x6d
        "\xc7\x45\x08ijkl" ++ // mov dword ptr [rbp+8], 0x6c6b6a69
        "\x66\x89\x45\x0c"; // mov [rbp+0xc], ax
    const prefix = matchPrefix(code, displacement).?;
    try std.testing.expectEqualSlices(u8, "abcdefghijklm", prefix[0..PREFIX_SIZE]);
    try std.testing.expect(matchPrefix(code, "\xb9\x01\x00\x00") == null);
}

test "elf_checked_append: bounds the entire chain including the terminator" {
    try std.testing.expect(fitsChain(
        10,
        11,
        5,
        9,
        36,
    ));
    try std.testing.expect(!fitsChain(
        10,
        11,
        5,
        9,
        35,
    ));
}
