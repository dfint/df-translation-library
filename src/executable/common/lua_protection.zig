//! Detects embedded Lua tables and code ranges so Lua strings are not broken by patching or extraction.

const std = @import("std");
const elf = @import("../elf/elf.zig");
const pe = @import("../pe/pe.zig");
const pe_fixture = @import("../pe/pe_fixture.zig");
const executable_layout = @import("executable_layout.zig");
const padding_patch = @import("padding_patch.zig");

/// Unambiguous Lua keywords used to verify `luaX_tokens` without relying on fixed table indices.
const lua_keyword_anchors = [_][]const u8{
    "elseif",
    "goto",
    "nil",
};

/// Unambiguous Lua metamethod names used to verify `luaT_eventname` without relying on fixed indices.
const lua_metamethod_anchors = [_][]const u8{
    "__index",
    "__newindex",
    "__concat",
};

/// Unambiguous Lua type names used to verify `luaT_typenames_` without relying on fixed indices.
const lua_typename_anchors = [_][]const u8{
    "no value",
    "userdata",
    "thread",
    "upvalue",
};

/// Non-keyword operator and sentinel tokens that follow `"while"` in Lua 5.4's `luaX_tokens`.
const lua_extra_tokens = [_][]const u8{
    "//",
    "..",
    "...",
    "==",
    ">=",
    "<=",
    "~=",
    "<<",
    ">>",
    "::",
    "<eof>",
    "<number>",
    "<integer>",
    "<name>",
    "<string>",
};

/// Unambiguous Lua runtime strings used to locate Lua's code range in `.text`.
const lua_code_anchors = [_][]const u8{
    "__tostring",
    "Lua 5.4",
    "PANIC: unprotected error in call to Lua API (%s)\n",
    "break outside loop at line %d",
    "lua_debug> ",
};

/// Unambiguous Lua C-API function/library names used to seed `luaL_Reg` table scanning.
const lua_reg_anchors = [_][]const u8{
    "_VERSION",
    "collectgarbage",
    "concat",
    "coroutine",
    "difftime",
    "getmetatable",
    "gmatch",
    "isyieldable",
    "searchpath",
    "setmetatable",
    "setvbuf",
    "tmpfile",
    "tointeger",
    "utf8",
    "xpcall",
};

/// Half-open `[begin, end)` virtual address range of a verified Lua function.
pub const CodeRange = struct {
    begin: u64,
    end: u64,

    /// Orders code ranges by starting address for sorting and merging.
    fn lessThan(_: void, left: CodeRange, right: CodeRange) bool {
        return if (left.begin == right.begin) left.end < right.end else left.begin < right.begin;
    }
};

/// Holds the detected Lua code ranges and protected string addresses.
pub const Protected = struct {
    addresses: std.AutoHashMapUnmanaged(u64, void) = .empty,
    unresolved_sources: std.AutoHashMapUnmanaged(u64, void) = .empty,
    sorted_addresses: []u64 = &.{},
    code_ranges: []CodeRange = &.{},
    has_lua: bool = false,

    /// Releases allocated address map, sorted address slice, and code-range memory.
    pub fn deinit(self: *Protected, allocator: std.mem.Allocator) void {
        if (self.sorted_addresses.len != 0) allocator.free(self.sorted_addresses);
        if (self.code_ranges.len != 0) allocator.free(self.code_ranges);
        self.unresolved_sources.deinit(allocator);
        self.addresses.deinit(allocator);
    }

    /// Returns whether any verified Lua code ranges were recorded.
    pub fn hasCodeRange(self: *const Protected) bool {
        return self.code_ranges.len != 0 or self.unresolved_sources.count() != 0;
    }

    /// Returns whether `address` is referenced by embedded Lua tables or Lua code.
    pub fn isProtectedAddress(self: *const Protected, address: ?u64) bool {
        const addr = address orelse return false;
        return self.addresses.contains(addr);
    }

    /// Returns whether any protected Lua target falls within `[start, start + length)`.
    pub fn hasProtectedAddressInSpan(self: *const Protected, start: u64, length: usize) bool {
        if (length == 0) return false;
        if (self.sorted_addresses.len == 0) return self.isProtectedAddress(start);
        return hasAddressInSortedSpan(self.sorted_addresses, start, length);
    }

    /// Returns whether `source` falls within a verified embedded Lua function range or anchor instruction.
    pub fn isLuaCode(self: *const Protected, source: u64) bool {
        if (!self.has_lua) return false;
        return isAddressInCodeRanges(self.code_ranges, &self.unresolved_sources, source);
    }

    /// Returns whether sorted `refs` contain at least one RIP-relative reference to `address` outside Lua code.
    pub fn hasGameCodeReference(self: *const Protected, refs: []const padding_patch.Reference, address: u64) bool {
        var index = std.sort.lowerBound(padding_patch.Reference, refs, address, compareRefTarget);
        while (index < refs.len and refs[index].target == address) : (index += 1) {
            if (refs[index].kind == .rip_relative and !self.isLuaCode(refs[index].source)) return true;
        }
        return false;
    }
};

/// Returns whether any address in sorted `sorted_addresses` falls within `[start, start + length)`.
pub fn hasAddressInSortedSpan(sorted_addresses: []const u64, start: u64, length: usize) bool {
    if (length == 0 or sorted_addresses.len == 0) return false;
    const end = std.math.add(u64, start, length) catch std.math.maxInt(u64);
    const index = std.sort.lowerBound(u64, sorted_addresses, start, compareAddress);
    return index < sorted_addresses.len and sorted_addresses[index] < end;
}

/// Returns whether `source` falls within `code_ranges` or `unresolved_sources`.
pub fn isAddressInCodeRanges(
    code_ranges: []const CodeRange,
    unresolved_sources: *const std.AutoHashMapUnmanaged(u64, void),
    source: u64,
) bool {
    if (unresolved_sources.contains(source)) return true;
    if (code_ranges.len == 0) return false;
    var low: usize = 0;
    var high: usize = code_ranges.len;
    while (low < high) {
        const mid = low + (high - low) / 2;
        if (code_ranges[mid].begin <= source) {
            low = mid + 1;
        } else {
            high = mid;
        }
    }
    if (low == 0) return false;
    return source < code_ranges[low - 1].end;
}

/// Appends the enclosing function bounds for `address` to `ranges`, or records an unresolved source.
pub fn appendCodeRangeForAddress(
    allocator: std.mem.Allocator,
    executable: []const u8,
    address: u64,
    is_elf: bool,
    is_entry: bool,
    ranges: *std.ArrayList(CodeRange),
    unresolved: *std.AutoHashMapUnmanaged(u64, void),
) !void {
    if (is_elf) {
        if (elf.functionBoundsAt(executable, address, is_entry) catch null) |bounds| {
            try ranges.append(allocator, .{ .begin = bounds.begin, .end = bounds.end });
            return;
        }
    } else {
        if (pe.runtimeFunctionBounds(executable, address) catch null) |bounds| {
            try ranges.append(allocator, .{ .begin = bounds.begin, .end = bounds.end });
            return;
        }
        if (is_entry) {
            if (pe.leafFunctionBoundsAt(executable, address) catch null) |bounds| {
                try ranges.append(allocator, .{ .begin = bounds.begin, .end = bounds.end });
                return;
            }
        }
    }
    try unresolved.put(allocator, address, {});
}

/// Sorts and merges overlapping or adjacent verified function ranges.
pub fn mergeCodeRanges(allocator: std.mem.Allocator, raw: []CodeRange) ![]CodeRange {
    if (raw.len == 0) return &.{};
    std.mem.sort(CodeRange, raw, {}, CodeRange.lessThan);
    var merged: std.ArrayList(CodeRange) = .empty;
    errdefer merged.deinit(allocator);
    try merged.append(allocator, raw[0]);
    for (raw[1..]) |range| {
        const last = &merged.items[merged.items.len - 1];
        if (range.begin <= last.end) {
            last.end = @max(last.end, range.end);
        } else {
            try merged.append(allocator, range);
        }
    }
    return merged.toOwnedSlice(allocator);
}

/// Orders addresses for binary search.
fn compareAddress(address: u64, candidate: u64) std.math.Order {
    return std.math.order(address, candidate);
}

/// Orders references by target address for binary search.
fn compareRefTarget(address: u64, ref: padding_patch.Reference) std.math.Order {
    return std.math.order(address, ref.target);
}

/// Orders ELF data pointers by slot address for binary search.
fn compareDataPointerSlot(slot_address: u64, pointer: elf.DataPointer) std.math.Order {
    return std.math.order(slot_address, pointer.slot_address);
}

/// Abstracts reading 64-bit pointer slots from PE file offsets or ELF virtual addresses.
const PointerSource = union(enum) {
    pe: struct {
        executable: []const u8,
        bias: u64,
    },
    elf: []const elf.DataPointer,

    /// Reads the resolved target address at `slot`, or null if absent or zero.
    fn readAt(self: PointerSource, slot: u64) ?u64 {
        switch (self) {
            .pe => |pe_src| {
                const offset = std.math.cast(usize, slot) orelse return null;
                return readTablePointer(pe_src.executable, offset, pe_src.bias);
            },
            .elf => |slots| {
                const index = std.sort.lowerBound(elf.DataPointer, slots, slot, compareDataPointerSlot);
                if (index < slots.len and slots[index].slot_address == slot) {
                    const target = slots[index].target;
                    return if (target == 0) null else target;
                }
                return null;
            },
        }
    }
};

/// Returns whether `address` falls inside an executable code section.
fn isCodeAddress(executable: []const u8, address: u64, is_elf: bool) bool {
    if (is_elf) return (elf.codeSectionAt(executable, address) catch return false) != null;
    return (pe.codeSectionAt(executable, address) catch return false) != null;
}

/// Returns whether `text` matches any entry in `list`.
fn matchesAny(text: []const u8, list: []const []const u8) bool {
    for (list) |item| {
        if (std.mem.eql(u8, text, item)) return true;
    }
    return false;
}

const MAX_KEYWORD_LEN: usize = 16;
const MAX_REG_ANCHOR_LEN: usize = 16;
const MAX_CODE_ANCHOR_LEN: usize = 64;

/// Returns the NUL-terminated string at `address` inside `section` within `max_len` bytes, or null.
fn literalPrefixInSection(data: []const u8, section_address: u64, address: u64, max_len: usize) ?[]const u8 {
    if (address < section_address) return null;
    const offset = address - section_address;
    if (offset >= data.len) return null;
    const tail = data[@intCast(offset)..];
    const window = tail[0..@min(tail.len, max_len + 1)];
    const end = std.mem.indexOfScalar(u8, window, 0) orelse return null;
    return window[0..end];
}

/// Returns whether `address` points within `section`.
fn isAddressInSection(data: []const u8, section_address: u64, address: u64) bool {
    return address >= section_address and address - section_address < data.len;
}

/// Returns whether `text` is a short lowercase ASCII keyword candidate (`a..z`).
fn isKeywordCandidate(text: []const u8) bool {
    if (text.len == 0 or text.len > 16) return false;
    for (text) |byte| {
        if (byte < 'a' or byte > 'z') return false;
    }
    return true;
}

/// Returns whether `text` is a Lua metamethod name candidate (`__` followed by lowercase ASCII).
fn isMetamethodCandidate(text: []const u8) bool {
    return text.len >= 4 and text.len <= 16 and std.mem.startsWith(u8, text, "__") and isKeywordCandidate(text[2..]);
}

/// Returns whether `text` is a Lua type name candidate (`a..z` or `"no value"`).
fn isTypenameCandidate(text: []const u8) bool {
    return isKeywordCandidate(text) or std.mem.eql(u8, text, "no value");
}

/// Returns the contiguous `[scan_start, scan_end)` slot range of matching pointers around `seed_slot`,
/// and if all `anchors` are present, extends `scan_end` across any trailing `extra_tokens`.
fn findStringTableBounds(
    ptr_src: PointerSource,
    data: []const u8,
    section_address: u64,
    seed_slot: u64,
    predicate: *const fn ([]const u8) bool,
    anchors: []const []const u8,
    extra_tokens: []const []const u8,
) struct { scan_start: u64, scan_end: u64, count: ?usize } {
    const pointer_size = @sizeOf(u64);
    var start = seed_slot;
    while (start >= pointer_size) {
        const prev = start - pointer_size;
        const addr = ptr_src.readAt(prev) orelse break;
        const text = literalPrefixInSection(data, section_address, addr, MAX_KEYWORD_LEN) orelse break;
        if (!predicate(text)) break;
        start = prev;
    }

    var end = seed_slot + pointer_size;
    while (true) {
        const addr = ptr_src.readAt(end) orelse break;
        const text = literalPrefixInSection(data, section_address, addr, MAX_KEYWORD_LEN) orelse break;
        if (!predicate(text)) break;
        end += pointer_size;
    }

    const scan_end = end;
    const count: usize = @intCast((end - start) / pointer_size);
    if (count < anchors.len) return .{ .scan_start = start, .scan_end = scan_end, .count = null };

    for (anchors) |anchor| {
        var found = false;
        for (0..count) |index| {
            const addr = ptr_src.readAt(start + index * pointer_size).?;
            const text = literalPrefixInSection(data, section_address, addr, MAX_KEYWORD_LEN).?;
            if (std.mem.eql(u8, text, anchor)) {
                found = true;
                break;
            }
        }
        if (!found) return .{ .scan_start = start, .scan_end = scan_end, .count = null };
    }

    if (extra_tokens.len != 0) {
        while (true) {
            const addr = ptr_src.readAt(end) orelse break;
            const text = literalPrefixInSection(data, section_address, addr, MAX_KEYWORD_LEN) orelse break;
            if (!matchesAny(text, extra_tokens)) break;
            end += pointer_size;
        }
    }
    return .{ .scan_start = start, .scan_end = end, .count = @intCast((end - start) / pointer_size) };
}

/// Reads a pointer-sized integer at `file_offset` and removes `pointer_bias` when non-zero.
fn readTablePointer(executable: []const u8, file_offset: usize, pointer_bias: u64) ?u64 {
    if (file_offset + @sizeOf(u64) > executable.len) return null;
    const raw = std.mem.readInt(u64, executable[file_offset..][0..@sizeOf(u64)], .little);
    if (raw == 0 or raw < pointer_bias) return null;
    return raw - pointer_bias;
}

/// Returns whether `slot` stores a raw 64-bit zero (without a relocation on ELF).
fn isZeroQword(executable: []const u8, ptr_src: PointerSource, slot: u64) bool {
    switch (ptr_src) {
        .pe => {
            const offset = std.math.cast(usize, slot) orelse return false;
            if (offset + @sizeOf(u64) > executable.len) return false;
            return std.mem.readInt(u64, executable[offset..][0..@sizeOf(u64)], .little) == 0;
        },
        .elf => {
            if (ptr_src.readAt(slot) != null) return false;
            const offset = (elf.dataOffsetAt(executable, slot) catch return false) orelse return false;
            return std.mem.readInt(u64, executable[offset..][0..@sizeOf(u64)], .little) == 0;
        },
    }
}

/// Returns whether `slot` holds a `{ name_ptr, fn_ptr }` or `{ name_ptr, NULL }` `luaL_Reg` entry.
fn isLuaRegEntry(
    executable: []const u8,
    ptr_src: PointerSource,
    data: []const u8,
    section_address: u64,
    slot: u64,
    is_elf: bool,
) bool {
    const name_addr = ptr_src.readAt(slot) orelse return false;
    if (literalPrefixInSection(data, section_address, name_addr, 64) == null) return false;
    const fn_slot = slot + @sizeOf(u64);
    if (ptr_src.readAt(fn_slot)) |fn_addr| return isCodeAddress(executable, fn_addr, is_elf);
    return isZeroQword(executable, ptr_src, fn_slot);
}

/// Returns whether `slot` holds a `{ name_ptr, fn_ptr }` `luaL_Reg` entry pointing to executable code.
fn isLuaRegPair(
    executable: []const u8,
    ptr_src: PointerSource,
    data: []const u8,
    section_address: u64,
    slot: u64,
    is_elf: bool,
) bool {
    const name_addr = ptr_src.readAt(slot) orelse return false;
    if (literalPrefixInSection(data, section_address, name_addr, 64) == null) return false;
    const fn_addr = ptr_src.readAt(slot + @sizeOf(u64)) orelse return false;
    return isCodeAddress(executable, fn_addr, is_elf);
}

/// Returns whether `slot` holds a `{ NULL, NULL }` `luaL_Reg` sentinel.
fn isNullRegPair(executable: []const u8, ptr_src: PointerSource, slot: u64) bool {
    return isZeroQword(executable, ptr_src, slot) and isZeroQword(executable, ptr_src, slot + @sizeOf(u64));
}

/// Validates that `slot` is a `luaL_Reg` entry with an adjacent entry or `{ NULL, NULL }` terminator.
fn isValidLuaRegSeed(
    executable: []const u8,
    ptr_src: PointerSource,
    data: []const u8,
    section_address: u64,
    slot: u64,
    is_elf: bool,
    seed_name: []const u8,
) bool {
    if (!isLuaRegPair(
        executable,
        ptr_src,
        data,
        section_address,
        slot,
        is_elf,
    )) return false;
    const entry_size = 2 * @sizeOf(u64);
    const has_prev = slot >= entry_size and isLuaRegEntry(
        executable,
        ptr_src,
        data,
        section_address,
        slot - entry_size,
        is_elf,
    );
    const has_next = isLuaRegEntry(
        executable,
        ptr_src,
        data,
        section_address,
        slot + entry_size,
        is_elf,
    );
    if (std.mem.eql(u8, seed_name, "_VERSION")) {
        var end = slot + entry_size;
        while (isLuaRegPair(
            executable,
            ptr_src,
            data,
            section_address,
            end,
            is_elf,
        )) : (end += entry_size) {}
        return (has_prev or has_next) and isNullRegPair(executable, ptr_src, end);
    }
    if (has_prev or has_next) return true;
    return isNullRegPair(executable, ptr_src, slot + entry_size);
}

/// Records all string names and callback code ranges from the contiguous `luaL_Reg` table around `seed_slot`.
fn protectLuaRegTable(
    allocator: std.mem.Allocator,
    executable: []const u8,
    ptr_src: PointerSource,
    data: []const u8,
    section_address: u64,
    seed_slot: u64,
    is_elf: bool,
    result: *Protected,
    ranges: *std.ArrayList(CodeRange),
) !void {
    const entry_size = 2 * @sizeOf(u64);
    var start = seed_slot;
    while (start >= entry_size) {
        const prev = start - entry_size;
        if (!isLuaRegEntry(
            executable,
            ptr_src,
            data,
            section_address,
            prev,
            is_elf,
        )) break;
        start = prev;
    }

    var slot = start;
    while (isLuaRegEntry(
        executable,
        ptr_src,
        data,
        section_address,
        slot,
        is_elf,
    )) : (slot += entry_size) {
        const name_addr = ptr_src.readAt(slot).?;
        try result.addresses.put(allocator, name_addr, {});
        if (ptr_src.readAt(slot + @sizeOf(u64))) |fn_addr| {
            try appendCodeRangeForAddress(
                allocator,
                executable,
                fn_addr,
                is_elf,
                true,
                ranges,
                &result.unresolved_sources,
            );
        }
    }
}

const StringTableKind = enum { keywords, metamethods, typenames };

const CheckedStringRun = struct {
    kind: StringTableKind,
    begin: u64,
    end: u64,
};

/// Returns whether `slot` falls within any already-checked `[begin, end)` slot range for `kind`.
fn isSlotChecked(checked_runs: []const CheckedStringRun, kind: StringTableKind, slot: u64) bool {
    for (checked_runs) |run| {
        if (run.kind == kind and slot >= run.begin and slot < run.end) return true;
    }
    return false;
}

/// Detects and protects a Lua string pointer table (`luaX_tokens`, `luaT_eventname`, or `luaT_typenames_`).
fn tryProtectStringTable(
    allocator: std.mem.Allocator,
    ptr_src: PointerSource,
    data: []const u8,
    section_address: u64,
    slot: u64,
    seed: []const u8,
    checked_runs: *std.ArrayList(CheckedStringRun),
    result: *Protected,
) !bool {
    const kind: StringTableKind = if (std.mem.eql(u8, seed, "elseif"))
        .keywords
    else if (std.mem.eql(u8, seed, "__index"))
        .metamethods
    else if (std.mem.eql(u8, seed, "upvalue"))
        .typenames
    else
        return false;
    if (isSlotChecked(checked_runs.items, kind, slot)) return true;

    const predicate: *const fn ([]const u8) bool = switch (kind) {
        .keywords => isKeywordCandidate,
        .metamethods => isMetamethodCandidate,
        .typenames => isTypenameCandidate,
    };
    const anchors: []const []const u8 = switch (kind) {
        .keywords => &lua_keyword_anchors,
        .metamethods => &lua_metamethod_anchors,
        .typenames => &lua_typename_anchors,
    };
    const extra: []const []const u8 = if (kind == .keywords) &lua_extra_tokens else &.{};

    const bounds = findStringTableBounds(
        ptr_src,
        data,
        section_address,
        slot,
        predicate,
        anchors,
        extra,
    );
    try checked_runs.append(allocator, .{ .kind = kind, .begin = bounds.scan_start, .end = bounds.scan_end });
    if (bounds.count) |count| {
        if (kind == .keywords) result.has_lua = true;
        for (0..count) |index| {
            if (ptr_src.readAt(bounds.scan_start + index * @sizeOf(u64))) |target| {
                try result.addresses.put(allocator, target, {});
            }
        }
    }
    return true;
}

/// Scans PE or ELF executables for Lua keyword, library, and type-name tables to protect from patching.
pub fn findProtected(
    allocator: std.mem.Allocator,
    executable: []const u8,
    section: executable_layout.Section,
    refs: []const padding_patch.Reference,
) !Protected {
    var result: Protected = .{};
    errdefer result.deinit(allocator);
    if (section.offset + section.size > executable.len) return result;
    const data = executable[section.offset..][0..section.size];
    const is_elf = std.mem.startsWith(u8, executable, std.elf.MAGIC);

    var elf_pointers: []elf.DataPointer = &.{};
    defer if (elf_pointers.len != 0) allocator.free(elf_pointers);
    var raw_ranges: std.ArrayList(CodeRange) = .empty;
    defer raw_ranges.deinit(allocator);
    var checked_runs: std.ArrayList(CheckedStringRun) = .empty;
    defer checked_runs.deinit(allocator);

    var pointer_bias: ?u64 = null;
    if (is_elf) {
        elf_pointers = try elf.collectDataPointers(allocator, executable);
        const ptr_src: PointerSource = .{ .elf = elf_pointers };
        for (elf_pointers) |dp| {
            const first = literalPrefixInSection(data, section.address, dp.target, MAX_REG_ANCHOR_LEN) orelse continue;
            if (try tryProtectStringTable(
                allocator,
                ptr_src,
                data,
                section.address,
                dp.slot_address,
                first,
                &checked_runs,
                &result,
            )) continue;
            if (matchesAny(first, &lua_reg_anchors)) {
                if (isValidLuaRegSeed(
                    executable,
                    ptr_src,
                    data,
                    section.address,
                    dp.slot_address,
                    true,
                    first,
                )) {
                    try protectLuaRegTable(
                        allocator,
                        executable,
                        ptr_src,
                        data,
                        section.address,
                        dp.slot_address,
                        true,
                        &result,
                        &raw_ranges,
                    );
                }
            }
        }
    } else {
        for (refs) |ref| {
            if (ref.kind != .dir64) continue;
            if (ref.file_offset + @sizeOf(u64) > executable.len) continue;
            const raw_first = std.mem.readInt(u64, executable[ref.file_offset..][0..@sizeOf(u64)], .little);
            if (raw_first < ref.target) continue;
            const bias = raw_first - ref.target;
            const first = literalPrefixInSection(data, section.address, ref.target, MAX_REG_ANCHOR_LEN) orelse continue;
            const ptr_src: PointerSource = .{ .pe = .{ .executable = executable, .bias = bias } };

            if (try tryProtectStringTable(
                allocator,
                ptr_src,
                data,
                section.address,
                ref.file_offset,
                first,
                &checked_runs,
                &result,
            )) {
                if (std.mem.eql(u8, first, "elseif") and result.has_lua and pointer_bias == null) {
                    pointer_bias = bias;
                }
                continue;
            }
            if (matchesAny(first, &lua_reg_anchors)) {
                if (isValidLuaRegSeed(
                    executable,
                    ptr_src,
                    data,
                    section.address,
                    ref.file_offset,
                    false,
                    first,
                )) {
                    try protectLuaRegTable(
                        allocator,
                        executable,
                        ptr_src,
                        data,
                        section.address,
                        ref.file_offset,
                        false,
                        &result,
                        &raw_ranges,
                    );
                    pointer_bias = pointer_bias orelse bias;
                }
            }
        }
    }
    if (!result.has_lua) {
        result.deinit(allocator);
        return .{};
    }

    for (refs) |ref| {
        if (ref.kind != .rip_relative) continue;
        const text = literalPrefixInSection(data, section.address, ref.target, MAX_CODE_ANCHOR_LEN) orelse continue;
        if (matchesAny(text, &lua_code_anchors)) {
            try result.addresses.put(allocator, ref.target, {});
            try appendCodeRangeForAddress(
                allocator,
                executable,
                ref.source,
                is_elf,
                false,
                &raw_ranges,
                &result.unresolved_sources,
            );
        }
    }

    result.code_ranges = try mergeCodeRanges(allocator, raw_ranges.items);
    if (result.hasCodeRange()) {
        for (refs) |ref| {
            if (ref.kind == .rip_relative and result.isLuaCode(ref.source)) {
                try result.addresses.put(allocator, ref.target, {});
            } else if (!is_elf and ref.kind == .dir64) {
                const bias = pointer_bias orelse 0;
                if (readTablePointer(executable, ref.file_offset + @sizeOf(u64), bias)) |fn_addr| {
                    if (result.isLuaCode(fn_addr)) try result.addresses.put(allocator, ref.target, {});
                }
            }
        }
        if (is_elf) {
            const ptr_src: PointerSource = .{ .elf = elf_pointers };
            for (elf_pointers) |dp| {
                if (!isAddressInSection(data, section.address, dp.target)) continue;
                if (ptr_src.readAt(dp.slot_address + @sizeOf(u64))) |fn_addr| {
                    if (result.isLuaCode(fn_addr)) try result.addresses.put(allocator, dp.target, {});
                }
            }
        }
    }

    if (result.addresses.count() != 0) {
        const sorted = try allocator.alloc(u64, result.addresses.count());
        var iter = result.addresses.keyIterator();
        var i: usize = 0;
        while (iter.next()) |key| : (i += 1) {
            sorted[i] = key.*;
        }
        std.mem.sort(u64, sorted, {}, std.sort.asc(u64));
        result.sorted_addresses = sorted;
    }
    return result;
}

fn buildPeLuaFixture(
    bytes: []u8,
    rdata_offset: u32,
    rdata_size: u32,
    text_offset: u32,
    text_size: u32,
) !void {
    const coff = std.coff;
    const OptionalHeader = coff.OptionalHeader.@"PE32+";

    var rdata_copy: [1024]u8 = @splat(0);
    @memcpy(rdata_copy[0..rdata_size], bytes[rdata_offset..][0..rdata_size]);
    pe_fixture.build(bytes, rdata_offset, rdata_copy[0..rdata_size]);
    const coff_offset = 64 + coff.pe_signature.len;
    const optional_offset = coff_offset + @sizeOf(coff.Header);
    const section_table_offset = optional_offset + @sizeOf(OptionalHeader);

    var header = try executable_layout.read(coff.Header, bytes, coff_offset);
    header.number_of_sections = 2;
    executable_layout.writeFixture(coff.Header, bytes, coff_offset, header);

    var optional = try executable_layout.read(OptionalHeader, bytes, optional_offset);
    optional.image_base = 0x140000000;
    optional.size_of_headers = rdata_offset;
    executable_layout.writeFixture(OptionalHeader, bytes, optional_offset, optional);

    var rdata = try executable_layout.read(coff.SectionHeader, bytes, section_table_offset);
    rdata.virtual_address = 0x2000;
    rdata.virtual_size = rdata_size;
    rdata.size_of_raw_data = rdata_size;
    executable_layout.writeFixture(coff.SectionHeader, bytes, section_table_offset, rdata);

    var text = std.mem.zeroes(coff.SectionHeader);
    text.name = ".text\x00\x00\x00".*;
    text.virtual_address = 0x1000;
    text.pointer_to_raw_data = text_offset;
    text.virtual_size = text_size;
    text.size_of_raw_data = text_size;
    text.flags.MEM_EXECUTE = true;
    executable_layout.writeFixture(coff.SectionHeader, bytes, section_table_offset + @sizeOf(coff.SectionHeader), text);
}

test "lua_protection: detects luaX_tokens, luaL_Reg tables, and Lua code range on PE" {
    var bytes: [2048]u8 = @splat(0);
    const rdata_offset: u32 = 512;
    const rdata_size: u32 = 1024;
    const text_offset: u32 = 1536;
    const text_size: u32 = 256;
    const image_base: u64 = 0x140000000;
    const section = executable_layout.Section{
        .address = 0x2000,
        .offset = rdata_offset,
        .size = rdata_size,
        .literal_alignment = 1,
    };

    const table_offset: usize = rdata_offset;
    const reg_offset: usize = rdata_offset + 200;
    const fake_reg_offset: usize = rdata_offset + 256;
    const strings_offset: usize = rdata_offset + 300;

    const test_keywords = [_][]const u8{
        "and",      "break",  "do",   "else", "elseif", "end",   "false", "for",
        "function", "goto",   "if",   "in",   "local",  "nil",   "not",   "or",
        "repeat",   "return", "then", "true", "until",  "while", "//",    "<eof>",
    };
    var cursor: usize = strings_offset;
    var eof_rva: u64 = 0;
    for (test_keywords, 0..) |keyword, index| {
        @memcpy(bytes[cursor..][0..keyword.len], keyword);
        const rva = section.address + (cursor - rdata_offset);
        if (std.mem.eql(u8, keyword, "<eof>")) eof_rva = rva;
        std.mem.writeInt(u64, bytes[table_offset + index * 8 ..][0..8], image_base + rva, .little);
        cursor += keyword.len + 1;
    }
    const type_offset = cursor;
    @memcpy(bytes[type_offset..][0..4], "type");
    cursor += 5;
    const version_offset = cursor;
    @memcpy(bytes[version_offset..][0..8], "_VERSION");
    cursor += 9;
    const ui_offset = cursor;
    @memcpy(bytes[ui_offset..][0..5], "Start");
    cursor += 6;
    const err_tostring_offset = cursor;
    @memcpy(bytes[err_tostring_offset..][0.."Error: __tostring".len], "Error: __tostring");

    const type_rva = section.address + (type_offset - rdata_offset);
    const version_rva = section.address + (version_offset - rdata_offset);
    const ui_rva = section.address + (ui_offset - rdata_offset);
    const err_tostring_rva = section.address + (err_tostring_offset - rdata_offset);
    const tostring_rva = err_tostring_rva + "Error: ".len;

    // Two valid luaL_Reg entries pointing into .text (0x1000, 0x1050).
    std.mem.writeInt(u64, bytes[reg_offset..][0..8], image_base + type_rva, .little);
    std.mem.writeInt(u64, bytes[reg_offset + 8 ..][0..8], image_base + 0x1000, .little);
    std.mem.writeInt(u64, bytes[reg_offset + 16 ..][0..8], image_base + version_rva, .little);
    std.mem.writeInt(u64, bytes[reg_offset + 24 ..][0..8], image_base + 0x1050, .little);

    // Non-Lua string-pointer array containing "_VERSION" followed by a data pointer (not in .text).
    std.mem.writeInt(u64, bytes[fake_reg_offset..][0..8], image_base + version_rva, .little);
    std.mem.writeInt(u64, bytes[fake_reg_offset + 8 ..][0..8], image_base + 0x50000, .little);

    try buildPeLuaFixture(
        &bytes,
        rdata_offset,
        rdata_size,
        text_offset,
        text_size,
    );

    var refs = [_]padding_patch.Reference{
        .{
            .kind = .dir64,
            .source = section.address + 4 * @sizeOf(u64),
            .file_offset = table_offset + 4 * @sizeOf(u64),
            .target = section.address + (strings_offset - rdata_offset) + "and\x00break\x00do\x00else\x00".len,
            .instruction_length = null,
            .code_remaining = 0,
        },
        .{
            .kind = .dir64,
            .source = section.address + (reg_offset - rdata_offset),
            .file_offset = reg_offset,
            .target = type_rva,
            .instruction_length = null,
            .code_remaining = 0,
        },
        .{
            .kind = .dir64,
            .source = section.address + (reg_offset - rdata_offset) + 16,
            .file_offset = reg_offset + 16,
            .target = version_rva,
            .instruction_length = null,
            .code_remaining = 0,
        },
        .{
            .kind = .dir64,
            .source = section.address + (fake_reg_offset - rdata_offset),
            .file_offset = fake_reg_offset,
            .target = version_rva,
            .instruction_length = null,
            .code_remaining = 0,
        },
        .{
            .kind = .rip_relative,
            .source = 0x1020, // Inside Lua code range
            .file_offset = 0,
            .target = tostring_rva, // Suffix "__tostring" inside "Error: __tostring"
            .instruction_length = 7,
            .code_remaining = 7,
        },
        .{
            .kind = .rip_relative,
            .source = 0x50000, // Outside Lua code range
            .file_offset = 0,
            .target = section.address + (strings_offset - rdata_offset), // "and"
            .instruction_length = 7,
            .code_remaining = 7,
        },
    };
    const Sorter = struct {
        fn lessThan(_: void, a: padding_patch.Reference, b: padding_patch.Reference) bool {
            return a.target < b.target;
        }
    };
    std.mem.sort(padding_patch.Reference, &refs, {}, Sorter.lessThan);

    var protected = try findProtected(std.testing.allocator, &bytes, section, &refs);
    defer protected.deinit(std.testing.allocator);

    try std.testing.expectEqual(true, protected.has_lua);
    try std.testing.expectEqual(true, protected.hasCodeRange());
    try std.testing.expectEqual(false, protected.isLuaCode(0x8000));
    try std.testing.expectEqual(false, protected.isLuaCode(0x45000));
    try std.testing.expectEqual(true, protected.isProtectedAddress(section.address + (strings_offset - rdata_offset)));
    try std.testing.expectEqual(true, protected.isProtectedAddress(eof_rva));
    try std.testing.expectEqual(true, protected.isProtectedAddress(type_rva));
    try std.testing.expectEqual(false, protected.isProtectedAddress(ui_rva));
    try std.testing.expectEqual(true, protected.hasProtectedAddressInSpan(err_tostring_rva, "Error: __tostring".len));
    try std.testing.expectEqual(true, protected.hasGameCodeReference(&refs, section.address + (strings_offset - rdata_offset)));
    try std.testing.expectEqual(false, protected.hasGameCodeReference(&refs, type_rva));
}

test "lua_protection: discards provisional code ranges when luaX_tokens is absent" {
    var bytes: [2048]u8 = @splat(0);
    const rdata_offset: u32 = 512;
    const rdata_size: u32 = 1024;
    const text_offset: u32 = 1536;
    const text_size: u32 = 256;
    const image_base: u64 = 0x140000000;
    const section = executable_layout.Section{
        .address = 0x2000,
        .offset = rdata_offset,
        .size = rdata_size,
        .literal_alignment = 1,
    };

    const reg_offset: usize = rdata_offset;
    const utf8_offset: usize = rdata_offset + 64;
    const coro_offset: usize = rdata_offset + 80;
    @memcpy(bytes[utf8_offset..][0..4], "utf8");
    @memcpy(bytes[coro_offset..][0..9], "coroutine");

    const utf8_rva = section.address + (utf8_offset - rdata_offset);
    const coro_rva = section.address + (coro_offset - rdata_offset);
    std.mem.writeInt(u64, bytes[reg_offset..][0..8], image_base + utf8_rva, .little);
    std.mem.writeInt(u64, bytes[reg_offset + 8 ..][0..8], image_base + 0x1000, .little);
    std.mem.writeInt(u64, bytes[reg_offset + 16 ..][0..8], image_base + coro_rva, .little);
    std.mem.writeInt(u64, bytes[reg_offset + 24 ..][0..8], image_base + 0x1050, .little);

    try buildPeLuaFixture(
        &bytes,
        rdata_offset,
        rdata_size,
        text_offset,
        text_size,
    );

    const refs = [_]padding_patch.Reference{
        .{
            .kind = .dir64,
            .source = section.address,
            .file_offset = reg_offset,
            .target = utf8_rva,
            .instruction_length = null,
            .code_remaining = 0,
        },
        .{
            .kind = .dir64,
            .source = section.address + 16,
            .file_offset = reg_offset + 16,
            .target = coro_rva,
            .instruction_length = null,
            .code_remaining = 0,
        },
    };

    var protected = try findProtected(std.testing.allocator, &bytes, section, &refs);
    defer protected.deinit(std.testing.allocator);

    try std.testing.expectEqual(false, protected.has_lua);
    try std.testing.expectEqual(false, protected.hasCodeRange());
    try std.testing.expectEqual(false, protected.isLuaCode(0x1000));
    try std.testing.expectEqual(false, protected.isProtectedAddress(utf8_rva));
}

test "lua_protection: detects luaX_tokens and luaL_Reg via ELF relocations" {
    const Header = std.elf.Elf64.Ehdr;
    const SectionHeader = std.elf.Elf64.Shdr;
    const Rela = std.elf.Elf64.Rela;

    var bytes: [2048]u8 = @splat(0);
    const section_count = 5;
    const table_offset = @sizeOf(Header);
    const shstrtab_offset: u64 = 512;
    const rodata_offset: u64 = 640;
    const rodata_size: u64 = 256;
    const text_offset: u64 = 896;
    const text_size: u64 = 256;
    const rela_offset: u64 = 1152;

    var header = std.mem.zeroes(Header);
    header.ident.magic = std.elf.MAGIC.*;
    header.ident.class = .@"64";
    header.ident.data = .@"2LSB";
    header.ident.version = 1;
    header.type = .DYN;
    header.machine = .X86_64;
    header.shoff = table_offset;
    header.shentsize = @sizeOf(SectionHeader);
    header.shnum = section_count;
    header.shstrndx = 1;
    executable_layout.writeFixture(Header, &bytes, 0, header);

    const shstrtab = "\x00.shstrtab\x00.rodata\x00.text\x00.rela.dyn\x00";
    @memcpy(bytes[shstrtab_offset..][0..shstrtab.len], shstrtab);

    var sh_names = std.mem.zeroes(SectionHeader);
    sh_names.name = 1;
    sh_names.type = .STRTAB;
    sh_names.offset = shstrtab_offset;
    sh_names.size = shstrtab.len;
    executable_layout.writeFixture(SectionHeader, &bytes, table_offset + @sizeOf(SectionHeader), sh_names);

    var sh_rodata = std.mem.zeroes(SectionHeader);
    sh_rodata.name = 11;
    sh_rodata.type = .PROGBITS;
    sh_rodata.flags.shf.ALLOC = true;
    sh_rodata.addr = 0x2000;
    sh_rodata.offset = rodata_offset;
    sh_rodata.size = rodata_size;
    executable_layout.writeFixture(SectionHeader, &bytes, table_offset + 2 * @sizeOf(SectionHeader), sh_rodata);

    var sh_text = std.mem.zeroes(SectionHeader);
    sh_text.name = 19;
    sh_text.type = .PROGBITS;
    sh_text.flags.shf.ALLOC = true;
    sh_text.flags.shf.EXECINSTR = true;
    sh_text.addr = 0x1000;
    sh_text.offset = text_offset;
    sh_text.size = text_size;
    executable_layout.writeFixture(SectionHeader, &bytes, table_offset + 3 * @sizeOf(SectionHeader), sh_text);

    const test_keywords = [_][]const u8{ "and", "elseif", "goto", "nil" };
    var cursor: usize = rodata_offset;
    var rela_cursor: usize = rela_offset;
    for (test_keywords, 0..) |kw, i| {
        @memcpy(bytes[cursor..][0..kw.len], kw);
        const target = sh_rodata.addr + (cursor - rodata_offset);
        executable_layout.writeFixture(Rela, &bytes, rela_cursor, .{
            .offset = 0x3000 + i * @sizeOf(u64),
            .info = .{ .type = @backingInt(std.elf.R_X86_64.RELATIVE), .sym = 0 },
            .addend = @intCast(target),
        });
        rela_cursor += @sizeOf(Rela);
        cursor += kw.len + 1;
    }

    const utf8_addr = sh_rodata.addr + (cursor - rodata_offset);
    @memcpy(bytes[cursor..][0..4], "utf8");
    cursor += 5;
    const index_addr = sh_rodata.addr + (cursor - rodata_offset);
    @memcpy(bytes[cursor..][0..7], "__index");
    cursor += 8;
    const newindex_addr = sh_rodata.addr + (cursor - rodata_offset);
    @memcpy(bytes[cursor..][0..10], "__newindex");
    cursor += 11;
    const concat_addr = sh_rodata.addr + (cursor - rodata_offset);
    @memcpy(bytes[cursor..][0..8], "__concat");
    cursor += 9;
    const bxor_addr = sh_rodata.addr + (cursor - rodata_offset);
    @memcpy(bytes[cursor..][0..6], "__bxor");
    cursor += 7;
    const ui_addr = sh_rodata.addr + (cursor - rodata_offset);
    @memcpy(bytes[cursor..][0..5], "Start");

    // Callback 1 at 0x1000: ret; Callback 2 at 0x1040: nops + lea rdi, [rip+0] at 0x1048 + ret.
    bytes[text_offset] = 0xc3;
    @memset(bytes[text_offset + 0x40 ..][0..8], 0x90);
    @memcpy(bytes[text_offset + 0x48 ..][0..8], "\x48\x8d\x3d\x00\x00\x00\x00\xc3");

    // Two luaL_Reg entries at 0x3100 and a luaT_eventname metamethod table at 0x3200.
    const reg_relas = [_]struct { slot: u64, addend: i64 }{
        .{ .slot = 0x3100, .addend = @intCast(utf8_addr) },
        .{ .slot = 0x3108, .addend = 0x1000 },
        .{ .slot = 0x3110, .addend = @intCast(sh_rodata.addr) },
        .{ .slot = 0x3118, .addend = 0x1040 },
        .{ .slot = 0x3200, .addend = @intCast(index_addr) },
        .{ .slot = 0x3208, .addend = @intCast(newindex_addr) },
        .{ .slot = 0x3210, .addend = @intCast(concat_addr) },
        .{ .slot = 0x3218, .addend = @intCast(bxor_addr) },
    };
    for (reg_relas) |entry| {
        executable_layout.writeFixture(Rela, &bytes, rela_cursor, .{
            .offset = entry.slot,
            .info = .{ .type = @backingInt(std.elf.R_X86_64.RELATIVE), .sym = 0 },
            .addend = entry.addend,
        });
        rela_cursor += @sizeOf(Rela);
    }

    var sh_rela = std.mem.zeroes(SectionHeader);
    sh_rela.name = 25;
    sh_rela.type = .RELA;
    sh_rela.offset = rela_offset;
    sh_rela.size = rela_cursor - rela_offset;
    sh_rela.entsize = @sizeOf(Rela);
    executable_layout.writeFixture(SectionHeader, &bytes, table_offset + 4 * @sizeOf(SectionHeader), sh_rela);

    const section: executable_layout.Section = .{
        .address = sh_rodata.addr,
        .offset = rodata_offset,
        .size = rodata_size,
        .literal_alignment = 1,
    };
    const refs = [_]padding_patch.Reference{
        .{
            .kind = .rip_relative,
            .source = 0x50000, // Outside Lua code range
            .file_offset = 0,
            .target = sh_rodata.addr, // "and"
            .instruction_length = 7,
            .code_remaining = 7,
        },
        .{
            .kind = .rip_relative,
            .source = 0x1048, // Inside last ELF callback body
            .file_offset = 0,
            .target = index_addr,
            .instruction_length = 7,
            .code_remaining = 7,
        },
    };

    var protected = try findProtected(std.testing.allocator, &bytes, section, &refs);
    defer protected.deinit(std.testing.allocator);

    try std.testing.expectEqual(true, protected.has_lua);
    try std.testing.expectEqual(true, protected.hasCodeRange());
    try std.testing.expectEqual(false, protected.isLuaCode(0x1020));
    try std.testing.expectEqual(true, protected.isLuaCode(0x1048));
    try std.testing.expectEqual(true, protected.isProtectedAddress(sh_rodata.addr));
    try std.testing.expectEqual(true, protected.isProtectedAddress(utf8_addr));
    try std.testing.expectEqual(true, protected.isProtectedAddress(index_addr));
    try std.testing.expectEqual(true, protected.isProtectedAddress(bxor_addr));
    try std.testing.expectEqual(false, protected.isProtectedAddress(ui_addr));
    try std.testing.expectEqual(true, protected.hasGameCodeReference(&refs, sh_rodata.addr));
    try std.testing.expectEqual(false, protected.hasGameCodeReference(&refs, utf8_addr));
}

test "lua_protection: protects co_funcs, pk_funcs with NULL entries, and luaT_typenames_ on PE" {
    const rdata_offset: u32 = 0x200;
    const rdata_size: u32 = 0x300;
    const text_offset: u32 = rdata_offset + rdata_size;
    const text_size: u32 = 0x100;
    var bytes: [text_offset + text_size]u8 = @splat(0);

    var cursor: u32 = rdata_offset;
    const base_va: u64 = 0x140002000;
    const elseif_addr: u64 = base_va + (cursor - rdata_offset);
    @memcpy(bytes[cursor..][0..7], "elseif\x00");
    cursor += 8;
    const goto_addr: u64 = base_va + (cursor - rdata_offset);
    @memcpy(bytes[cursor..][0..5], "goto\x00");
    cursor += 8;
    const nil_addr: u64 = base_va + (cursor - rdata_offset);
    @memcpy(bytes[cursor..][0..4], "nil\x00");
    cursor += 8;

    const yield_addr: u64 = base_va + (cursor - rdata_offset);
    @memcpy(bytes[cursor..][0..6], "yield\x00");
    cursor += 8;
    const isyieldable_addr: u64 = base_va + (cursor - rdata_offset);
    @memcpy(bytes[cursor..][0..12], "isyieldable\x00");
    cursor += 16;

    const searchpath_addr: u64 = base_va + (cursor - rdata_offset);
    @memcpy(bytes[cursor..][0..11], "searchpath\x00");
    cursor += 16;
    const path_addr: u64 = base_va + (cursor - rdata_offset);
    @memcpy(bytes[cursor..][0..5], "path\x00");
    cursor += 8;

    const no_value_addr: u64 = base_va + (cursor - rdata_offset);
    @memcpy(bytes[cursor..][0..9], "no value\x00");
    cursor += 16;
    const userdata_addr: u64 = base_va + (cursor - rdata_offset);
    @memcpy(bytes[cursor..][0..9], "userdata\x00");
    cursor += 16;
    const thread_addr: u64 = base_va + (cursor - rdata_offset);
    @memcpy(bytes[cursor..][0..7], "thread\x00");
    cursor += 8;
    const upvalue_addr: u64 = base_va + (cursor - rdata_offset);
    @memcpy(bytes[cursor..][0..8], "upvalue\x00");
    cursor += 8;

    // Minimal luaX_tokens table.
    const kw_table: u32 = cursor;
    std.mem.writeInt(u64, bytes[cursor..][0..8], elseif_addr, .little);
    std.mem.writeInt(u64, bytes[cursor + 8 ..][0..8], goto_addr, .little);
    std.mem.writeInt(u64, bytes[cursor + 16 ..][0..8], nil_addr, .little);
    cursor += 32;

    // co_funcs: { "yield", fn }, { "isyieldable", fn }, { NULL, NULL }.
    const co_table: u32 = cursor;
    std.mem.writeInt(u64, bytes[cursor..][0..8], yield_addr, .little);
    std.mem.writeInt(u64, bytes[cursor + 8 ..][0..8], 0x140001000, .little);
    std.mem.writeInt(u64, bytes[cursor + 16 ..][0..8], isyieldable_addr, .little);
    std.mem.writeInt(u64, bytes[cursor + 24 ..][0..8], 0x140001010, .little);
    cursor += 48;

    // pk_funcs: { "searchpath", fn }, { "path", NULL }, { NULL, NULL }.
    const pk_table: u32 = cursor;
    std.mem.writeInt(u64, bytes[cursor..][0..8], searchpath_addr, .little);
    std.mem.writeInt(u64, bytes[cursor + 8 ..][0..8], 0x140001020, .little);
    std.mem.writeInt(u64, bytes[cursor + 16 ..][0..8], path_addr, .little);
    cursor += 48;

    // luaT_typenames_: "no value", "userdata", "thread", "upvalue".
    const type_table: u32 = cursor;
    std.mem.writeInt(u64, bytes[cursor..][0..8], no_value_addr, .little);
    std.mem.writeInt(u64, bytes[cursor + 8 ..][0..8], userdata_addr, .little);
    std.mem.writeInt(u64, bytes[cursor + 16 ..][0..8], thread_addr, .little);
    std.mem.writeInt(u64, bytes[cursor + 24 ..][0..8], upvalue_addr, .little);

    try buildPeLuaFixture(
        &bytes,
        rdata_offset,
        rdata_size,
        text_offset,
        text_size,
    );
    @memset(bytes[text_offset..][0..31], 0x90);
    bytes[text_offset + 31] = 0xc3;

    const section: executable_layout.Section = .{
        .address = 0x2000,
        .offset = rdata_offset,
        .size = rdata_size,
        .literal_alignment = 1,
    };
    const refs = [_]padding_patch.Reference{
        .{
            .kind = .dir64,
            .source = kw_table,
            .file_offset = kw_table,
            .target = elseif_addr - 0x140000000,
            .instruction_length = null,
            .code_remaining = 0,
        },
        .{
            .kind = .dir64,
            .source = kw_table + 8,
            .file_offset = kw_table + 8,
            .target = goto_addr - 0x140000000,
            .instruction_length = null,
            .code_remaining = 0,
        },
        .{
            .kind = .dir64,
            .source = kw_table + 16,
            .file_offset = kw_table + 16,
            .target = nil_addr - 0x140000000,
            .instruction_length = null,
            .code_remaining = 0,
        },
        .{
            .kind = .dir64,
            .source = co_table,
            .file_offset = co_table,
            .target = yield_addr - 0x140000000,
            .instruction_length = null,
            .code_remaining = 0,
        },
        .{
            .kind = .dir64,
            .source = co_table + 16,
            .file_offset = co_table + 16,
            .target = isyieldable_addr - 0x140000000,
            .instruction_length = null,
            .code_remaining = 0,
        },
        .{
            .kind = .dir64,
            .source = pk_table,
            .file_offset = pk_table,
            .target = searchpath_addr - 0x140000000,
            .instruction_length = null,
            .code_remaining = 0,
        },
        .{
            .kind = .dir64,
            .source = pk_table + 16,
            .file_offset = pk_table + 16,
            .target = path_addr - 0x140000000,
            .instruction_length = null,
            .code_remaining = 0,
        },
        .{
            .kind = .dir64,
            .source = type_table,
            .file_offset = type_table,
            .target = no_value_addr - 0x140000000,
            .instruction_length = null,
            .code_remaining = 0,
        },
        .{
            .kind = .dir64,
            .source = type_table + 8,
            .file_offset = type_table + 8,
            .target = userdata_addr - 0x140000000,
            .instruction_length = null,
            .code_remaining = 0,
        },
        .{
            .kind = .dir64,
            .source = type_table + 16,
            .file_offset = type_table + 16,
            .target = thread_addr - 0x140000000,
            .instruction_length = null,
            .code_remaining = 0,
        },
        .{
            .kind = .dir64,
            .source = type_table + 24,
            .file_offset = type_table + 24,
            .target = upvalue_addr - 0x140000000,
            .instruction_length = null,
            .code_remaining = 0,
        },
    };

    var protected = try findProtected(std.testing.allocator, &bytes, section, &refs);
    defer protected.deinit(std.testing.allocator);

    try std.testing.expectEqual(true, protected.isProtectedAddress(yield_addr - 0x140000000));
    try std.testing.expectEqual(true, protected.isProtectedAddress(isyieldable_addr - 0x140000000));
    try std.testing.expectEqual(true, protected.isProtectedAddress(searchpath_addr - 0x140000000));
    try std.testing.expectEqual(true, protected.isProtectedAddress(path_addr - 0x140000000));
    try std.testing.expectEqual(true, protected.isProtectedAddress(no_value_addr - 0x140000000));
    try std.testing.expectEqual(true, protected.isProtectedAddress(thread_addr - 0x140000000));
    try std.testing.expectEqual(true, protected.isProtectedAddress(upvalue_addr - 0x140000000));
}

test "lua_protection: preserves luaX_tokens when luaT_typenames_ is adjacent in either order" {
    const rdata_offset: u32 = 0x200;
    const rdata_size: u32 = 0x200;
    const text_offset: u32 = rdata_offset + rdata_size;
    const text_size: u32 = 0x100;
    var bytes: [text_offset + text_size]u8 = @splat(0);

    var cursor: u32 = rdata_offset;
    const base_va: u64 = 0x140002000;
    const no_value_addr: u64 = base_va + (cursor - rdata_offset);
    @memcpy(bytes[cursor..][0..9], "no value\x00");
    cursor += 16;
    const userdata_addr: u64 = base_va + (cursor - rdata_offset);
    @memcpy(bytes[cursor..][0..9], "userdata\x00");
    cursor += 16;
    const thread_addr: u64 = base_va + (cursor - rdata_offset);
    @memcpy(bytes[cursor..][0..7], "thread\x00");
    cursor += 8;
    const upvalue_addr: u64 = base_va + (cursor - rdata_offset);
    @memcpy(bytes[cursor..][0..8], "upvalue\x00");
    cursor += 8;
    const elseif_addr: u64 = base_va + (cursor - rdata_offset);
    @memcpy(bytes[cursor..][0..7], "elseif\x00");
    cursor += 8;
    const goto_addr: u64 = base_va + (cursor - rdata_offset);
    @memcpy(bytes[cursor..][0..5], "goto\x00");
    cursor += 8;
    const nil_addr: u64 = base_va + (cursor - rdata_offset);
    @memcpy(bytes[cursor..][0..4], "nil\x00");
    cursor += 8;

    // Adjacent luaT_typenames_ immediately followed by luaX_tokens with no gap.
    const table_start: u32 = cursor;
    const addrs = [_]u64{
        no_value_addr,
        userdata_addr,
        thread_addr,
        upvalue_addr,
        elseif_addr,
        goto_addr,
        nil_addr,
    };
    for (addrs, 0..) |addr, idx| {
        std.mem.writeInt(u64, bytes[table_start + idx * 8 ..][0..8], addr, .little);
    }

    try buildPeLuaFixture(
        &bytes,
        rdata_offset,
        rdata_size,
        text_offset,
        text_size,
    );
    const section: executable_layout.Section = .{
        .address = 0x2000,
        .offset = rdata_offset,
        .size = rdata_size,
        .literal_alignment = 1,
    };

    const upvalue_first_refs = [_]padding_patch.Reference{
        .{
            .kind = .dir64,
            .source = table_start + 24,
            .file_offset = table_start + 24,
            .target = upvalue_addr - 0x140000000,
            .instruction_length = null,
            .code_remaining = 0,
        },
        .{
            .kind = .dir64,
            .source = table_start + 32,
            .file_offset = table_start + 32,
            .target = elseif_addr - 0x140000000,
            .instruction_length = null,
            .code_remaining = 0,
        },
    };
    var upvalue_first = try findProtected(std.testing.allocator, &bytes, section, &upvalue_first_refs);
    defer upvalue_first.deinit(std.testing.allocator);
    try std.testing.expectEqual(true, upvalue_first.has_lua);
    try std.testing.expectEqual(true, upvalue_first.isProtectedAddress(elseif_addr - 0x140000000));
    try std.testing.expectEqual(true, upvalue_first.isProtectedAddress(upvalue_addr - 0x140000000));

    const elseif_first_refs = [_]padding_patch.Reference{
        .{
            .kind = .dir64,
            .source = table_start + 32,
            .file_offset = table_start + 32,
            .target = elseif_addr - 0x140000000,
            .instruction_length = null,
            .code_remaining = 0,
        },
        .{
            .kind = .dir64,
            .source = table_start + 24,
            .file_offset = table_start + 24,
            .target = upvalue_addr - 0x140000000,
            .instruction_length = null,
            .code_remaining = 0,
        },
    };
    var elseif_first = try findProtected(std.testing.allocator, &bytes, section, &elseif_first_refs);
    defer elseif_first.deinit(std.testing.allocator);
    try std.testing.expectEqual(true, elseif_first.has_lua);
    try std.testing.expectEqual(true, elseif_first.isProtectedAddress(elseif_addr - 0x140000000));
    try std.testing.expectEqual(true, elseif_first.isProtectedAddress(upvalue_addr - 0x140000000));
}
