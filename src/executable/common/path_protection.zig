//! Detects file paths, path templates, and assembled path segments so they are excluded from extraction and patching.

const std = @import("std");
const elf = @import("../elf/elf.zig");
const pe = @import("../pe/pe.zig");
const x86_trace = @import("../x86/x86_trace.zig");
const executable_layout = @import("executable_layout.zig");
const lua_protection = @import("lua_protection.zig");
const padding_patch = @import("padding_patch.zig");
const xml_protection = @import("xml_protection.zig");

/// Literals that resemble paths by shape but must remain translatable.
const allowlisted_literals = [_][]const u8{
    "/bucker",
    "Abandon/",
    "Abduction/",
    "Artifact/",
    "Attack/",
    "Beast/",
    "Death/",
    "Escalation/",
    "Flee/",
    "Founded/",
    "Founding/",
    "Group/",
    "Harass/",
    "Invasion/",
    "Leave/",
    "NoPeace/",
    "NoTribute/",
    "Occupation/",
    "Peace/",
    "Performance/",
    "Reclaimed/",
    "Reclaiming/",
    "RefusedID/",
    "Reunion/",
    "SelfID/",
    "Sermon/",
    "Tribute/",
    "YieldDemand/",
};

/// File extensions commonly used by game resources and configuration files.
const resource_extensions = [_][]const u8{
    ".bin",
    ".bmp",
    ".csv",
    ".cur",
    ".dat",
    ".ico",
    ".ini",
    ".json",
    ".lua",
    ".ogg",
    ".pal",
    ".png",
    ".raw",
    ".sav",
    ".ttf",
    ".txt",
    ".wav",
    ".xml",
};

/// Holds detected path literal addresses and code references that participate in path assembly.
pub const Protected = struct {
    addresses: std.AutoHashMapUnmanaged(u64, void) = .empty,
    path_sources: std.AutoHashMapUnmanaged(u64, void) = .empty,
    sorted_addresses: []u64 = &.{},

    /// Releases allocated address sets and sorted address slice.
    pub fn deinit(self: *Protected, allocator: std.mem.Allocator) void {
        if (self.sorted_addresses.len != 0) allocator.free(self.sorted_addresses);
        self.path_sources.deinit(allocator);
        self.addresses.deinit(allocator);
    }

    /// Returns whether `address` is a detected path literal or assembled path segment.
    pub fn isProtectedAddress(self: *const Protected, address: ?u64) bool {
        const addr = address orelse return false;
        return self.addresses.contains(addr);
    }

    /// Returns whether any protected path target falls within `[start, start + length)`.
    pub fn hasProtectedAddressInSpan(self: *const Protected, start: u64, length: usize) bool {
        if (length == 0) return false;
        if (self.sorted_addresses.len == 0) return self.isProtectedAddress(start);
        const end = std.math.add(u64, start, length) catch std.math.maxInt(u64);
        const index = std.sort.lowerBound(u64, self.sorted_addresses, start, compareAddress);
        return index < self.sorted_addresses.len and self.sorted_addresses[index] < end;
    }

    /// Returns whether `source` is an instruction that loads a path literal or assembled path segment.
    pub fn isPathCode(self: *const Protected, source: u64) bool {
        return self.path_sources.contains(source);
    }

    /// Returns whether sorted `refs` contain at least one RIP-relative reference to `address`
    /// that is outside path code, embedded Lua code, and XML-export code.
    pub fn hasIndependentCodeReference(
        self: *const Protected,
        refs: []const padding_patch.Reference,
        address: u64,
        lua: *const lua_protection.Protected,
        xml: ?*const xml_protection.Protected,
    ) bool {
        var index = std.sort.lowerBound(padding_patch.Reference, refs, address, compareRefTarget);
        while (index < refs.len and refs[index].target == address) : (index += 1) {
            if (refs[index].kind != .rip_relative) continue;
            if (self.isPathCode(refs[index].source) or lua.isLuaCode(refs[index].source)) continue;
            if (xml) |xp| {
                if (xp.isXmlCode(refs[index].source)) continue;
            }
            return true;
        }
        return false;
    }
};

/// Returns whether `text` is explicitly exempted from path protection.
pub fn isAllowlisted(text: []const u8) bool {
    for (allowlisted_literals) |entry| {
        if (std.mem.eql(u8, text, entry)) return true;
    }
    return false;
}

/// Returns whether `text` is a bare path separator (`"/"` or `"\\"`).
pub fn isPathSeparator(text: []const u8) bool {
    return std.mem.eql(u8, text, "/") or std.mem.eql(u8, text, "\\");
}

/// Returns whether `text` starts with a Windows drive prefix such as `"C:\\"` or `"C:/"`.
fn isWindowsDrivePath(text: []const u8) bool {
    return text.len >= 3 and std.ascii.isAlphabetic(text[0]) and text[1] == ':' and (text[2] == '\\' or text[2] == '/');
}

/// Returns whether any space is immediately adjacent to a path separator (`" /"`, `"/ "`, `" \\"`, `"\\ "`).
fn hasSpaceAroundSeparator(text: []const u8) bool {
    for (text, 0..) |byte, index| {
        if (byte != '/' and byte != '\\') continue;
        if (index > 0 and text[index - 1] == ' ') return true;
        if (index + 1 < text.len and text[index + 1] == ' ') return true;
    }
    return false;
}

/// Returns whether the first path segment (before the first `/` or `\\`) contains a space.
fn firstSegmentHasSpace(text: []const u8) bool {
    for (text) |byte| {
        if (byte == '/' or byte == '\\') return false;
        if (byte == ' ') return true;
    }
    return false;
}

/// Returns whether `text` is unambiguously a file path, path prefix, path template, or resource filename.
pub fn isExplicitPath(text: []const u8) bool {
    if (text.len < 2 or isAllowlisted(text)) return false;
    var sep_count: usize = 0;
    var has_alnum = false;
    var has_space = false;
    for (text) |byte| {
        if (byte < ' ' or byte > '~') return false;
        if (byte == ' ') has_space = true;
        if (byte == '/' or byte == '\\') sep_count += 1;
        if (std.ascii.isAlphanumeric(byte)) has_alnum = true;
    }
    if (!has_alnum) return false;

    if (has_space) {
        if (hasSpaceAroundSeparator(text)) return false;
        return isWindowsDrivePath(text) or (sep_count >= 2 and !firstSegmentHasSpace(text) and hasResourceExtension(text));
    }

    const last = text[text.len - 1];
    if (last == '/' or last == '\\') return true;
    if (sep_count >= 2 and !isUiSlashList(text)) return true;
    if (sep_count >= 1 and containsPathFormatSpecifier(text)) return true;
    return hasResourceExtension(text);
}

/// Returns whether `text` is a `/`-separated list of Title-Case or ALL-CAPS words (e.g. `"Cups/Mugs/Goblets"`, `"YES/NO/CANCEL"`).
fn isUiSlashList(text: []const u8) bool {
    var parts = std.mem.splitScalar(u8, text, '/');
    var count: usize = 0;
    while (parts.next()) |part| {
        if (part.len < 2 or !std.ascii.isUpper(part[0])) return false;
        const all_lower = for (part[1..]) |byte| {
            if (!std.ascii.isLower(byte)) break false;
        } else true;
        const all_upper = for (part[1..]) |byte| {
            if (!std.ascii.isUpper(byte)) break false;
        } else true;
        if (!all_lower and !all_upper) return false;
        count += 1;
    }
    return count >= 2;
}

/// Returns whether `text` anchors a runtime path-assembly sequence (separator, trailing slash, or format template).
pub fn isPathAnchor(text: []const u8) bool {
    if (isPathSeparator(text)) return true;
    if (text.len < 2 or isAllowlisted(text)) return false;
    var has_sep = false;
    var has_alnum = false;
    for (text) |byte| {
        if (byte <= ' ' or byte > '~') return false;
        if (byte == '/' or byte == '\\') has_sep = true;
        if (std.ascii.isAlphanumeric(byte)) has_alnum = true;
    }
    if (!has_sep or !has_alnum) return false;
    const last = text[text.len - 1];
    return last == '/' or last == '\\' or containsPathFormatSpecifier(text);
}

/// Returns whether `text` looks like a short identifier-like folder or file name segment.
pub fn isPathSegmentCandidate(text: []const u8) bool {
    if (text.len < 2 or text.len > 64 or isAllowlisted(text)) return false;
    var has_alpha = false;
    for (text) |byte| {
        const allowed = std.ascii.isAlphanumeric(byte) or byte == '_' or byte == '-' or byte == '.';
        if (!allowed) return false;
        if (std.ascii.isAlphabetic(byte)) has_alpha = true;
    }
    return has_alpha;
}

/// Scans `refs` for explicit path references and traces forward from path anchors to protect assembled segments.
pub fn findProtected(
    allocator: std.mem.Allocator,
    executable: []const u8,
    section: executable_layout.Section,
    is_elf: bool,
    refs: []const padding_patch.Reference,
) !Protected {
    var result: Protected = .{};
    errdefer result.deinit(allocator);

    if (section.size == 0 or section.offset + section.size > executable.len) return result;
    const data = executable[section.offset..][0..section.size];

    var rip_refs: std.ArrayList(padding_patch.Reference) = .empty;
    defer rip_refs.deinit(allocator);
    for (refs) |ref| {
        if (ref.kind == .rip_relative) try rip_refs.append(allocator, ref);
    }
    std.mem.sort(padding_patch.Reference, rip_refs.items, {}, compareRefSource);

    for (refs) |ref| {
        if (ref.kind != .rip_relative) continue;
        const text = literalAt(data, section.address, ref.target) orelse continue;
        if (isExplicitPath(text)) {
            try result.addresses.put(allocator, ref.target, {});
            try result.path_sources.put(allocator, ref.source, {});
        }
        if (isPathAnchor(text)) {
            try result.path_sources.put(allocator, ref.source, {});
            try traceAnchorSegments(
                allocator,
                executable,
                data,
                section,
                is_elf,
                ref.source,
                rip_refs.items,
                &result,
            );
        }
    }

    if (result.addresses.count() != 0) {
        const sorted = try allocator.alloc(u64, result.addresses.count());
        var i: usize = 0;
        var it = result.addresses.keyIterator();
        while (it.next()) |key| : (i += 1) sorted[i] = key.*;
        std.mem.sort(u64, sorted, {}, std.sort.asc(u64));
        result.sorted_addresses = sorted;
    }
    return result;
}

/// Traces forward from a path-anchor instruction and any preceding segment loads in the same local window.
fn traceAnchorSegments(
    allocator: std.mem.Allocator,
    executable: []const u8,
    data: []const u8,
    section: executable_layout.Section,
    is_elf: bool,
    anchor_source: u64,
    rip_refs: []const padding_patch.Reference,
    result: *Protected,
) !void {
    const code_section = (if (is_elf)
        try elf.codeSectionAt(executable, anchor_source)
    else
        try pe.codeSectionAt(executable, anchor_source)) orelse return;
    if (code_section.offset + code_section.size > executable.len) return;
    const code = executable[code_section.offset..][0..code_section.size];

    const primary = x86_trace.trace(
        allocator,
        code,
        code_section.address,
        anchor_source,
        .{ .max_instructions_per_path = 16, .max_paths = 8 },
    ) catch |err| switch (err) {
        error.PathLimitExceeded, error.InvalidStartAddress, error.InvalidCodeRange => return,
        else => return err,
    };
    defer primary.deinit(allocator);

    for (primary.paths) |path| {
        if (path.end != .call) continue;
        try collectTracePathSegments(
            allocator,
            data,
            section,
            path.steps,
            anchor_source,
            result,
        );
    }

    const window_start = if (anchor_source > code_section.address + 64)
        anchor_source - 64
    else
        code_section.address;
    const start_idx = std.sort.lowerBound(padding_patch.Reference, rip_refs, window_start, compareRefSourceKey);
    var earliest_preceding: ?u64 = null;
    for (rip_refs[start_idx..]) |ref| {
        if (ref.source >= anchor_source) break;
        const text = literalAt(data, section.address, ref.target) orelse continue;
        if (isPathSegmentCandidate(text) or isExplicitPath(text)) {
            earliest_preceding = ref.source;
            break;
        }
    }
    if (earliest_preceding) |start_addr| {
        const backward = x86_trace.trace(
            allocator,
            code,
            code_section.address,
            start_addr,
            .{ .max_instructions_per_path = 24, .max_paths = 8 },
        ) catch |err| switch (err) {
            error.PathLimitExceeded, error.InvalidStartAddress, error.InvalidCodeRange => return,
            else => return err,
        };
        defer backward.deinit(allocator);

        for (backward.paths) |path| {
            if (path.end != .call) continue;
            var reaches_anchor = false;
            for (path.steps) |step| {
                if (step.address == anchor_source) {
                    reaches_anchor = true;
                    break;
                }
            }
            if (!reaches_anchor) continue;
            try collectTracePathSegments(
                allocator,
                data,
                section,
                path.steps,
                anchor_source,
                result,
            );
        }
    }
}

/// Inspects traced instructions for RIP-relative loads of path-segment literals that share a live call with the anchor.
fn collectTracePathSegments(
    allocator: std.mem.Allocator,
    data: []const u8,
    section: executable_layout.Section,
    steps: []const x86_trace.Step,
    anchor_source: u64,
    result: *Protected,
) !void {
    if (steps.len < 2) return;
    var anchor_regs: u16 = 0;

    const SegmentLoad = struct { address: u64, target: u64, regs: u16 };
    var candidates: [16]SegmentLoad = undefined;
    var count: usize = 0;

    for (steps[0 .. steps.len - 1]) |step| {
        const effects = step.instruction.effects;
        const written = effects.registers_written;
        const is_gpr_copy = effects.move_width == 8 and effects.destination_register != 0 and effects.source_register != 0 and !effects.writes_memory and !effects.reads_memory and !effects.immediate_source and !effects.zero_source;
        if (is_gpr_copy) {
            const dst_mask = @as(u16, 1) << @intCast(effects.destination_register - 1);
            const src_mask = @as(u16, 1) << @intCast(effects.source_register - 1);
            if ((anchor_regs & src_mask) != 0) {
                anchor_regs |= dst_mask;
            } else {
                anchor_regs &= ~dst_mask;
            }
            for (candidates[0..count]) |*candidate| {
                if ((candidate.regs & src_mask) != 0) {
                    candidate.regs |= dst_mask;
                } else {
                    candidate.regs &= ~dst_mask;
                }
            }
            continue;
        }

        if (step.address == anchor_source) {
            anchor_regs = written;
            if (anchor_regs == 0) return;
            for (candidates[0..count]) |*candidate| {
                candidate.regs &= ~written;
            }
            continue;
        }

        for (candidates[0..count]) |*candidate| {
            candidate.regs &= ~written;
        }
        if (step.instruction.rip_relative_address) |target| {
            const text = literalAt(data, section.address, target) orelse {
                anchor_regs &= ~written;
                continue;
            };
            if (anchor_regs != 0) {
                // If this load clobbers the only live anchor register, the anchor does not reach the call.
                const remaining_anchor = anchor_regs & ~written;
                if (remaining_anchor == 0) {
                    anchor_regs = 0;
                    break;
                }
                anchor_regs = remaining_anchor;
            }
            if ((isPathSegmentCandidate(text) or isExplicitPath(text)) and written != 0 and count < candidates.len) {
                candidates[count] = .{ .address = step.address, .target = target, .regs = written };
                count += 1;
            }
        } else {
            anchor_regs &= ~written;
        }
    }

    if (anchor_regs == 0) return;
    for (candidates[0..count]) |candidate| {
        if (candidate.regs == 0) continue;
        try result.addresses.put(allocator, candidate.target, {});
        try result.path_sources.put(allocator, candidate.address, {});
    }
}

/// Returns the null-terminated string at `address` inside `data`, or `null` if out of bounds.
fn literalAt(data: []const u8, base_address: u64, address: u64) ?[]const u8 {
    if (address < base_address) return null;
    const offset = address - base_address;
    if (offset >= data.len) return null;
    const slice = data[@intCast(offset)..];
    const nul = std.mem.indexOfScalar(u8, slice, 0) orelse return null;
    return slice[0..nul];
}

/// Returns whether `text` contains a printf-style string format specifier (`%s`).
fn containsPathFormatSpecifier(text: []const u8) bool {
    var i: usize = 0;
    while (i + 1 < text.len) : (i += 1) {
        if (text[i] == '%' and text[i + 1] == 's') return true;
    }
    return false;
}

/// Returns whether `text` ends with a known resource extension and has a valid filename stem.
fn hasResourceExtension(text: []const u8) bool {
    for (resource_extensions) |ext| {
        if (text.len <= ext.len) continue;
        const suffix = text[text.len - ext.len ..];
        if (!std.ascii.eqlIgnoreCase(suffix, ext)) continue;
        const stem = text[0 .. text.len - ext.len];
        var has_alnum = false;
        for (stem) |byte| {
            const allowed = std.ascii.isAlphanumeric(byte) or byte == '_' or byte == '-' or byte == '.' or byte == '/' or byte == '\\' or byte == '?' or byte == ' ';
            if (!allowed) return false;
            if (std.ascii.isAlphanumeric(byte)) has_alnum = true;
        }
        return has_alnum or std.mem.indexOfScalar(u8, stem, '?') != null;
    }
    return false;
}

/// Orders addresses for binary search in `hasProtectedAddressInSpan`.
fn compareAddress(address: u64, candidate: u64) std.math.Order {
    return std.math.order(address, candidate);
}

/// Orders references by target address for binary search.
fn compareRefTarget(address: u64, ref: padding_patch.Reference) std.math.Order {
    return std.math.order(address, ref.target);
}

/// Orders references by source address for backward window lookup.
fn compareRefSource(_: void, left: padding_patch.Reference, right: padding_patch.Reference) bool {
    return left.source < right.source;
}

/// Orders references by source address for binary search.
fn compareRefSourceKey(source: u64, ref: padding_patch.Reference) std.math.Order {
    return std.math.order(source, ref.source);
}

test "path_protection: classifies explicit paths without false positives on UI strings or /bucker" {
    try std.testing.expectEqual(true, isExplicitPath("data/init/"));
    try std.testing.expectEqual(true, isExplicitPath("save/"));
    try std.testing.expectEqual(true, isExplicitPath("Data/"));
    try std.testing.expectEqual(true, isExplicitPath("C:/"));
    try std.testing.expectEqual(true, isExplicitPath("C:\\Users\\tarna\\Desktop\\dwarves\\x64\\Release\\Dwarf Fortress.pdb"));
    try std.testing.expectEqual(true, isExplicitPath("data/my mod/init.txt"));
    try std.testing.expectEqual(false, isExplicitPath("Could not open data/init.txt"));
    try std.testing.expectEqual(false, isExplicitPath("Could not open data/sub/init.txt"));
    try std.testing.expectEqual(false, isExplicitPath("Yes / No"));
    try std.testing.expectEqual(false, isExplicitPath("Save / Load game"));
    try std.testing.expectEqual(true, isPathAnchor("Data/"));
    try std.testing.expectEqual(true, isPathAnchor("C:/"));
    try std.testing.expectEqual(false, isPathAnchor("Abduction/"));
    try std.testing.expectEqual(false, isPathAnchor("Artifact/"));
    try std.testing.expectEqual(true, isExplicitPath("raw\\"));
    try std.testing.expectEqual(true, isExplicitPath("data/init/objects"));
    try std.testing.expectEqual(true, isExplicitPath("data/init/%s"));
    try std.testing.expectEqual(true, isExplicitPath("%s/%s"));
    try std.testing.expectEqual(true, isExplicitPath("init.txt"));
    try std.testing.expectEqual(true, isExplicitPath("curses_640x300.png"));
    try std.testing.expectEqual(true, isExplicitPath("/world.sav"));
    try std.testing.expectEqual(true, isExplicitPath("/?.lua"));

    try std.testing.expectEqual(false, isExplicitPath("/bucker"));
    try std.testing.expectEqual(false, isExplicitPath("Yes/No"));
    try std.testing.expectEqual(false, isExplicitPath("and/or"));
    try std.testing.expectEqual(false, isExplicitPath("Cups/Mugs/Goblets"));
    try std.testing.expectEqual(false, isExplicitPath("Fog/Rain/Snow"));
    try std.testing.expectEqual(false, isExplicitPath("YES/NO/CANCEL"));
    try std.testing.expectEqual(false, isExplicitPath("Save game?"));
    try std.testing.expectEqual(false, isExplicitPath("Abduction/"));
    try std.testing.expectEqual(false, isExplicitPath("Artifact/"));
    try std.testing.expectEqual(false, isExplicitPath("%d/%d"));
    try std.testing.expectEqual(false, isExplicitPath("%u/%u"));
    try std.testing.expectEqual(false, isExplicitPath("/"));
    try std.testing.expectEqual(false, isExplicitPath("objects"));
}

test "path_protection: detects assembled path segments via forward trace and preserves pooled non-path refs" {
    const pe_fixture = @import("../pe/pe_fixture.zig");
    const x86 = @import("../x86/x86_constants.zig");
    const executable_layout_mod = @import("executable_layout.zig");
    const coff = std.coff;

    const pe_offset = 64;
    const coff_offset = pe_offset + coff.pe_signature.len;
    const optional_offset = coff_offset + @sizeOf(coff.Header);
    const section_table_offset = optional_offset + @sizeOf(coff.OptionalHeader.@"PE32+");
    const text_header_offset = section_table_offset + @sizeOf(coff.SectionHeader);
    const text_offset = 1280;
    const text_address = 0x2000;
    const rdata_offset = 512;
    const rdata_address = 0x1000;

    // Code:
    // 1. Path assembly: lea rcx, "data/init/"; lea rdx, "objects"; call +5
    // 2. Overwritten anchor before call: lea rcx, "data/init/"; lea rcx, "Save"; call +5
    // 3. Pooled UI usage: lea rcx, "objects"; ret
    const lea_rcx = x86.LEA_QWORD_PREFIX ++ "\x0d\x00\x00\x00\x00";
    const lea_rdx = x86.LEA_QWORD_PREFIX ++ "\x15\x00\x00\x00\x00";
    const code =
        lea_rcx ++ // 0: lea rcx, [rip + disp32] -> "data/init/"
        lea_rdx ++ // 7: lea rdx, [rip + disp32] -> "objects"
        "\xe8\x00\x00\x00\x00" ++ // 14: call next
        lea_rcx ++ // 19: lea rcx, [rip + disp32] -> "data/init/"
        lea_rcx ++ // 26: lea rcx, [rip + disp32] -> "Save" (overwrites rcx before call)
        "\xe8\x00\x00\x00\x00" ++ // 33: call next
        "\xc3" ++ // 38: ret
        lea_rcx ++ // 39: lea rcx, [rip + disp32] -> "objects" (non-path UI usage)
        "\xc3"; // 46: ret

    const rdata = "data/init/\x00objects\x00/bucker\x00Save\x00";
    var bytes: [1536]u8 = @splat(0);
    pe_fixture.build(&bytes, rdata_offset, rdata);
    var header = try executable_layout_mod.read(coff.Header, &bytes, coff_offset);
    header.number_of_sections = 2;
    executable_layout_mod.writeFixture(coff.Header, &bytes, coff_offset, header);

    var optional = try executable_layout_mod.read(coff.OptionalHeader.@"PE32+", &bytes, optional_offset);
    optional.size_of_headers = rdata_offset;
    executable_layout_mod.writeFixture(coff.OptionalHeader.@"PE32+", &bytes, optional_offset, optional);

    var rdata_header = try executable_layout_mod.read(coff.SectionHeader, &bytes, section_table_offset);
    rdata_header.virtual_address = rdata_address;
    executable_layout_mod.writeFixture(coff.SectionHeader, &bytes, section_table_offset, rdata_header);

    var text_header = std.mem.zeroes(coff.SectionHeader);
    text_header.name = ".text\x00\x00\x00".*;
    text_header.virtual_size = code.len;
    text_header.virtual_address = text_address;
    text_header.size_of_raw_data = code.len;
    text_header.pointer_to_raw_data = text_offset;
    text_header.flags.CNT_CODE = true;
    text_header.flags.MEM_EXECUTE = true;
    text_header.flags.MEM_READ = true;
    executable_layout_mod.writeFixture(coff.SectionHeader, &bytes, text_header_offset, text_header);
    @memcpy(bytes[text_offset..][0..code.len], code);

    const prefix_rva = rdata_address;
    const objects_rva = rdata_address + "data/init/\x00".len;
    const bucker_rva = objects_rva + "objects\x00".len;
    const save_rva = bucker_rva + "/bucker\x00".len;

    executable_layout_mod.writeFixture(i32, &bytes, text_offset + 3, @intCast(@as(i64, @intCast(prefix_rva)) - @as(i64, @intCast(text_address + 7))));
    executable_layout_mod.writeFixture(i32, &bytes, text_offset + 7 + 3, @intCast(@as(i64, @intCast(objects_rva)) - @as(i64, @intCast(text_address + 7 + 7))));
    executable_layout_mod.writeFixture(i32, &bytes, text_offset + 19 + 3, @intCast(@as(i64, @intCast(prefix_rva)) - @as(i64, @intCast(text_address + 19 + 7))));
    executable_layout_mod.writeFixture(i32, &bytes, text_offset + 26 + 3, @intCast(@as(i64, @intCast(save_rva)) - @as(i64, @intCast(text_address + 26 + 7))));
    executable_layout_mod.writeFixture(i32, &bytes, text_offset + 39 + 3, @intCast(@as(i64, @intCast(objects_rva)) - @as(i64, @intCast(text_address + 39 + 7))));

    const section = try pe.stringSection(&bytes);
    const refs = try padding_patch.collectReferences(std.testing.allocator, &bytes, section, false);
    defer std.testing.allocator.free(refs);

    var protected = try findProtected(
        std.testing.allocator,
        &bytes,
        section,
        false,
        refs,
    );
    defer protected.deinit(std.testing.allocator);

    try std.testing.expectEqual(true, protected.isProtectedAddress(prefix_rva));
    try std.testing.expectEqual(true, protected.isProtectedAddress(objects_rva));
    try std.testing.expectEqual(false, protected.isProtectedAddress(bucker_rva));
    try std.testing.expectEqual(false, protected.isProtectedAddress(save_rva));

    try std.testing.expectEqual(true, protected.isPathCode(text_address));
    try std.testing.expectEqual(true, protected.isPathCode(text_address + 7));
    try std.testing.expectEqual(false, protected.isPathCode(text_address + 26));
    try std.testing.expectEqual(false, protected.isPathCode(text_address + 39));

    const empty_lua: lua_protection.Protected = .{};
    try std.testing.expectEqual(false, protected.hasIndependentCodeReference(refs, prefix_rva, &empty_lua, null));
    try std.testing.expectEqual(true, protected.hasIndependentCodeReference(refs, objects_rva, &empty_lua, null));
}

test "path_protection: handles preceding segment loads and register copies while ignoring cleared candidates" {
    const pe_fixture = @import("../pe/pe_fixture.zig");
    const x86 = @import("../x86/x86_constants.zig");
    const executable_layout_mod = @import("executable_layout.zig");
    const coff = std.coff;

    const pe_offset = 64;
    const coff_offset = pe_offset + coff.pe_signature.len;
    const optional_offset = coff_offset + @sizeOf(coff.Header);
    const section_table_offset = optional_offset + @sizeOf(coff.OptionalHeader.@"PE32+");
    const text_header_offset = section_table_offset + @sizeOf(coff.SectionHeader);
    const text_offset = 1280;
    const text_address = 0x2000;
    const rdata_offset = 512;
    const rdata_address = 0x1000;

    // 1. Reversed order: lea rdx, "mods"; lea rcx, "data/init/"; call +5
    // 2. Register copy + clear: lea rax, "data/init/"; mov rcx, rax; lea rdx, "art"; xor eax, eax; call +5
    // 3. Candidate cleared before call: lea rcx, "data/init/"; lea rdx, "Save"; xor edx, edx; call +5; ret
    const lea_rax = x86.LEA_QWORD_PREFIX ++ "\x05\x00\x00\x00\x00";
    const lea_rcx = x86.LEA_QWORD_PREFIX ++ "\x0d\x00\x00\x00\x00";
    const lea_rdx = x86.LEA_QWORD_PREFIX ++ "\x15\x00\x00\x00\x00";
    const code =
        lea_rdx ++ // 0: lea rdx, "mods"
        lea_rcx ++ // 7: lea rcx, "data/init/"
        "\xe8\x00\x00\x00\x00" ++ // 14: call +5
        lea_rax ++ // 19: lea rax, "data/init/"
        "\x48\x89\xc1" ++ // 26: mov rcx, rax
        lea_rdx ++ // 29: lea rdx, "art"
        "\x31\xc0" ++ // 36: xor eax, eax
        "\xe8\x00\x00\x00\x00" ++ // 38: call +5
        lea_rcx ++ // 43: lea rcx, "data/init/"
        lea_rdx ++ // 50: lea rdx, "Save"
        "\x31\xd2" ++ // 57: xor edx, edx
        "\xe8\x00\x00\x00\x00" ++ // 59: call +5
        "\xc3"; // 64: ret

    const rdata = "data/init/\x00mods\x00art\x00Save\x00";
    var bytes: [1536]u8 = @splat(0);
    pe_fixture.build(&bytes, rdata_offset, rdata);
    var header = try executable_layout_mod.read(coff.Header, &bytes, coff_offset);
    header.number_of_sections = 2;
    executable_layout_mod.writeFixture(coff.Header, &bytes, coff_offset, header);

    var optional = try executable_layout_mod.read(coff.OptionalHeader.@"PE32+", &bytes, optional_offset);
    optional.size_of_headers = rdata_offset;
    executable_layout_mod.writeFixture(coff.OptionalHeader.@"PE32+", &bytes, optional_offset, optional);

    var rdata_header = try executable_layout_mod.read(coff.SectionHeader, &bytes, section_table_offset);
    rdata_header.virtual_address = rdata_address;
    executable_layout_mod.writeFixture(coff.SectionHeader, &bytes, section_table_offset, rdata_header);

    var text_header = std.mem.zeroes(coff.SectionHeader);
    text_header.name = ".text\x00\x00\x00".*;
    text_header.virtual_size = code.len;
    text_header.virtual_address = text_address;
    text_header.size_of_raw_data = code.len;
    text_header.pointer_to_raw_data = text_offset;
    text_header.flags.CNT_CODE = true;
    text_header.flags.MEM_EXECUTE = true;
    text_header.flags.MEM_READ = true;
    executable_layout_mod.writeFixture(coff.SectionHeader, &bytes, text_header_offset, text_header);
    @memcpy(bytes[text_offset..][0..code.len], code);

    const prefix_rva = rdata_address;
    const mods_rva = rdata_address + "data/init/\x00".len;
    const art_rva = mods_rva + "mods\x00".len;
    const save_rva = art_rva + "art\x00".len;

    executable_layout_mod.writeFixture(i32, &bytes, text_offset + 3, @intCast(@as(i64, @intCast(mods_rva)) - @as(i64, @intCast(text_address + 7))));
    executable_layout_mod.writeFixture(i32, &bytes, text_offset + 7 + 3, @intCast(@as(i64, @intCast(prefix_rva)) - @as(i64, @intCast(text_address + 7 + 7))));
    executable_layout_mod.writeFixture(i32, &bytes, text_offset + 19 + 3, @intCast(@as(i64, @intCast(prefix_rva)) - @as(i64, @intCast(text_address + 19 + 7))));
    executable_layout_mod.writeFixture(i32, &bytes, text_offset + 29 + 3, @intCast(@as(i64, @intCast(art_rva)) - @as(i64, @intCast(text_address + 29 + 7))));
    executable_layout_mod.writeFixture(i32, &bytes, text_offset + 43 + 3, @intCast(@as(i64, @intCast(prefix_rva)) - @as(i64, @intCast(text_address + 43 + 7))));
    executable_layout_mod.writeFixture(i32, &bytes, text_offset + 50 + 3, @intCast(@as(i64, @intCast(save_rva)) - @as(i64, @intCast(text_address + 50 + 7))));

    const section = try pe.stringSection(&bytes);
    const refs = try padding_patch.collectReferences(std.testing.allocator, &bytes, section, false);
    defer std.testing.allocator.free(refs);

    var protected = try findProtected(
        std.testing.allocator,
        &bytes,
        section,
        false,
        refs,
    );
    defer protected.deinit(std.testing.allocator);

    try std.testing.expectEqual(true, protected.isProtectedAddress(mods_rva));
    try std.testing.expectEqual(true, protected.isProtectedAddress(art_rva));
    try std.testing.expectEqual(false, protected.isProtectedAddress(save_rva));
}
