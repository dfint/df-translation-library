const std = @import("std");
const LiteralIterator = @import("common/LiteralIterator.zig");
const branch_index = @import("common/branch_index.zig");
const executable_layout = @import("common/executable_layout.zig");
const lua_protection = @import("common/lua_protection.zig");
const padding_patch = @import("common/padding_patch.zig");
const path_protection = @import("common/path_protection.zig");
const xml_protection = @import("common/xml_protection.zig");
const planning = @import("patch_planning.zig");
const pe = @import("pe/pe.zig");
const pe_append = @import("pe/pe_append_copy.zig");
const pe_heap = @import("pe/pe_heap_copy.zig");
const pe_inline = @import("pe/pe_inline_copy.zig");
const pe_menu = @import("pe/pe_menu_copy.zig");
const decoder = @import("x86/x86_decoder.zig");

/// Accepted string candidate with its file offset and raw bytes.
pub const Candidate = struct {
    offset: usize,
    text: []const u8,

    /// Orders occurrences by their position in the executable.
    fn lessThan(_: void, left: Candidate, right: Candidate) bool {
        return left.offset < right.offset;
    }

    /// Compares a target offset with the start of a candidate for binary search.
    fn compareOffset(offset: usize, candidate: Candidate) std.math.Order {
        return std.math.order(offset, candidate.offset);
    }
};

/// Accumulator of filtered string candidates discovered in an executable.
pub const Candidates = struct {
    allocator: std.mem.Allocator,
    executable: []const u8,
    section: executable_layout.Section,
    lua: *const lua_protection.Protected,
    path: *const path_protection.Protected,
    xml: ?*const xml_protection.Protected = null,
    import_addresses: []const u64 = &.{},
    debug_ranges: []const pe.DebugRange = &.{},
    unfiltered: bool = false,
    refs: []const padding_patch.Reference,
    items: std.ArrayList(Candidate) = .empty,

    /// Returns whether `code_address` falls inside protected Lua or XML-export code.
    pub fn isProtectedCode(self: *const Candidates, code_address: u64) bool {
        if (self.unfiltered) return false;
        if (self.lua.isLuaCode(code_address)) return true;
        if (self.xml) |xp| {
            if (xp.isXmlCode(code_address)) return true;
        }
        return false;
    }

    /// Retains a text candidate and its file offset for ordered output.
    pub fn add(self: *Candidates, offset: usize, text: []const u8) !void {
        if (!looksLikeText(text)) return;
        if (!self.unfiltered) {
            const address: ?u64 = if (offset >= self.section.offset and offset - self.section.offset < self.section.size)
                self.section.address + (offset - self.section.offset)
            else
                null;
            if (address) |addr| {
                if (pe.hasDebugRangeOverlap(self.debug_ranges, addr, text.len)) return;
                if (text.len <= 2 and !hasStringReference(self.executable, self.refs, addr, text.len)) return;
                if (text.len <= 3 and !hasReference(self.refs, addr, text.len)) return;
                if (text.len <= 8 and hasDigit(text) and std.mem.indexOfScalar(u8, text, ' ') == null and !hasReference(self.refs, addr, text.len)) return;
                const lua_protected = self.lua.hasProtectedAddressInSpan(addr, text.len);
                const path_protected = self.path.hasProtectedAddressInSpan(addr, text.len) or path_protection.isExplicitPath(text);
                const import_protected = pe.hasImportAddressInSpan(self.import_addresses, addr, text.len);
                const xml_protected = (if (self.xml) |xp| xp.hasProtectedAddressInSpan(addr, text.len) else false) or xml_protection.isExplicitXml(text);
                if ((lua_protected or path_protected or import_protected or xml_protected) and !self.path.hasIndependentCodeReference(self.refs, addr, self.lua, self.xml)) return;
                if (try isProtectedTarget(self.executable, self.refs, addr, text.len)) return;
            } else if (path_protection.isExplicitPath(text) or xml_protection.isExplicitXml(text)) {
                return;
            }
        }
        try self.items.append(self.allocator, .{ .offset = offset, .text = try self.allocator.dupe(u8, text) });
    }

    /// Writes each candidate at its first occurrence, preserving discovery order for equal offsets.
    fn write(self: *Candidates, writer: *std.Io.Writer) !void {
        std.mem.sort(Candidate, self.items.items, {}, Candidate.lessThan);
        var seen: std.StringHashMapUnmanaged(void) = .empty;
        defer seen.deinit(self.allocator);
        for (self.items.items) |candidate| {
            const entry = try seen.getOrPut(self.allocator, candidate.text);
            if (entry.found_existing) continue;
            try writer.writeAll(candidate.text);
            try writer.writeByte('\n');
        }
    }
};

/// Returns whether sorted `refs` mark `[address, address + length)` as a technical table or protected lookup only.
fn isProtectedTarget(
    executable: []const u8,
    refs: []const padding_patch.Reference,
    address: u64,
    length: usize,
) !bool {
    var cursor = std.sort.lowerBound(padding_patch.Reference, refs, address, compareRefTarget);
    const matching = padding_patch.referencesFor(refs, &cursor, address, length);
    if (padding_patch.hasTechnicalTableReference(matching) and !padding_patch.hasNonTechnicalReference(matching)) return true;
    const lookup = try planning.classifyLookupReferences(
        executable,
        false,
        .{},
        matching,
        address,
    );
    return lookup.isProtectedOnly();
}

/// Returns whether sorted `refs` contain at least one reference targeting `[address, address + length)`.
fn hasReference(refs: []const padding_patch.Reference, address: u64, length: usize) bool {
    const end = std.math.add(u64, address, length) catch std.math.maxInt(u64);
    const index = std.sort.lowerBound(padding_patch.Reference, refs, address, compareRefTarget);
    return index < refs.len and refs[index].target < end;
}

/// Returns whether sorted `refs` contain at least one `dir64` pointer or `RIP`-relative `LEA` targeting `[address, address + length)`.
fn hasStringReference(executable: []const u8, refs: []const padding_patch.Reference, address: u64, length: usize) bool {
    const end = std.math.add(u64, address, length) catch std.math.maxInt(u64);
    var index = std.sort.lowerBound(padding_patch.Reference, refs, address, compareRefTarget);
    while (index < refs.len and refs[index].target < end) : (index += 1) {
        const ref = refs[index];
        if (ref.kind == .dir64) return true;
        if (ref.kind == .rip_relative and ref.file_offset < executable.len and decoder.isRipLea(executable[ref.file_offset..])) {
            return true;
        }
    }
    return false;
}

/// Orders references by target address for binary search.
fn compareRefTarget(address: u64, ref: padding_patch.Reference) std.math.Order {
    return std.math.order(address, ref.target);
}

/// Returns whether `text` contains at least one ASCII digit.
fn hasDigit(text: []const u8) bool {
    for (text) |byte| {
        if (std.ascii.isDigit(byte)) return true;
    }
    return false;
}

/// Applies the printable ASCII and letter checks used by the reference extractor.
fn looksLikeText(text: []const u8) bool {
    var has_letter = false;
    for (text) |byte| {
        if (!std.ascii.isPrint(byte) or byte == '$' or byte == '^' or byte == '@') return false;
        has_letter = has_letter or std.ascii.isAlphabetic(byte);
    }
    return has_letter;
}

/// Returns whether `text` consists solely of printable ASCII or text whitespace (`\n`, `\r`, `\t`),
/// excluding binary runs while still suppressing interior suffixes of multiline/tabbed text literals.
fn isTextRun(text: []const u8) bool {
    if (text.len == 0) return false;
    for (text) |byte| {
        if (!std.ascii.isPrint(byte) and byte != '\n' and byte != '\r' and byte != '\t') return false;
    }
    return true;
}

/// File offset and length of a complete aligned literal in the string section.
const LiteralSpan = struct {
    offset: usize,
    len: usize,

    /// Compares a target offset with the start of a literal span for binary search.
    fn compareOffset(offset: usize, span: LiteralSpan) std.math.Order {
        return std.math.order(offset, span.offset);
    }
};

/// Adds a referenced string unless its address is inside a complete literal already scanned.
fn addTarget(
    candidates: *Candidates,
    data: []const u8,
    section: executable_layout.Section,
    address: u64,
    literal_spans: []const LiteralSpan,
) !void {
    if (address < section.address or address - section.address >= data.len) return;
    const offset = section.offset + @as(usize, @intCast(address - section.address));
    const index = std.sort.lowerBound(LiteralSpan, literal_spans, offset, LiteralSpan.compareOffset);
    if (index > 0) {
        const previous = literal_spans[index - 1];
        if (offset - previous.offset < previous.len) return;
    }
    const text = planning.literalAt(data, section.address, address) orelse return;
    try candidates.add(offset, text);
}

/// Collects aligned literals and referenced text, including SETcc alternatives.
fn collectData(
    candidates: *Candidates,
    executable: []const u8,
    section: executable_layout.Section,
    refs: []const padding_patch.Reference,
) !void {
    const data = executable[section.offset..][0..section.size];
    var literal_spans: std.ArrayList(LiteralSpan) = .empty;
    defer literal_spans.deinit(candidates.allocator);
    var literals: LiteralIterator = .{ .data = data, .alignment = section.literal_alignment };
    while (literals.next()) |literal| {
        const offset = section.offset + literal.offset;
        if (isTextRun(literal.text)) {
            try literal_spans.append(candidates.allocator, .{ .offset = offset, .len = literal.text.len });
        }
        try candidates.add(offset, literal.text);
    }

    var previous: ?u64 = null;
    for (refs) |ref| {
        if (previous == ref.target) continue;
        previous = ref.target;
        try addTarget(
            candidates,
            data,
            section,
            ref.target,
            literal_spans.items,
        );
    }

    const pairs = try planning.findPeSetccPairs(candidates.allocator, executable, section, refs);
    defer candidates.allocator.free(pairs);
    for (pairs) |pair| try addTarget(
        candidates,
        data,
        section,
        pair.alternate_target,
        literal_spans.items,
    );
}

/// Collects text reconstructed by the PE patcher's instruction recognizers.
fn collectCode(
    candidates: *Candidates,
    branches: *branch_index.BranchIndex,
    executable: []const u8,
    section: executable_layout.Section,
) !void {
    const allocator = candidates.allocator;
    const heap = try pe_heap.find(
        allocator,
        branches,
        executable,
        section,
        null,
    );
    for (heap) |candidate| {
        if (candidates.isProtectedCode(candidate.address)) continue;
        const start = candidate.file_offset - @as(usize, @intCast(candidate.address - candidate.block));
        try candidates.add(start, candidate.original);
    }

    const inline_copies = try pe_inline.find(
        allocator,
        branches,
        executable,
        section,
        null,
    );
    for (inline_copies) |*candidate| {
        if (candidates.isProtectedCode(candidate.address)) continue;
        try candidates.add(candidate.file_offset, candidate.original[0..candidate.original_len]);
    }

    const menu = try pe_menu.find(allocator, branches, executable, section);
    for (menu) |*candidate| {
        if (candidates.isProtectedCode(candidate.address)) continue;
        try candidates.add(candidate.file_offset, candidate.original[0..candidate.original_len]);
    }

    try pe_append.collectOriginals(
        allocator,
        branches,
        executable,
        section,
        candidates,
    );
}

/// Result of scanning an executable for string candidates, references, and branches.
pub const ScanResult = struct {
    section: executable_layout.Section,
    refs: []const padding_patch.Reference,
    direct_branches: []const branch_index.DirectBranch,
    candidates: Candidates,
};

/// Options controlling executable string extraction.
pub const ScanOptions = struct {
    unfiltered: bool = false,
};

/// Scans an AMD64 PE32+ executable and collects valid string candidates, references, and branches.
pub fn scanExecutableStrings(allocator: std.mem.Allocator, executable: []const u8) !ScanResult {
    return scanExecutableStringsWithOptions(allocator, executable, .{});
}

/// Scans an AMD64 PE32+ executable with configurable protection/heuristic filtering.
pub fn scanExecutableStringsWithOptions(
    allocator: std.mem.Allocator,
    executable: []const u8,
    options: ScanOptions,
) !ScanResult {
    const section = try pe.stringSection(executable);
    var direct_branches: std.ArrayList(branch_index.DirectBranch) = .empty;
    errdefer direct_branches.deinit(allocator);
    const refs = try padding_patch.collectReferencesAndBranches(
        allocator,
        executable,
        section,
        false,
        &direct_branches,
    );
    var branches: branch_index.BranchIndex = .{ .collect = pe.collectBranches };
    if (section.size != 0) try branches.adopt(allocator, &direct_branches);

    const lua = try allocator.create(lua_protection.Protected);
    const path = try allocator.create(path_protection.Protected);
    const xml = try allocator.create(xml_protection.Protected);
    var import_addresses: []const u64 = &.{};
    var debug_ranges: []const pe.DebugRange = &.{};
    if (options.unfiltered) {
        lua.* = .{};
        path.* = .{};
        xml.* = .{};
    } else {
        lua.* = try lua_protection.findProtected(allocator, executable, section, refs);
        path.* = try path_protection.findProtected(
            allocator,
            executable,
            section,
            false,
            refs,
        );
        xml.* = try xml_protection.findProtected(
            allocator,
            executable,
            section,
            false,
            refs,
        );
        import_addresses = try pe.collectImportStringAddresses(allocator, executable);
        debug_ranges = try pe.collectDebugRanges(allocator, executable);
    }
    var candidates: Candidates = .{
        .allocator = allocator,
        .executable = executable,
        .section = section,
        .lua = lua,
        .path = path,
        .xml = xml,
        .import_addresses = import_addresses,
        .debug_ranges = debug_ranges,
        .unfiltered = options.unfiltered,
        .refs = refs,
    };
    try collectData(&candidates, executable, section, refs);
    try collectCode(&candidates, &branches, executable, section);
    return .{
        .section = section,
        .refs = refs,
        .direct_branches = branches.branches orelse &.{},
        .candidates = candidates,
    };
}

/// Extracts potential translation keys from an AMD64 PE32+ executable without a dictionary.
pub fn extractExecutableStrings(allocator: std.mem.Allocator, executable: []const u8, writer: *std.Io.Writer) !void {
    return extractExecutableStringsWithOptions(allocator, executable, writer, .{});
}

/// Extracts text candidates from an AMD64 PE32+ executable using the supplied scan options.
pub fn extractExecutableStringsWithOptions(
    allocator: std.mem.Allocator,
    executable: []const u8,
    writer: *std.Io.Writer,
    options: ScanOptions,
) !void {
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    var result = try scanExecutableStringsWithOptions(arena.allocator(), executable, options);
    try result.candidates.write(writer);
}

test "extract_executable_strings: keeps complete data and split inline text while skipping interior references" {
    const fixture = @import("pe/pe_fixture.zig");
    const encoder = @import("x86/x86_encoder.zig");
    const x86 = @import("x86/x86_constants.zig");
    const coff = std.coff;
    const directories = 64 + coff.pe_signature.len + @sizeOf(coff.Header) + @sizeOf(coff.OptionalHeader.@"PE32+");
    const text_header = directories + 6 * @sizeOf(coff.ImageDataDirectory) + @sizeOf(coff.SectionHeader);
    const reloc_header = text_header + @sizeOf(coff.SectionHeader);
    const text_offset = 640;
    const text_address = 0x1000;
    const renderer_offset = 64;
    const runtime_offset = 592;

    const setup =
        x86.XORPS_XMM0_XMM0 ++ // xorps xmm0, xmm0
        "\x0f\x11\x45\xd8" ++ // movups [rbp-0x28], xmm0
        "\x48\xc7\x45\xe8\x05\x00\x00\x00" ++ // mov qword ptr [rbp-0x18], 5
        "\x48\xc7\x45\xf0\x0f\x00\x00\x00"; // mov qword ptr [rbp-0x10], 15
    const load = x86.MOV_EAX_RIP_PREFIX ++ "\x00\x00\x00\x00"; // mov eax, [rip + disp32]
    const tail =
        "\x89\x45\xd8" ++ // mov [rbp-0x28], eax
        "\xc6\x45\xdc!" ++ // mov byte ptr [rbp-0x24], '!'
        "\xc6\x45\xdd\x00" ++ // mov byte ptr [rbp-0x23], 0
        "\x45\x33\xc9" ++ // xor r9d, r9d
        "\x48\x8d\x55\xd8" ++ // lea rdx, [rbp-0x28]
        "\x48\x8d\x0d\x00\x00\x00\x00"; // lea rcx, [rip]
    const renderer =
        "\x40\x53\x56\x57\x48\x83\xec\x50" ++ // push rbx/rsi/rdi; sub rsp, 0x50
        "\x48\x8b\x05\x00\x00\x00\x00" ++ // mov rax, [rip]
        "\x48\x33\xc4" ++ // xor rax, rsp
        "\x48\x89\x44\x24\x40" ++ // mov [rsp+0x40], rax
        "\x49\x63\xd9" ++ // movsxd rbx, r9d
        "\x48\x8b\xf9" ++ // mov rdi, rcx
        "\x48\x83\x7a\x10\x00"; // cmp qword ptr [rdx+0x10], 0
    const call_offset = setup.len + load.len + tail.len;
    var image: [768]u8 = undefined;
    try fixture.buildPointerTable(&image);
    @memcpy(image[528..536], "Zedd\x00\x00\x00\x00");
    @memcpy(image[text_offset..][0..setup.len], setup);
    @memcpy(image[text_offset + setup.len ..][0..load.len], load);
    const displacement = 0x2008 - (text_address + setup.len + load.len);
    executable_layout.writeFixture(u32, &image, text_offset + setup.len + x86.MOV_EAX_RIP_PREFIX.len, displacement);
    @memcpy(image[text_offset + setup.len + load.len ..][0..tail.len], tail);
    try encoder.writeNearCall(image[text_offset + call_offset ..][0..5], text_address + call_offset, text_address +
        renderer_offset);
    image[text_offset + call_offset + 5] = x86.RET_NEAR_OPCODE;
    @memcpy(image[text_offset + renderer_offset ..][0..renderer.len], renderer);

    var text = try executable_layout.read(coff.SectionHeader, &image, text_header);
    text.virtual_size = renderer_offset + renderer.len;
    text.size_of_raw_data = text.virtual_size;
    executable_layout.writeFixture(coff.SectionHeader, &image, text_header, text);
    var reloc = try executable_layout.read(coff.SectionHeader, &image, reloc_header);
    reloc.virtual_size += 12;
    reloc.size_of_raw_data = reloc.virtual_size;
    executable_layout.writeFixture(coff.SectionHeader, &image, reloc_header, reloc);
    executable_layout.writeFixture(coff.ImageDataDirectory, &image, directories + 3 * @sizeOf(coff.ImageDataDirectory), .{
        .virtual_address = reloc.virtual_address + runtime_offset - reloc.pointer_to_raw_data,
        .size = 12,
    });
    executable_layout.writeFixture(u32, &image, runtime_offset, text_address);
    executable_layout.writeFixture(u32, &image, runtime_offset + 4, text_address + renderer_offset);
    var buffer: [128]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buffer);
    try extractExecutableStrings(std.testing.allocator, &image, &writer);
    try std.testing.expectEqualStrings("One\nTwo\nThree\nZedd\nThre!\n", writer.buffered());
}

test "extract_executable_strings: keeps first file occurrences, original spaces and equal-offset discovery order" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    var empty_lua: lua_protection.Protected = .{};
    var empty_path: path_protection.Protected = .{};
    var candidates: Candidates = .{
        .allocator = arena.allocator(),
        .executable = &.{},
        .section = .{ .address = 0, .offset = 0, .size = 0, .literal_alignment = 1 },
        .lua = &empty_lua,
        .path = &empty_path,
        .refs = &.{},
    };
    try candidates.add(300, "Zebra");
    try candidates.add(100, "Zebra");
    try candidates.add(200, "  Apple  ");
    try candidates.add(200, "Again");
    for ([_][]const u8{ "123", "$abc", "abc^", "a@b", "a\tb", "a\x7f", "a\xff" }) |text|
        try candidates.add(0, text);
    var buffer: [128]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buffer);
    try candidates.write(&writer);
    try std.testing.expectEqualStrings("Zebra\n  Apple  \nAgain\n", writer.buffered());
}

test "extract_executable_strings: skips comparison-only protected literals and keeps those with other refs" {
    const encoder = @import("x86/x86_encoder.zig");
    const pe_fixture = @import("pe/pe_fixture.zig");
    const x86 = @import("x86/x86_constants.zig");

    var bytes: [896]u8 = undefined;
    const padding: [160]u8 = @splat(0xcc);
    _ = try pe_fixture.buildPaddingCandidate(&bytes, &padding, false);
    @memset(bytes[640..], 0xcc);
    @memcpy(bytes[640..][0..pe.STRING_FIND_PREFIX.len], pe.STRING_FIND_PREFIX);

    // Caller at 720 (RVA 0x1050): lea r9, [rip+disp] -> 512 (RVA 0x2000), xor r8d, r8d, call 640.
    var lea_disp: [4]u8 = undefined;
    std.mem.writeInt(i32, &lea_disp, @as(i32, 0x2000) - @as(i32, 0x1050 + 7), .little);
    var call_disp: [4]u8 = undefined;
    std.mem.writeInt(i32, &call_disp, @as(i32, 640) - @as(i32, 720 + 15), .little);
    const caller =
        encoder.leaRipPrefix(.r9) ++ lea_disp ++ // lea r9, [rip + disp32]
        "\x45\x33\xc0" ++ // xor r8d, r8d
        x86.CALL_REL32_PREFIX ++ call_disp ++ // call find
        &[_]u8{x86.RET_NEAR_OPCODE}; // ret
    @memcpy(bytes[720..][0..caller.len], caller);

    var buffer: [128]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buffer);
    try extractExecutableStrings(std.testing.allocator, &bytes, &writer);
    try std.testing.expectEqualStrings("Other\n", writer.buffered());

    // An additional non-lookup reference to the same literal restores extraction.
    var other_disp: [4]u8 = undefined;
    std.mem.writeInt(i32, &other_disp, @as(i32, 0x2000) - @as(i32, 0x1070 + 7), .little);
    const other_ref =
        encoder.leaRipPrefix(.rcx) ++ other_disp ++ // lea rcx, [rip + disp32]
        &[_]u8{x86.RET_NEAR_OPCODE}; // ret
    @memcpy(bytes[752..][0..other_ref.len], other_ref);
    writer = std.Io.Writer.fixed(&buffer);
    try extractExecutableStrings(std.testing.allocator, &bytes, &writer);
    try std.testing.expectEqualStrings("Hello\nOther\n", writer.buffered());
}

test "extract_executable_strings: keeps mixed-branch lookup and technical table with external ref" {
    const encoder = @import("x86/x86_encoder.zig");
    const pe_fixture = @import("pe/pe_fixture.zig");
    const x86 = @import("x86/x86_constants.zig");

    var bytes: [896]u8 = undefined;
    const padding: [160]u8 = @splat(0xcc);
    _ = try pe_fixture.buildPaddingCandidate(&bytes, &padding, false);
    @memset(bytes[640..], 0xcc);
    @memcpy(bytes[640..][0..pe.STRING_FIND_PREFIX.len], pe.STRING_FIND_PREFIX);

    // Caller at 720 (RVA 0x1050): lea r9, [rip+disp] -> 512 (RVA 0x2000), je +10 -> ret, else call find.
    var lea_disp: [4]u8 = undefined;
    std.mem.writeInt(i32, &lea_disp, @as(i32, 0x2000) - @as(i32, 0x1050 + 7), .little);
    var call_disp: [4]u8 = undefined;
    std.mem.writeInt(i32, &call_disp, @as(i32, 640) - @as(i32, 720 + 17), .little);
    const mixed_caller =
        encoder.leaRipPrefix(.r9) ++ lea_disp ++ // lea r9, [rip + disp32]
        "\x74\x09" ++ // je +9 (to ret)
        "\x45\x33\xc0" ++ // xor r8d, r8d
        x86.CALL_REL32_PREFIX ++ call_disp ++ // call find
        &[_]u8{x86.RET_NEAR_OPCODE}; // ret
    @memcpy(bytes[720..][0..mixed_caller.len], mixed_caller);

    var buffer: [128]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buffer);
    try extractExecutableStrings(std.testing.allocator, &bytes, &writer);
    try std.testing.expectEqualStrings("Hello\nOther\n", writer.buffered());

    // Technical table ref alone skips the target, while adding a non-technical ref keeps it.
    const tech_only = [_]padding_patch.Reference{
        .{
            .source = 0x3000,
            .file_offset = 0,
            .target = 0x2000,
            .instruction_length = 0,
            .code_remaining = 0,
            .kind = .dir64,
            .technical_table = true,
        },
    };
    try std.testing.expectEqual(true, try isProtectedTarget(&bytes, &tech_only, 0x2000, 5));

    const tech_and_ui = [_]padding_patch.Reference{
        .{
            .source = 0x3000,
            .file_offset = 0,
            .target = 0x2000,
            .instruction_length = 0,
            .code_remaining = 0,
            .kind = .dir64,
            .technical_table = true,
        },
        .{
            .source = 0x1050,
            .file_offset = 720,
            .target = 0x2000,
            .instruction_length = 7,
            .code_remaining = mixed_caller.len,
            .kind = .rip_relative,
        },
    };
    try std.testing.expectEqual(false, try isProtectedTarget(&bytes, &tech_and_ui, 0x2000, 5));
}

test "extract_executable_strings: skips interior suffix references inside filtered path literals" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const data = "save/world.sav\x00\x00Hello\x00";
    const section: executable_layout.Section = .{
        .offset = 0,
        .size = data.len,
        .address = 0x1000,
        .literal_alignment = 1,
    };
    const refs = [_]padding_patch.Reference{
        .{
            .kind = .rip_relative,
            .source = 0x2000,
            .file_offset = 0,
            .target = 0x1000 + "save/world.s".len, // interior suffix "av"
            .instruction_length = 7,
            .code_remaining = 7,
        },
    };
    var empty_lua: lua_protection.Protected = .{};
    var empty_path: path_protection.Protected = .{};
    var candidates: Candidates = .{
        .allocator = allocator,
        .executable = data,
        .section = section,
        .lua = &empty_lua,
        .path = &empty_path,
        .refs = &refs,
    };
    try collectData(&candidates, data, section, &refs);
    var buffer: [64]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buffer);
    try candidates.write(&writer);
    try std.testing.expectEqualStrings("Hello\n", writer.buffered());
}

test "extract_executable_strings: keeps referenced text following binary bytes in an aligned run" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const data = "\x9a\x99\x99\x99\x99\x99\xb9\x3fHello\x00";
    const section: executable_layout.Section = .{
        .offset = 0,
        .size = data.len,
        .address = 0x1000,
        .literal_alignment = 1,
    };
    const refs = [_]padding_patch.Reference{
        .{
            .kind = .rip_relative,
            .source = 0x2000,
            .file_offset = 0,
            .target = 0x1008,
            .instruction_length = 7,
            .code_remaining = 7,
        },
    };
    var empty_lua: lua_protection.Protected = .{};
    var empty_path: path_protection.Protected = .{};
    var candidates: Candidates = .{
        .allocator = allocator,
        .executable = data,
        .section = section,
        .lua = &empty_lua,
        .path = &empty_path,
        .refs = &refs,
    };
    try collectData(&candidates, data, section, &refs);
    var buffer: [64]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buffer);
    try candidates.write(&writer);
    try std.testing.expectEqualStrings("Hello\n", writer.buffered());
}

test "extract_executable_strings: skips interior suffix references inside multiline text literals" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const data = "\nadjusting diagetic sound (\x00Hello\x00";
    const section: executable_layout.Section = .{
        .offset = 0,
        .size = data.len,
        .address = 0x1000,
        .literal_alignment = 1,
    };
    const refs = [_]padding_patch.Reference{
        .{
            .kind = .rip_relative,
            .source = 0x2000,
            .file_offset = 0,
            .target = 0x1000 + "\nadjusting diage".len, // interior suffix "tic sound ("
            .instruction_length = 7,
            .code_remaining = 7,
        },
    };
    var empty_lua: lua_protection.Protected = .{};
    var empty_path: path_protection.Protected = .{};
    var candidates: Candidates = .{
        .allocator = allocator,
        .executable = data,
        .section = section,
        .lua = &empty_lua,
        .path = &empty_path,
        .refs = &refs,
    };
    try collectData(&candidates, data, section, &refs);
    var buffer: [64]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buffer);
    try candidates.write(&writer);
    try std.testing.expectEqualStrings("Hello\n", writer.buffered());
}

test "extract_executable_strings: skips unreferenced short literals while keeping referenced ones" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const data = "4F:\x00P!\x00\x00Yes\x00";
    const section: executable_layout.Section = .{
        .offset = 0,
        .size = data.len,
        .address = 0x1000,
        .literal_alignment = 4,
    };
    const refs = [_]padding_patch.Reference{
        .{
            .kind = .rip_relative,
            .source = 0x2000,
            .file_offset = 0,
            .target = 0x1008, // "Yes"
            .instruction_length = 7,
            .code_remaining = 7,
        },
    };
    var empty_lua: lua_protection.Protected = .{};
    var empty_path: path_protection.Protected = .{};
    var candidates: Candidates = .{
        .allocator = allocator,
        .executable = data,
        .section = section,
        .lua = &empty_lua,
        .path = &empty_path,
        .refs = &refs,
    };
    try collectData(&candidates, data, section, &refs);
    var buffer: [64]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buffer);
    try candidates.write(&writer);
    try std.testing.expectEqualStrings("Yes\n", writer.buffered());
}

test "extract_executable_strings: skips XML tags and XML-only strings while keeping pooled UI strings" {
    const pe_fixture = @import("pe/pe_fixture.zig");
    const coff = std.coff;
    const OptionalHeader = coff.OptionalHeader.@"PE32+";
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();

    const pe_offset: usize = 64;
    const coff_offset: usize = pe_offset + coff.pe_signature.len;
    const optional_offset: usize = coff_offset + @sizeOf(coff.Header);
    const directory_offset: usize = optional_offset + @sizeOf(OptionalHeader);
    const section_table_offset: usize = directory_offset + 6 * @sizeOf(coff.ImageDataDirectory);
    const rdata_offset: u32 = 512;
    const text_offset: u32 = 768;
    const pdata_offset: u32 = 1024;
    const text_rva: u32 = 0x1000;
    const rdata_rva: u32 = 0x2000;
    const pdata_rva: u32 = 0x3000;

    var rdata_bytes = std.mem.zeroes([0x40]u8);
    @memcpy(rdata_bytes[0x00 .. 0x00 + "<structure>".len], "<structure>");
    @memcpy(rdata_bytes[0x10 .. 0x10 + "xml_only_text".len], "xml_only_text");
    @memcpy(rdata_bytes[0x20 .. 0x20 + "Autumn".len], "Autumn");
    @memcpy(rdata_bytes[0x30 .. 0x30 + "ui_only".len], "ui_only");

    var bytes: [1536]u8 = @splat(0);
    pe_fixture.build(&bytes, rdata_offset, &rdata_bytes);

    var header = try executable_layout.read(coff.Header, &bytes, coff_offset);
    header.number_of_sections = 3;
    header.size_of_optional_header = @sizeOf(OptionalHeader) + 6 * @sizeOf(coff.ImageDataDirectory);
    executable_layout.writeFixture(coff.Header, &bytes, coff_offset, header);

    var optional = try executable_layout.read(OptionalHeader, &bytes, optional_offset);
    optional.size_of_headers = rdata_offset;
    optional.number_of_rva_and_sizes = 6;
    executable_layout.writeFixture(OptionalHeader, &bytes, optional_offset, optional);

    executable_layout.writeFixture(
        coff.ImageDataDirectory,
        &bytes,
        directory_offset + 3 * @sizeOf(coff.ImageDataDirectory),
        .{ .virtual_address = pdata_rva, .size = 24 },
    );

    var rdata_header = try executable_layout.read(
        coff.SectionHeader,
        &bytes,
        optional_offset + @sizeOf(OptionalHeader),
    );
    rdata_header.virtual_address = rdata_rva;
    executable_layout.writeFixture(coff.SectionHeader, &bytes, section_table_offset, rdata_header);

    var text_bytes: [0x40]u8 = undefined;
    @memset(&text_bytes, 0xCC);
    const lea_0 = @as(i32, @intCast(rdata_rva + 0x00)) - @as(i32, @intCast(text_rva + 0x00 + 7));
    const lea_1 = @as(i32, @intCast(rdata_rva + 0x10)) - @as(i32, @intCast(text_rva + 0x07 + 7));
    const lea_2 = @as(i32, @intCast(rdata_rva + 0x20)) - @as(i32, @intCast(text_rva + 0x0E + 7));
    const lea_3 = @as(i32, @intCast(rdata_rva + 0x20)) - @as(i32, @intCast(text_rva + 0x20 + 7));
    const lea_4 = @as(i32, @intCast(rdata_rva + 0x30)) - @as(i32, @intCast(text_rva + 0x27 + 7));

    text_bytes[0x00..0x03].* = .{ 0x48, 0x8D, 0x0D };
    std.mem.writeInt(i32, text_bytes[0x03..0x07], lea_0, .little);
    text_bytes[0x07..0x0A].* = .{ 0x48, 0x8D, 0x15 };
    std.mem.writeInt(i32, text_bytes[0x0A..0x0E], lea_1, .little);
    text_bytes[0x0E..0x11].* = .{ 0x4C, 0x8D, 0x05 };
    std.mem.writeInt(i32, text_bytes[0x11..0x15], lea_2, .little);

    text_bytes[0x20..0x23].* = .{ 0x48, 0x8D, 0x0D };
    std.mem.writeInt(i32, text_bytes[0x23..0x27], lea_3, .little);
    text_bytes[0x27..0x2A].* = .{ 0x48, 0x8D, 0x15 };
    std.mem.writeInt(i32, text_bytes[0x2A..0x2E], lea_4, .little);

    var text_header = std.mem.zeroes(coff.SectionHeader);
    text_header.name = ".text\x00\x00\x00".*;
    text_header.virtual_size = text_bytes.len;
    text_header.virtual_address = text_rva;
    text_header.size_of_raw_data = text_bytes.len;
    text_header.pointer_to_raw_data = text_offset;
    text_header.flags.CNT_CODE = true;
    text_header.flags.MEM_EXECUTE = true;
    text_header.flags.MEM_READ = true;
    executable_layout.writeFixture(coff.SectionHeader, &bytes, section_table_offset + @sizeOf(coff.SectionHeader), text_header);
    @memcpy(bytes[text_offset..][0..text_bytes.len], &text_bytes);

    var pdata_bytes = std.mem.zeroes([24]u8);
    std.mem.writeInt(u32, pdata_bytes[0..4], text_rva + 0x00, .little);
    std.mem.writeInt(u32, pdata_bytes[4..8], text_rva + 0x20, .little);
    std.mem.writeInt(u32, pdata_bytes[12..16], text_rva + 0x20, .little);
    std.mem.writeInt(u32, pdata_bytes[16..20], text_rva + 0x40, .little);

    var pdata_header = std.mem.zeroes(coff.SectionHeader);
    pdata_header.name = ".pdata\x00\x00".*;
    pdata_header.virtual_size = pdata_bytes.len;
    pdata_header.virtual_address = pdata_rva;
    pdata_header.size_of_raw_data = pdata_bytes.len;
    pdata_header.pointer_to_raw_data = pdata_offset;
    pdata_header.flags.CNT_INITIALIZED_DATA = true;
    pdata_header.flags.MEM_READ = true;
    executable_layout.writeFixture(coff.SectionHeader, &bytes, section_table_offset + 2 * @sizeOf(coff.SectionHeader), pdata_header);
    @memcpy(bytes[pdata_offset..][0..pdata_bytes.len], &pdata_bytes);

    var buffer: [128]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buffer);
    try extractExecutableStrings(allocator, &bytes, &writer);
    try std.testing.expectEqualStrings("Autumn\nui_only\n", writer.buffered());
}

test "extract_executable_strings: unfiltered mode retains protected paths, XML, and unreferenced short tokens" {
    var arena = std.heap.ArenaAllocator.init(std.testing.allocator);
    defer arena.deinit();
    const allocator = arena.allocator();
    const data = "P2pl7\x00\x00\x00data/init.txt\x00\x00\x00<tag>\x00\x00\x00Yes\x00";
    const section: executable_layout.Section = .{
        .offset = 0,
        .size = data.len,
        .address = 0x1000,
        .literal_alignment = 4,
    };
    var empty_lua: lua_protection.Protected = .{};
    var empty_path: path_protection.Protected = .{};
    var filtered_candidates: Candidates = .{
        .allocator = allocator,
        .executable = data,
        .section = section,
        .lua = &empty_lua,
        .path = &empty_path,
        .refs = &.{},
    };
    try collectData(&filtered_candidates, data, section, &.{});
    var filtered_buf: [64]u8 = undefined;
    var filtered_writer = std.Io.Writer.fixed(&filtered_buf);
    try filtered_candidates.write(&filtered_writer);
    try std.testing.expectEqualStrings("", filtered_writer.buffered());

    var unfiltered_candidates: Candidates = .{
        .allocator = allocator,
        .executable = data,
        .section = section,
        .lua = &empty_lua,
        .path = &empty_path,
        .unfiltered = true,
        .refs = &.{},
    };
    try collectData(&unfiltered_candidates, data, section, &.{});
    var unfiltered_buf: [64]u8 = undefined;
    var unfiltered_writer = std.Io.Writer.fixed(&unfiltered_buf);
    try unfiltered_candidates.write(&unfiltered_writer);
    try std.testing.expectEqualStrings("P2pl7\ndata/init.txt\n<tag>\nYes\n", unfiltered_writer.buffered());
}
