//! Extracts executable strings with function-derived context identifiers for disambiguation.

const std = @import("std");
const CsvRowWriter = @import("../dictionary/CsvRowWriter.zig");
const branch_index = @import("common/branch_index.zig");
const extract_strings = @import("extract_executable_strings.zig");
const pe = @import("pe/pe.zig");

const DEFAULT_MAX_CONTEXTS: usize = 10;
const MIN_ANCHOR_BYTES: usize = 3;
const MAX_ANCHOR_BYTES: usize = 120;

/// Address range `[begin, end)` of a `.pdata` runtime function.
pub const FuncBounds = struct {
    begin: u64,
    end: u64,
};

const StringSet = std.StringHashMapUnmanaged(void);
const FuncSet = std.AutoHashMapUnmanaged(FuncBounds, void);

const ContextIndex = struct {
    allocator: std.mem.Allocator,
    func_strings: std.AutoHashMapUnmanaged(FuncBounds, StringSet) = .empty,
    string_funcs: std.StringHashMapUnmanaged(FuncSet) = .empty,
    anchor_funcs: std.StringHashMapUnmanaged(FuncSet) = .empty,
    direct_branches: []const branch_index.DirectBranch,
    executable: []const u8,

    /// Records that `func` references `text` and updates both raw and trimmed-anchor frequency maps.
    fn addRelation(self: *ContextIndex, func: FuncBounds, text: []const u8) !void {
        const func_entry = try self.func_strings.getOrPut(self.allocator, func);
        if (!func_entry.found_existing) func_entry.value_ptr.* = .empty;
        try func_entry.value_ptr.put(self.allocator, text, {});

        const str_entry = try self.string_funcs.getOrPut(self.allocator, text);
        if (!str_entry.found_existing) str_entry.value_ptr.* = .empty;
        try str_entry.value_ptr.put(self.allocator, func, {});

        const anchor = formatAnchor(text);
        const anchor_entry = try self.anchor_funcs.getOrPut(self.allocator, anchor);
        if (!anchor_entry.found_existing) anchor_entry.value_ptr.* = .empty;
        try anchor_entry.value_ptr.put(self.allocator, func, {});
    }

    /// Returns the number of distinct functions referencing the formatted `anchor`.
    fn anchorFuncCount(self: *const ContextIndex, anchor: []const u8) usize {
        const set = self.anchor_funcs.get(anchor) orelse return 0;
        return set.count();
    }

    /// Picks the best formatted unique anchor string inside `func`, preferring anchors
    /// of at least `MIN_ANCHOR_BYTES` and falling back to shorter unique anchors if none qualify.
    fn bestAnchorInFunc(
        self: *const ContextIndex,
        func: FuncBounds,
        excluded_text: ?[]const u8,
    ) ?[]const u8 {
        const strings = self.func_strings.get(func) orelse return null;
        var best: ?[]const u8 = null;
        var best_freq: usize = std.math.maxInt(usize);
        var best_short: ?[]const u8 = null;
        var best_short_freq: usize = std.math.maxInt(usize);
        var it = strings.keyIterator();
        while (it.next()) |key_ptr| {
            const candidate = key_ptr.*;
            if (excluded_text) |excl| {
                if (std.mem.eql(u8, candidate, excl)) continue;
            }
            const formatted = formatAnchor(candidate);
            const freq = self.anchorFuncCount(formatted);
            if (freq != 1) continue;
            if (formatted.len >= MIN_ANCHOR_BYTES) {
                if (isBetterAnchor(formatted, freq, best, best_freq)) {
                    best = formatted;
                    best_freq = freq;
                }
            } else if (isBetterAnchor(formatted, freq, best_short, best_short_freq)) {
                best_short = formatted;
                best_short_freq = freq;
            }
        }
        return best orelse best_short;
    }

    /// Picks a stable context label for `func` so all strings in the same function share one label.
    fn contextForFunc(
        self: *const ContextIndex,
        allocator: std.mem.Allocator,
        func: FuncBounds,
        target_text: []const u8,
    ) ![]const u8 {
        const strings = self.func_strings.get(func);
        if (strings != null and strings.?.count() > 1) {
            const anchor = self.bestAnchorInFunc(func, null) orelse return "";
            if (std.mem.startsWith(u8, anchor, "caller: ") or
                std.mem.startsWith(u8, anchor, "literal: "))
            {
                return std.fmt.allocPrint(allocator, "literal: {s}", .{anchor});
            }
            return anchor;
        }

        // Fall back to direct callers when the function contains no other string literals.
        var best_caller_anchor: ?[]const u8 = null;
        var best_caller_freq: usize = std.math.maxInt(usize);
        var cursor = std.sort.lowerBound(
            branch_index.DirectBranch,
            self.direct_branches,
            func.begin,
            compareBranchTarget,
        );
        while (cursor < self.direct_branches.len and self.direct_branches[cursor].target == func.begin) : (cursor += 1) {
            const caller_rva = self.direct_branches[cursor].source;
            const caller_bounds = (pe.runtimeFunctionBounds(self.executable, caller_rva) catch null) orelse continue;
            const caller = FuncBounds{ .begin = caller_bounds.begin, .end = caller_bounds.end };
            if (std.meta.eql(caller, func)) continue;
            const anchor = self.bestAnchorInFunc(caller, target_text) orelse continue;
            const freq = self.anchorFuncCount(anchor);
            if (isBetterAnchor(anchor, freq, best_caller_anchor, best_caller_freq)) {
                best_caller_anchor = anchor;
                best_caller_freq = freq;
            }
        }
        if (best_caller_anchor) |anchor| {
            return std.fmt.allocPrint(allocator, "caller: {s}", .{anchor});
        }
        return "";
    }
};

/// Compares a target RVA against a direct branch destination for binary search.
fn compareBranchTarget(target: u64, branch: branch_index.DirectBranch) std.math.Order {
    return std.math.order(target, branch.target);
}

/// Trims surrounding whitespace and caps an anchor string to `MAX_ANCHOR_BYTES` for context labels.
fn formatAnchor(anchor: []const u8) []const u8 {
    const trimmed = std.mem.trim(u8, anchor, &std.ascii.whitespace);
    const capped = if (trimmed.len > MAX_ANCHOR_BYTES) trimmed[0..MAX_ANCHOR_BYTES] else trimmed;
    return std.mem.trimEnd(u8, capped, &std.ascii.whitespace);
}

/// Returns whether `candidate` with `freq` is a stronger anchor than `current` with `current_freq`.
fn isBetterAnchor(
    candidate: []const u8,
    freq: usize,
    current: ?[]const u8,
    current_freq: usize,
) bool {
    const existing = current orelse return true;
    if (freq != current_freq) return freq < current_freq;
    if (candidate.len != existing.len) return candidate.len < existing.len;
    return std.mem.lessThan(u8, candidate, existing);
}

/// Orders output rows by context (non-empty contexts grouped together, empty contexts last),
/// preserving original executable discovery order within each group.
fn lessThanOutputRow(_: void, lhs: OutputRow, rhs: OutputRow) bool {
    if (lhs.context.len == 0 and rhs.context.len != 0) return false;
    if (lhs.context.len != 0 and rhs.context.len == 0) return true;
    const ctx_order = std.mem.order(u8, lhs.context, rhs.context);
    if (ctx_order != .eq) return ctx_order == .lt;
    return lhs.order < rhs.order;
}

const OutputRow = struct {
    text: []const u8,
    context: []const u8,
    order: usize,
};

/// Extracts strings from an AMD64 PE32+ executable as CSV rows (`original,context`).
/// Strings referenced by `1..max_contexts` distinct `.pdata` functions get one row per context;
/// strings in `2..max_contexts` functions also get a context-free fallback row (`""`).
/// Strings with 0 or more than `max_contexts` functions get a single row with an empty context.
pub fn extractContextStrings(
    allocator: std.mem.Allocator,
    executable: []const u8,
    writer: *std.Io.Writer,
    max_contexts_opt: ?usize,
) !void {
    const max_contexts = max_contexts_opt orelse DEFAULT_MAX_CONTEXTS;
    var arena = std.heap.ArenaAllocator.init(allocator);
    defer arena.deinit();
    const scratch = arena.allocator();

    const scan = try extract_strings.scanExecutableStrings(scratch, executable);
    std.mem.sort(extract_strings.Candidate, scan.candidates.items.items, {}, struct {
        fn lessThan(_: void, left: extract_strings.Candidate, right: extract_strings.Candidate) bool {
            return left.offset < right.offset;
        }
    }.lessThan);

    // Index accepted data-section offsets and unique texts in discovery order.
    var valid_offsets: std.AutoHashMapUnmanaged(usize, []const u8) = .empty;
    errdefer valid_offsets.deinit(scratch);
    var valid_texts: StringSet = .empty;
    errdefer valid_texts.deinit(scratch);
    var ordered_texts: std.ArrayList([]const u8) = .empty;
    errdefer ordered_texts.deinit(scratch);
    for (scan.candidates.items.items) |candidate| {
        if (candidate.offset >= scan.section.offset and
            candidate.offset - scan.section.offset < scan.section.size)
        {
            _ = try valid_offsets.getOrPutValue(scratch, candidate.offset, candidate.text);
        }
        const entry = try valid_texts.getOrPut(scratch, candidate.text);
        if (!entry.found_existing) try ordered_texts.append(scratch, candidate.text);
    }

    var ctx_index: ContextIndex = .{
        .allocator = scratch,
        .direct_branches = scan.direct_branches,
        .executable = executable,
    };

    const data = executable[scan.section.offset..][0..scan.section.size];
    for (scan.refs) |ref| {
        if (ref.technical_table) continue;
        if (ref.target < scan.section.address or ref.target - scan.section.address >= data.len) continue;
        const offset = scan.section.offset + @as(usize, @intCast(ref.target - scan.section.address));
        const canonical_key = valid_offsets.get(offset) orelse continue;
        const bounds = (try pe.runtimeFunctionBounds(executable, ref.source)) orelse continue;
        try ctx_index.addRelation(.{ .begin = bounds.begin, .end = bounds.end }, canonical_key);
    }

    for (scan.candidates.items.items) |candidate| {
        if (candidate.offset >= scan.section.offset and
            candidate.offset - scan.section.offset < scan.section.size) continue;
        const rva = (try pe.codeOffsetToRva(executable, candidate.offset)) orelse continue;
        const bounds = (try pe.runtimeFunctionBounds(executable, rva)) orelse continue;
        try ctx_index.addRelation(.{ .begin = bounds.begin, .end = bounds.end }, candidate.text);
    }

    var rows: std.ArrayList(OutputRow) = .empty;
    errdefer rows.deinit(scratch);
    for (ordered_texts.items, 0..) |text, order| {
        const funcs = ctx_index.string_funcs.get(text);
        const count = if (funcs) |set| set.count() else 0;
        if (count == 0 or count > max_contexts) {
            try rows.append(scratch, .{ .text = text, .context = "", .order = order });
            continue;
        }

        var contexts: std.ArrayList([]const u8) = .empty;
        var func_it = funcs.?.keyIterator();
        while (func_it.next()) |func_ptr| {
            const label = try ctx_index.contextForFunc(scratch, func_ptr.*, text);
            try contexts.append(scratch, label);
        }
        std.mem.sort([]const u8, contexts.items, {}, struct {
            fn lessThan(_: void, lhs: []const u8, rhs: []const u8) bool {
                return std.mem.lessThan(u8, lhs, rhs);
            }
        }.lessThan);

        var prev: ?[]const u8 = null;
        var has_empty = false;
        for (contexts.items) |label| {
            if (prev) |p| {
                if (std.mem.eql(u8, p, label)) continue;
            }
            prev = label;
            if (label.len == 0) has_empty = true;
            try rows.append(scratch, .{ .text = text, .context = label, .order = order });
        }
        if (count >= 2 and !has_empty) {
            try rows.append(scratch, .{ .text = text, .context = "", .order = order });
        }
    }

    std.mem.sort(OutputRow, rows.items, {}, lessThanOutputRow);
    const csv: CsvRowWriter = .{ .output = writer };
    for (rows.items) |row| {
        try csv.writeRow(&.{ row.text, row.context });
    }
}

test "extract_context_strings: disambiguates shared string by function anchor and skips common strings" {
    const encoder = @import("x86/x86_encoder.zig");
    const executable_layout = @import("common/executable_layout.zig");
    const x86 = @import("x86/x86_constants.zig");
    const coff = std.coff;

    // Layout: headers (0..512), .rdata (512..640, RVA 0x2000), .text (640..896, RVA 0x1000), .pdata (896..960, RVA 0x3000).
    var image: [960]u8 = @splat(0);
    @memcpy(image[0..2], "MZ");
    const dos_lfanew_offset = 60;
    executable_layout.writeFixture(u32, &image, dos_lfanew_offset, 64);
    @memcpy(image[64..68], coff.pe_signature);
    const coff_offset = 68;
    executable_layout.writeFixture(coff.Header, &image, coff_offset, .{
        .machine = .AMD64,
        .number_of_sections = 3,
        .time_date_stamp = 0,
        .pointer_to_symbol_table = 0,
        .number_of_symbols = 0,
        .size_of_optional_header = @sizeOf(coff.OptionalHeader.@"PE32+") + 16 * @sizeOf(coff.ImageDataDirectory),
        .flags = .{ .EXECUTABLE_IMAGE = true, .LARGE_ADDRESS_AWARE = true },
    });
    const opt_offset = coff_offset + @sizeOf(coff.Header);
    var opt: coff.OptionalHeader.@"PE32+" = std.mem.zeroes(coff.OptionalHeader.@"PE32+");
    opt.standard.magic = .@"PE32+";
    opt.image_base = 0x140000000;
    opt.section_alignment = 0x1000;
    opt.file_alignment = 0x200;
    opt.size_of_headers = 512;
    opt.number_of_rva_and_sizes = 16;
    executable_layout.writeFixture(coff.OptionalHeader.@"PE32+", &image, opt_offset, opt);
    const dir_offset = opt_offset + @sizeOf(coff.OptionalHeader.@"PE32+");
    executable_layout.writeFixture(coff.ImageDataDirectory, &image, dir_offset + 3 * @sizeOf(coff.ImageDataDirectory), .{
        .virtual_address = 0x3000,
        .size = 36,
    });

    const sec_offset = dir_offset + 16 * @sizeOf(coff.ImageDataDirectory);
    var rdata_sec: coff.SectionHeader = std.mem.zeroes(coff.SectionHeader);
    @memcpy(rdata_sec.name[0..6], ".rdata");
    rdata_sec.virtual_size = 128;
    rdata_sec.virtual_address = 0x2000;
    rdata_sec.size_of_raw_data = 128;
    rdata_sec.pointer_to_raw_data = 512;
    rdata_sec.flags = .{ .CNT_INITIALIZED_DATA = true, .MEM_READ = true };
    executable_layout.writeFixture(coff.SectionHeader, &image, sec_offset, rdata_sec);

    var text_sec: coff.SectionHeader = std.mem.zeroes(coff.SectionHeader);
    @memcpy(text_sec.name[0..5], ".text");
    text_sec.virtual_size = 256;
    text_sec.virtual_address = 0x1000;
    text_sec.size_of_raw_data = 256;
    text_sec.pointer_to_raw_data = 640;
    text_sec.flags = .{ .CNT_CODE = true, .MEM_EXECUTE = true, .MEM_READ = true };
    executable_layout.writeFixture(coff.SectionHeader, &image, sec_offset + @sizeOf(coff.SectionHeader), text_sec);

    var pdata_sec: coff.SectionHeader = std.mem.zeroes(coff.SectionHeader);
    @memcpy(pdata_sec.name[0..6], ".pdata");
    pdata_sec.virtual_size = 64;
    pdata_sec.virtual_address = 0x3000;
    pdata_sec.size_of_raw_data = 64;
    pdata_sec.pointer_to_raw_data = 896;
    pdata_sec.flags = .{ .CNT_INITIALIZED_DATA = true, .MEM_READ = true };
    executable_layout.writeFixture(coff.SectionHeader, &image, sec_offset + 2 * @sizeOf(coff.SectionHeader), pdata_sec);

    // .rdata strings:
    // 0x2000: "Well\0" (5)
    // 0x2005: "  Drink water \0" (15)
    // 0x2014: "Feeling rested\0" (15)
    // 0x2023: "Cancel\0" (7)
    // 0x202a: "Ok\0" (3)
    @memcpy(image[512 .. 512 + 45], "Well\x00  Drink water \x00Feeling rested\x00Cancel\x00Ok\x00");

    // Func 1 (RVA 0x1000..0x1020): refs "Well" (0x2000), "Drink water" (0x2005), "Cancel" (0x2020)
    // Func 2 (RVA 0x1020..0x1040): refs "Well" (0x2000), "Feeling rested" (0x2011), "Cancel" (0x2020)
    // Func 3 (RVA 0x1040..0x1060): refs "Cancel" (0x2020)
    const writeLeaRet = struct {
        fn write(buf: []u8, pos: usize, rva: u64, targets: []const u64) void {
            var cursor = pos;
            var cur_rva = rva;
            for (targets) |t| {
                const prefix = encoder.leaRipPrefix(.rcx);
                @memcpy(buf[cursor..][0..prefix.len], prefix);
                const disp: i32 = @intCast(@as(i64, @intCast(t)) - @as(i64, @intCast(cur_rva + 7)));
                std.mem.writeInt(i32, buf[cursor + prefix.len ..][0..4], disp, .little);
                cursor += 7;
                cur_rva += 7;
            }
            buf[cursor] = x86.RET_NEAR_OPCODE;
        }
    }.write;

    @memset(image[640 .. 640 + 256], 0xcc);
    writeLeaRet(&image, 640, 0x1000, &.{ 0x2000, 0x2005, 0x2023, 0x202a });
    writeLeaRet(&image, 640 + 0x20, 0x1020, &.{ 0x2000, 0x2014, 0x2023, 0x202a });
    writeLeaRet(&image, 640 + 0x40, 0x1040, &.{0x2023});

    // .pdata entries: 3 functions
    executable_layout.writeFixture(u32, &image, 896, 0x1000);
    executable_layout.writeFixture(u32, &image, 900, 0x1020);
    executable_layout.writeFixture(u32, &image, 908, 0x1020);
    executable_layout.writeFixture(u32, &image, 912, 0x1040);
    executable_layout.writeFixture(u32, &image, 920, 0x1040);
    executable_layout.writeFixture(u32, &image, 924, 0x1060);

    var buffer: [512]u8 = undefined;
    var writer = std.Io.Writer.fixed(&buffer);
    // max_contexts = 2: strings in 1..2 funcs share their function's anchor context;
    // strings in 2 funcs ("Well", "Ok") also get a context-free fallback row; "Cancel" (3 funcs) gets only "".
    try extractContextStrings(std.testing.allocator, &image, &writer, 2);
    try std.testing.expectEqualStrings(
        "\"Well\",\"Drink water\"\n" ++
            "\"  Drink water \",\"Drink water\"\n" ++
            "\"Ok\",\"Drink water\"\n" ++
            "\"Well\",\"Feeling rested\"\n" ++
            "\"Feeling rested\",\"Feeling rested\"\n" ++
            "\"Ok\",\"Feeling rested\"\n" ++
            "\"Well\",\"\"\n" ++
            "\"Cancel\",\"\"\n" ++
            "\"Ok\",\"\"\n",
        writer.buffered(),
    );
}
