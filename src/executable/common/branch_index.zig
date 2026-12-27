//! Indexes direct x86 branches for executable patch validation.

const std = @import("std");
const decoder = @import("../x86/x86_decoder.zig");

/// Collects direct branches from a single executable section.
pub fn scan(
    allocator: std.mem.Allocator,
    branches: *std.ArrayList(DirectBranch),
    code: []const u8,
    address: u64,
) !void {
    var offset: usize = 0;
    while (offset < code.len) {
        const source = address + offset;
        const instruction = decoder.scanAddresses(code[offset..], source) catch {
            offset += 1;
            continue;
        };
        offset += instruction.length;
        if (instruction.branch_target) |target| try branches.append(allocator, .{ .source = source, .target = target });
    }
}

/// Direct jump or call edge `(source -> target)` decoded from executable code.
pub const DirectBranch = struct {
    source: u64,
    target: u64,

    /// Orders direct branches by destination for range and exact lookups.
    fn lessThan(_: void, lhs: DirectBranch, rhs: DirectBranch) bool {
        return lhs.target < rhs.target;
    }

    /// Compares a search destination against an indexed branch.
    fn targetOrder(target: u64, branch: DirectBranch) std.math.Order {
        return std.math.order(target, branch.target);
    }
};

/// Checks for a direct entry after the first byte and before the end of a straight-line region.
pub fn hasInteriorEntry(branches: []const DirectBranch, start: u64, end: u64) bool {
    const first = std.sort.upperBound(DirectBranch, branches, start, DirectBranch.targetOrder);
    return first < branches.len and branches[first].target < end;
}

/// Estimates `[begin, end)` bounds for a function entry when symbol/unwind metadata is absent.
pub fn scanForwardFunctionBounds(
    code: []const u8,
    section_address: u64,
    entry_address: u64,
) struct { begin: u64, end: u64 } {
    const start_offset: usize = @intCast(entry_address - section_address);
    const limit = @min(code.len, start_offset + 4096);
    var cursor = start_offset;
    var max_target = entry_address;
    while (cursor < limit) {
        const insn_addr = section_address + cursor;
        if (insn_addr > max_target and cursor + 1 < limit and code[cursor] == 0 and code[cursor + 1] == 0) break;
        const insn = decoder.decode(code[cursor..limit], insn_addr) catch break;
        cursor += insn.length;
        if (insn.flow == .conditional) {
            if (insn.branch_target) |target| {
                if (target > insn_addr and target < section_address + limit) {
                    max_target = @max(max_target, target);
                }
            }
        } else if (insn.flow == .jump and insn_addr <= max_target) {
            if (insn.branch_target) |target| {
                if (target > insn_addr and target < section_address + limit) {
                    max_target = @max(max_target, target);
                }
            }
        }
        if ((insn.flow == .ret or insn.flow == .stop or insn.flow == .jump) and insn_addr >= max_target) break;
    }
    const end_addr = section_address + cursor;
    return .{ .begin = entry_address, .end = if (end_addr > entry_address) end_addr else entry_address + 1 };
}

test "branch_index: scanForwardFunctionBounds decodes reachable zeros and intra-function jumps" {
    // 0x1000: je +4 (to 0x1006), 0x1002: add [rax],al (00 00), 0x1004: jmp +2 (to 0x1008),
    // 0x1006: nop, 0x1007: ret, 0x1008: nop, 0x1009: ret, 0x100a: 00 00 (padding)
    const code = "\x74\x04\x00\x00\xeb\x02\x90\xc3\x90\xc3\x00\x00";
    const bounds = scanForwardFunctionBounds(code, 0x1000, 0x1000);
    try std.testing.expectEqual(@as(u64, 0x1000), bounds.begin);
    try std.testing.expectEqual(@as(u64, 0x100a), bounds.end);

    // 0x1000: je +2 (to 0x1004), 0x1002: ret, 0x1003: nop, 0x1004: add [rax],al (00 00), 0x1006: ret
    const target_zero_code = "\x74\x02\xc3\x90\x00\x00\xc3";
    const target_zero_bounds = scanForwardFunctionBounds(target_zero_code, 0x1000, 0x1000);
    try std.testing.expectEqual(@as(u64, 0x1000), target_zero_bounds.begin);
    try std.testing.expectEqual(@as(u64, 0x1007), target_zero_bounds.end);

    // 0x1000: je +2 (to 0x1004), 0x1002: ret, 0x1003: nop, 0x1004: jmp +2 (to 0x1008), 0x1006: nop, 0x1007: ret, 0x1008: ret
    const jump_at_target = "\x74\x02\xc3\x90\xeb\x02\x90\xc3\xc3";
    const jump_bounds = scanForwardFunctionBounds(jump_at_target, 0x1000, 0x1000);
    try std.testing.expectEqual(@as(u64, 0x1000), jump_bounds.begin);
    try std.testing.expectEqual(@as(u64, 0x1009), jump_bounds.end);
}

/// Lazily built index of sorted direct branches and instruction start offsets.
pub const BranchIndex = struct {
    branches: ?[]DirectBranch = null,
    text_instruction_starts: ?std.DynamicBitSetUnmanaged = null,
    collect: *const fn (std.mem.Allocator, []const u8, *std.ArrayList(DirectBranch)) anyerror!void,

    /// Releases the lazily constructed branch index.
    pub fn deinit(self: BranchIndex, allocator: std.mem.Allocator) void {
        if (self.branches) |branches| allocator.free(branches);
        if (self.text_instruction_starts) |starts| {
            var owned = starts;
            owned.deinit(allocator);
        }
    }

    /// Decodes the original executable sections once and sorts direct branches.
    fn get(self: *BranchIndex, allocator: std.mem.Allocator, bytes: []const u8) ![]const DirectBranch {
        if (self.branches) |branches| return branches;
        var branches: std.ArrayList(DirectBranch) = .empty;
        defer branches.deinit(allocator);
        try self.collect(allocator, bytes, &branches);
        try self.adopt(allocator, &branches);
        return self.branches.?;
    }

    /// Takes ownership of branches collected by the reference scan.
    pub fn adopt(self: *BranchIndex, allocator: std.mem.Allocator, branches: *std.ArrayList(DirectBranch)) !void {
        std.debug.assert(self.branches == null);
        std.mem.sort(DirectBranch, branches.items, {}, DirectBranch.lessThan);
        self.branches = try branches.toOwnedSlice(allocator);
    }

    /// Marks inline patches with conflicting direct entries.
    pub fn markInlineBranchEntries(
        self: *BranchIndex,
        allocator: std.mem.Allocator,
        bytes: []const u8,
        comptime Candidate: type,
        candidates: []Candidate,
    ) !void {
        if (candidates.len == 0) return;
        const branches = try self.get(allocator, bytes);
        for (candidates) |*candidate| {
            if (@hasDecl(Candidate, "blocksBranch")) {
                if (@hasDecl(Candidate, "branchTargetRange")) {
                    const range = candidate.branchTargetRange();
                    const first = std.sort.lowerBound(DirectBranch, branches, range.start, DirectBranch.targetOrder);
                    for (branches[first..]) |branch| {
                        if (branch.target >= range.end) break;
                        if (candidate.blocksBranch(branch.source, branch.target)) {
                            candidate.blocked = true;
                            break;
                        }
                    }
                } else {
                    for (branches) |branch| {
                        if (candidate.blocksBranch(branch.source, branch.target)) {
                            candidate.blocked = true;
                            break;
                        }
                    }
                }
            } else {
                const entry = if (@hasField(Candidate, "block")) candidate.block else candidate.address;
                const first = std.sort.upperBound(DirectBranch, branches, entry, DirectBranch.targetOrder);
                candidate.blocked = candidate.blocked or
                    (first < branches.len and branches[first].target < candidate.address + candidate.span);
            }
        }
    }

    /// Checks for a direct entry from outside a bounded code region.
    pub fn hasOutsideEntry(
        self: *BranchIndex,
        allocator: std.mem.Allocator,
        bytes: []const u8,
        start: u64,
        end: u64,
    ) !bool {
        const branches = try self.get(allocator, bytes);
        const first = std.sort.upperBound(DirectBranch, branches, start, DirectBranch.targetOrder);
        for (branches[first..]) |branch| {
            if (branch.target >= end) break;
            if (branch.source < start or branch.source >= end) return true;
        }
        return false;
    }

    /// Checks whether a branch enters a traced region from outside or lands mid-instruction.
    pub fn hasExternalBranchEntry(
        self: *BranchIndex,
        allocator: std.mem.Allocator,
        bytes: []const u8,
        region: *const std.AutoHashMap(u64, bool),
    ) !bool {
        const branches = try self.get(allocator, bytes);
        var keys = region.iterator();
        while (keys.next()) |entry| {
            const target = entry.key_ptr.*;
            const first = std.sort.lowerBound(DirectBranch, branches, target, DirectBranch.targetOrder);
            for (branches[first..]) |branch| {
                if (branch.target != target) break;
                if (!entry.value_ptr.* or !region.contains(branch.source)) return true;
            }
        }
        return false;
    }
};

test "branch_index: branch index checks all sources at the same destination" {
    const allocator = std.testing.allocator;
    var edges = [_]DirectBranch{
        .{ .source = 10, .target = 20 },
        .{ .source = 30, .target = 20 },
    };
    var branches: BranchIndex = .{ .branches = &edges, .collect = unusedCollector };
    var region = std.AutoHashMap(u64, bool).init(allocator);
    defer region.deinit();
    try region.put(10, true);
    try region.put(20, true);
    try std.testing.expect(try branches.hasExternalBranchEntry(allocator, "", &region));
    try region.put(30, true);
    try std.testing.expect(!try branches.hasExternalBranchEntry(allocator, "", &region));
    try region.put(20, false);
    try std.testing.expect(try branches.hasExternalBranchEntry(allocator, "", &region));
}

/// Supplies an empty scan for tests with a prepopulated index.
fn unusedCollector(_: std.mem.Allocator, _: []const u8, _: *std.ArrayList(DirectBranch)) !void {}
