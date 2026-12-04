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

pub const BranchIndex = struct {
    branches: ?[]DirectBranch = null,
    collect: *const fn (std.mem.Allocator, []const u8, *std.ArrayList(DirectBranch)) anyerror!void,

    /// Releases the lazily constructed branch index.
    pub fn deinit(self: BranchIndex, allocator: std.mem.Allocator) void {
        if (self.branches) |branches| allocator.free(branches);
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
                for (branches) |branch| {
                    if (candidate.blocksBranch(branch.source, branch.target)) {
                        candidate.blocked = true;
                        break;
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
