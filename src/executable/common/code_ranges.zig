//! Shared half-open function address ranges and span-lookup helpers for code protection.

const std = @import("std");
const elf = @import("../elf/elf.zig");
const pe = @import("../pe/pe.zig");

/// Half-open `[begin, end)` virtual address range of a function.
pub const CodeRange = struct {
    begin: u64,
    end: u64,

    /// Orders code ranges by starting address for sorting and merging.
    pub fn lessThan(_: void, left: CodeRange, right: CodeRange) bool {
        return if (left.begin == right.begin) left.end < right.end else left.begin < right.begin;
    }
};

/// Orders addresses for binary search.
fn compareAddress(address: u64, candidate: u64) std.math.Order {
    return std.math.order(address, candidate);
}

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

/// Sorts and merges overlapping or adjacent function ranges.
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
