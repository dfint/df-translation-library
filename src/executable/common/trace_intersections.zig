const std = @import("std");
const decoder = @import("../x86/x86_decoder.zig");
const tracer = @import("../x86/x86_trace.zig");
const layout = @import("executable_layout.zig");

pub const CodeSectionLookup = *const fn ([]const u8, u64) layout.FormatError!?layout.Section;

pub const options: tracer.Options = .{ .max_paths = 8, .max_instructions_per_path = 48 };

/// Identifies a traced reference site that owns a set of instruction spans.
pub const Owner = struct {
    address: u64,
    text: []const u8,
};

const Span = struct {
    start: u64,
    end: u64,
    owner: Owner,

    /// Orders instruction ranges and puts repeated observations next to each other.
    fn lessThan(_: void, left: Span, right: Span) bool {
        if (left.start != right.start) return left.start < right.start;
        if (left.end != right.end) return left.end < right.end;
        return left.owner.address < right.owner.address;
    }
};

/// Orders an address against the beginning of an instruction range.
fn compareSpanStart(address: u64, span: Span) std.math.Order {
    return std.math.order(address, span.start);
}

const Event = struct {
    address: u64,
    owner: Owner,
    begins: bool,

    /// Orders range boundaries by instruction address.
    fn lessThan(_: void, left: Event, right: Event) bool {
        return left.address < right.address;
    }
};

/// Half-open address interval `[start, end_exclusive)` shared by multiple traced owners.
pub const Intersection = struct {
    start: u64,
    end_exclusive: u64,
    owners: []const Owner,
};

const InstructionOverlap = union(enum) {
    none,
    owner: u64,
    exact_instruction,
};

/// Collects traced instruction address spans across reference sites for overlap detection.
pub const Index = struct {
    spans: std.ArrayList(Span) = .empty,
    max_span_length: u64 = 0,

    /// Releases the collected instruction ranges.
    pub fn deinit(self: *Index, allocator: std.mem.Allocator) void {
        self.spans.deinit(allocator);
    }

    /// Uses the containing executable section as the trace window.
    pub fn collectMapped(
        self: *Index,
        allocator: std.mem.Allocator,
        executable: []const u8,
        source: u64,
        code_section: CodeSectionLookup,
        owner: Owner,
    ) !void {
        const section = (try code_section(executable, source)) orelse return;
        try self.collect(
            allocator,
            executable[section.offset..][0..section.size],
            section.address,
            source,
            owner,
        );
    }

    /// Collects instructions reached on each bounded path from one string reference.
    pub fn collect(
        self: *Index,
        allocator: std.mem.Allocator,
        code: []const u8,
        base: u64,
        source: u64,
        owner: Owner,
    ) !void {
        const result = tracer.trace(
            allocator,
            code,
            base,
            source,
            options,
        ) catch |err| switch (err) {
            error.PathLimitExceeded => return self.collectReachable(
                allocator,
                code,
                base,
                source,
                owner,
            ),
            else => return err,
        };
        defer result.deinit(allocator);
        for (result.paths) |path| {
            for (path.steps) |step| {
                try self.spans.append(allocator, .{
                    .start = step.address,
                    .end = step.address + step.instruction.length,
                    .owner = owner,
                });
            }
        }
    }

    /// Records each reachable instruction once when enumerating separate paths exceeds the trace limit.
    fn collectReachable(
        self: *Index,
        allocator: std.mem.Allocator,
        code: []const u8,
        base: u64,
        source: u64,
        owner: Owner,
    ) !void {
        var pending: std.ArrayList(u64) = .empty;
        defer pending.deinit(allocator);
        var seen: std.AutoHashMapUnmanaged(u64, void) = .empty;
        defer seen.deinit(allocator);
        try pending.append(allocator, source);
        while (pending.pop()) |entry| {
            var address = entry;
            while (address >= base and address - base < code.len) {
                const observation = try seen.getOrPut(allocator, address);
                if (observation.found_existing) break;
                const instruction = decoder.decode(code[@intCast(address - base)..], address) catch break;
                const end = address + instruction.length;
                try self.spans.append(allocator, .{ .start = address, .end = end, .owner = owner });
                switch (instruction.flow) {
                    .next => address = end,
                    .jump => address = instruction.branch_target orelse break,
                    .conditional => {
                        try pending.append(allocator, instruction.branch_target orelse break);
                        address = end;
                    },
                    .call, .ret, .stop => break,
                }
            }
        }
    }

    /// After sorting with intersections, checks whether a proposed edit touches instructions traced for another string.
    pub fn touchesOtherOwner(self: *const Index, start: u64, size: u8, address: u64) bool {
        return self.touchesOtherOwnerExcept(start, size, address, null);
    }

    /// Allows one other traced owner at the exact instruction that replaces its pointer.
    pub fn touchesOtherOwnerExcept(
        self: *const Index,
        start: u64,
        size: u8,
        address: u64,
        overwritten_owner: ?u64,
    ) bool {
        return self.hasOtherOwnerOverlap(start, size, address, if (overwritten_owner) |owner|
            .{ .owner = owner }
        else
            .none);
    }

    /// Rejects any overlapping trace that disagrees about the exact instruction boundaries.
    pub fn touchesOtherOwnerWithDifferentBounds(self: *const Index, start: u64, size: u8, address: u64) bool {
        return self.hasOtherOwnerOverlap(start, size, address, .exact_instruction);
    }

    /// Rejects overlapping instructions with different bounds, including spans from the same owner.
    pub fn touchesDifferentInstruction(self: *const Index, start: u64, size: u8) bool {
        return self.hasOtherOwnerOverlap(start, size, null, .exact_instruction);
    }

    /// Checks trace overlaps using the permitted exact-instruction exception.
    fn hasOtherOwnerOverlap(
        self: *const Index,
        start: u64,
        size: u8,
        address: ?u64,
        exception: InstructionOverlap,
    ) bool {
        const end = start + size;
        // Earlier instructions cannot reach the proposed edit, even at maximum length.
        const earliest = start -| (self.max_span_length -| 1);
        const first = std.sort.lowerBound(Span, self.spans.items, earliest, compareSpanStart);
        for (self.spans.items[first..]) |span| {
            if (span.start >= end) break;
            if (span.end <= start or (address != null and span.owner.address == address.?)) continue;
            if (span.start == start and span.end == end) {
                switch (exception) {
                    .none => {},
                    .owner => |owner| if (span.owner.address == owner) continue,
                    .exact_instruction => continue,
                }
            }
            return true;
        }
        return false;
    }

    /// Sorts and deduplicates spans, updating `max_span_length`.
    fn sortAndDeduplicate(self: *Index) void {
        std.mem.sort(Span, self.spans.items, {}, Span.lessThan);
        var count: usize = 0;
        self.max_span_length = 0;
        for (self.spans.items) |span| {
            if (count != 0 and !Span.lessThan({}, self.spans.items[count - 1], span)) continue;
            self.max_span_length = @max(self.max_span_length, span.end - span.start);
            self.spans.items[count] = span;
            count += 1;
        }
        self.spans.shrinkRetainingCapacity(count);
    }

    /// Sorts spans and inserts every owner address whose trace overlaps a different owner.
    pub fn collectSharedOwners(self: *Index, shared: *std.AutoHashMap(u64, void)) !void {
        self.sortAndDeduplicate();
        var active_end: u64 = 0;
        var active_owner: u64 = 0;
        var active_marked = false;
        for (self.spans.items) |span| {
            if (span.start < active_end) {
                if (span.owner.address != active_owner) {
                    try shared.put(span.owner.address, {});
                    if (!active_marked) {
                        try shared.put(active_owner, {});
                        active_marked = true;
                    }
                }
                if (span.end > active_end) {
                    active_end = span.end;
                    active_owner = span.owner.address;
                    active_marked = shared.contains(active_owner);
                }
            } else {
                active_end = span.end;
                active_owner = span.owner.address;
                active_marked = false;
            }
        }
    }

    /// Sorts and deduplicates ranges before enumerating cross-string overlaps.
    pub fn intersections(self: *Index, allocator: std.mem.Allocator) !Iterator {
        self.sortAndDeduplicate();
        const count = self.spans.items.len;
        const events = try allocator.alloc(Event, try std.math.mul(usize, count, 2));
        for (self.spans.items, 0..) |span, index| {
            events[index * 2] = .{ .address = span.start, .owner = span.owner, .begins = true };
            events[index * 2 + 1] = .{ .address = span.end, .owner = span.owner, .begins = false };
        }
        std.mem.sort(Event, events, {}, Event.lessThan);
        return .{ .events = events, .allocator = allocator, .active = .init(allocator) };
    }
};

const Active = struct { owner: Owner, count: usize = 0 };

/// Sweep-line iterator yielding address intervals shared by more than one owner.
pub const Iterator = struct {
    events: []Event,
    allocator: std.mem.Allocator,
    cursor: usize = 0,
    active: std.AutoHashMap(u64, Active),
    owners: std.ArrayList(Owner) = .empty,

    /// Releases the sweep events and scratch storage.
    pub fn deinit(self: *Iterator) void {
        self.allocator.free(self.events);
        self.active.deinit();
        self.owners.deinit(self.allocator);
    }

    /// Enumerates shared byte intervals, with each owner listed once per interval.
    /// The returned owner slice is valid until the next call.
    pub fn next(self: *Iterator) !?Intersection {
        while (self.cursor < self.events.len) {
            const start = self.events[self.cursor].address;
            while (self.cursor < self.events.len and self.events[self.cursor].address == start) : (self.cursor += 1) {
                const event = self.events[self.cursor];
                if (event.begins) {
                    const item = try self.active.getOrPut(event.owner.address);
                    if (!item.found_existing) item.value_ptr.* = .{ .owner = event.owner };
                    item.value_ptr.count += 1;
                } else {
                    const item = self.active.getPtr(event.owner.address).?;
                    item.count -= 1;
                    if (item.count == 0) _ = self.active.remove(event.owner.address);
                }
            }
            if (self.active.count() < 2 or self.cursor == self.events.len) continue;
            self.owners.clearRetainingCapacity();
            var active = self.active.valueIterator();
            while (active.next()) |item| try self.owners.append(self.allocator, item.owner);
            std.mem.sort(Owner, self.owners.items, {}, ownerLessThan);
            return .{
                .start = start,
                .end_exclusive = self.events[self.cursor].address,
                .owners = self.owners.items,
            };
        }
        return null;
    }
};

/// Orders matching string addresses for stable reports.
fn ownerLessThan(_: void, left: Owner, right: Owner) bool {
    return left.address < right.address;
}

test "trace_intersections: groups partial overlaps and deduplicates repeated paths" {
    const allocator = std.testing.allocator;
    var index: Index = .{};
    defer index.deinit(allocator);
    const first: Owner = .{ .address = 100, .text = "first" };
    const second: Owner = .{ .address = 200, .text = "second" };
    const third: Owner = .{ .address = 300, .text = "third" };
    try index.spans.appendSlice(allocator, &.{
        .{ .start = 10, .end = 15, .owner = first },
        .{ .start = 10, .end = 15, .owner = first },
        .{ .start = 12, .end = 16, .owner = second },
        .{ .start = 13, .end = 15, .owner = third },
        .{ .start = 16, .end = 20, .owner = first },
    });
    var results = try index.intersections(allocator);
    defer results.deinit();
    const pair = (try results.next()).?;
    try std.testing.expectEqual(@as(u64, 12), pair.start);
    try std.testing.expectEqual(@as(u64, 13), pair.end_exclusive);
    try std.testing.expectEqualSlices(Owner, &.{ first, second }, pair.owners);
    const trio = (try results.next()).?;
    try std.testing.expectEqual(@as(u64, 13), trio.start);
    try std.testing.expectEqual(@as(u64, 15), trio.end_exclusive);
    try std.testing.expectEqualSlices(Owner, &.{ first, second, third }, trio.owners);
    try std.testing.expectEqual(@as(?Intersection, null), try results.next());
}

test "trace_intersections: queries instruction ranges beginning before an edit" {
    const allocator = std.testing.allocator;
    var index: Index = .{};
    defer index.deinit(allocator);
    try index.spans.appendSlice(allocator, &.{
        .{ .start = 100, .end = 115, .owner = .{ .address = 1, .text = "First" } },
        .{ .start = 105, .end = 106, .owner = .{ .address = 2, .text = "Second" } },
        .{ .start = 120, .end = 124, .owner = .{ .address = 3, .text = "Third" } },
    });
    var overlaps = try index.intersections(allocator);
    defer overlaps.deinit();
    try std.testing.expect(index.touchesOtherOwner(114, 1, 2));
    try std.testing.expect(!index.touchesOtherOwner(114, 1, 1));
    try std.testing.expect(!index.touchesOtherOwner(115, 5, 2));
    try std.testing.expect(index.touchesOtherOwner(115, 6, 2));
    try std.testing.expect(!index.touchesOtherOwnerWithDifferentBounds(120, 4, 2));
    try std.testing.expect(index.touchesOtherOwnerWithDifferentBounds(121, 3, 2));
    try std.testing.expect(!index.touchesOtherOwnerWithDifferentBounds(121, 3, 3));
    try std.testing.expect(index.touchesDifferentInstruction(121, 3));
    try std.testing.expect(!index.touchesDifferentInstruction(120, 4));
    try std.testing.expect(!index.touchesOtherOwnerExcept(120, 4, 2, 3));
    try std.testing.expect(index.touchesOtherOwnerExcept(121, 3, 2, 3));
    try std.testing.expect(index.touchesOtherOwnerExcept(120, 4, 2, 1));
}

test "trace_intersections: retains shared instructions when path enumeration reaches its limit" {
    const allocator = std.testing.allocator;
    var index: Index = .{};
    defer index.deinit(allocator);
    // Each conditional branch skips one NOP, creating more than eight paths to the RET.
    const branch =
        "t\x01" ++ // je     0x3
        "\x90"; // nop
    const code =
        "\xc3" ++ // ret (target before the reference)
        branch ++ branch ++ branch ++ branch ++
        "\xeb\xf1"; // jmp back to ret
    try index.collect(
        allocator,
        code,
        0x1000,
        0x1001,
        .{ .address = 1, .text = "original" },
    );
    var overlaps = try index.intersections(allocator);
    defer overlaps.deinit();
    try std.testing.expect(index.touchesOtherOwner(0x1000, 1, 2));
}
