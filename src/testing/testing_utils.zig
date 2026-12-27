const std = @import("std");

/// Utility structure factory for test parametrization
pub fn TestDataEntry(comptime X: type, comptime Y: type) type {
    return struct {
        input: X,
        expected: Y,
    };
}

/// Test double that verifies rows written by a streaming producer against expected slices.
pub const MockRowWriter = struct {
    expected: []const []const []const u8 = &.{},
    received: usize = 0,

    /// Compares borrowed values before the producer releases them.
    pub fn writeRow(self: *@This(), fields: []const []const u8) !void {
        try std.testing.expect(self.received < self.expected.len);
        const row = self.expected[self.received];
        try std.testing.expectEqual(row.len, fields.len);
        for (row, fields) |expected, actual| try std.testing.expectEqualStrings(expected, actual);
        self.received += 1;
    }

    /// Verifies that every expected row was delivered.
    pub fn expectComplete(self: @This()) !void {
        try std.testing.expectEqual(self.expected.len, self.received);
    }
};
