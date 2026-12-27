const std = @import("std");

/// NUL-terminated string literal slice and its offset within a section buffer.
pub const Literal = struct { offset: usize, text: []const u8 };

data: []const u8,
alignment: usize,
offset: usize = 0,

/// Returns the next complete NUL-terminated literal at the requested alignment.
pub fn next(self: *@This()) ?Literal {
    while (std.mem.indexOfScalarPos(u8, self.data, self.offset, 0)) |end| {
        const start = self.offset;
        self.offset = end + 1;
        if (start % self.alignment == 0)
            return .{ .offset = start, .text = self.data[start..end] };
    }
    return null;
}
