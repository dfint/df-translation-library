//! Shared types and bounds-checked reads for executable formats.

const std = @import("std");

pub const Section = struct {
    offset: usize,
    size: usize,
};

pub const FormatError = error{ InvalidExecutable, UnsupportedExecutable, MissingStringSection };

/// Reads a little-endian executable field with bounds checking.
pub fn read(comptime T: type, bytes: []const u8, offset: usize) FormatError!T {
    const field = try region(bytes, offset, @sizeOf(T));
    return std.mem.readInt(T, field[0..@sizeOf(T)], .little);
}

/// Returns a file-backed region if its full extent exists.
pub fn region(bytes: []const u8, offset: u64, size: u64) FormatError![]const u8 {
    if (offset > bytes.len or size > bytes.len - offset) return error.InvalidExecutable;
    return bytes[@intCast(offset)..][0..@intCast(size)];
}
