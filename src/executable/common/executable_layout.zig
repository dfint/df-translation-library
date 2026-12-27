//! Shared types and bounds-checked reads for executable formats.

const std = @import("std");
const builtin = @import("builtin");

pub const TRANSLATION_SECTION_NAME = ".dftr";
pub const COPY_CODE_SECTION_NAME = ".dfcp";

/// File and virtual address bounds of an executable section.
pub const Section = struct {
    offset: usize,
    size: usize,
    address: u64 = 0,
    literal_alignment: usize = 1,
};

pub const FormatError = error{ InvalidExecutable, UnsupportedExecutable, MissingStringSection };

/// Copies an integer or fixed-layout header from a bounded little-endian byte range.
pub fn read(comptime T: type, bytes: []const u8, offset: u64) FormatError!T {
    const field = try region(bytes, offset, @sizeOf(T));
    var value = std.mem.bytesToValue(T, field[0..@sizeOf(T)]);
    if (builtin.cpu.arch.endian() != .little) std.mem.byteSwap(T, &value);
    return value;
}

/// Returns a file-backed region if its full extent exists.
pub fn region(bytes: []const u8, offset: u64, size: u64) FormatError![]const u8 {
    if (offset > bytes.len or size > bytes.len - offset) return error.InvalidExecutable;
    return bytes[@intCast(offset)..][0..@intCast(size)];
}

/// Writes an integer or fixed-layout header to a byte buffer in little-endian order.
pub fn write(comptime T: type, bytes: []u8, offset: usize, value: T) void {
    var encoded = value;
    if (builtin.cpu.arch.endian() != .little) std.mem.byteSwap(T, &encoded);
    @memcpy(bytes[offset..][0..@sizeOf(T)], std.mem.asBytes(&encoded));
}

/// Writes a little-endian field to a test fixture.
pub const writeFixture = write;
