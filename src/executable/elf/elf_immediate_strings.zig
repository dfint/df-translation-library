//! Recognizes the GCC stack-string construction observed in DF 53.17.

const x86_constants = @import("../x86/x86_constants.zig");
const std = @import("std");

pub const Fragment = struct {
    file_offset: usize,
    string_offset: u8,
    size: u8,
};

pub const Match = struct {
    code_address: u64,
    code_file_offset: usize,
    code_size: usize,
    code_bytes_remaining: usize,
    text: [11]u8,
    fragments: [3]Fragment,
};

// mov ecx, imm32 supplies the middle two bytes. The high bytes are zero.
const before_head = "\x00\x00" ++
    "\x48\x8d\x94\x24\x90\x00\x00\x00\xbe\x4d\x1d\x00\x00" ++
    "\x48\x89\x84\x24\xe0\x01\x00\x00\x31\xc0\x66\x89\x84\x24\xec\x01\x00\x00" ++
    "\x48\x8d\x84\x24\xa0\x00\x00\x00\x48\x89\x44\x24\x08\x48\x89\x84\x24\x90\x00\x00\x00" ++
    x86_constants.MOV_RAX_IMM64_PREFIX;

// movabs supplied the first eight bytes. The stores target rsp+a0, rsp+a8 and rsp+aa.
const before_tail = "\x48\x89\x84\x24\xa0\x00\x00\x00" ++
    "\x48\x8d\x84\x24\xf0\x01\x00\x00\x48\x89\xc7\x66\x89\x8c\x24\xa8\x00\x00\x00" ++
    "\xc7\x84\x24\xe8\x01\x00\x00\x4c\x1d\x00\x00\xc6\x84\x24\xaa\x00\x00\x00";

// The object records length 11 and writes a terminator at rsp+ab.
const suffix = "\x48\xc7\x84\x24\x98\x00\x00\x00\x0b\x00\x00\x00\xc6\x84\x24\xab\x00\x00\x00\x00";

/// Reconstructs a printable string when the full instruction sequence matches.
pub fn matchAt(code: []const u8, address: u64, file_offset: usize) ?Match {
    const middle = x86_constants.MOV_ECX_IMM32_PREFIX.len;
    const head = middle + 2 + before_head.len;
    const tail = head + 8 + before_tail.len;
    const end = tail + 1 + suffix.len;
    if (code.len < end or !std.mem.startsWith(u8, code, x86_constants.MOV_ECX_IMM32_PREFIX)) return null;
    if (!std.mem.eql(u8, code[middle + 2 .. head], before_head) or
        !std.mem.eql(u8, code[head + 8 .. tail], before_tail) or
        !std.mem.eql(u8, code[tail + 1 .. end], suffix)) return null;

    const text = code[head..][0..8].* ++ code[middle..][0..2].* ++ code[tail..][0..1].*;
    for (text) |byte| {
        if (byte < ' ' or byte > '~') return null;
    }
    return .{
        .code_address = address,
        .code_file_offset = file_offset,
        .code_size = end,
        .code_bytes_remaining = code.len,
        .text = text,
        .fragments = .{
            .{ .file_offset = file_offset + head, .string_offset = 0, .size = 8 },
            .{ .file_offset = file_offset + middle, .string_offset = 8, .size = 2 },
            .{ .file_offset = file_offset + tail, .string_offset = 10, .size = 1 },
        },
    };
}
