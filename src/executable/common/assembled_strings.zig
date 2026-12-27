//! Finds string candidates in straight-line constant writes to a machine-code buffer.

const std = @import("std");
const Dictionary = @import("../../dictionary/Dictionary.zig");
const x86 = @import("../x86/x86_constants.zig");
const decoder = @import("../x86/x86_decoder.zig");
const encoder = @import("../x86/x86_encoder.zig");

const REGISTER_COUNT = 16;
const VECTOR_COUNT = 32;
const BUFFER_SIZE = 256;
const BACKWARD_ROOM = 32;
const MIN_TEXT_LENGTH = 2;
const Scalar = [8]?u8;
const unknown_scalar: Scalar = @splat(null);

/// Straight-line sequence of constant byte writes forming a string literal on the stack.
pub const Match = struct {
    text: []const u8,
    translation_bytes: usize,
    first_store: u64,
    last_store: u64,
    base_register_slot: u8,
    displacement: i64,
    terminated: bool,
    multiple_text_stores: bool,
};

const Cell = struct {
    byte: u8,
    store: u64,
};

const Buffer = struct {
    start: i64 = 0,
    cells: [BUFFER_SIZE]?Cell = @splat(null),

    /// Moves the tracked window left if all previously observed bytes still fit.
    fn makeRoomBefore(self: *Buffer, offset: i64) bool {
        const required = @as(i128, self.start) - offset;
        if (required <= 0 or required >= BUFFER_SIZE) return false;
        var shift: usize = @intCast(@min(
            required + BACKWARD_ROOM,
            @min(BUFFER_SIZE - 1, @as(i128, self.start) - std.math.minInt(i64)),
        ));
        var keep = BUFFER_SIZE - shift;
        // Keep as much left reserve as possible without losing the rightmost occupied cell.
        var end: usize = BUFFER_SIZE;
        while (end > keep) {
            end -= 1;
            if (self.cells[end] == null) continue;
            keep = end + 1;
            shift = BUFFER_SIZE - keep;
            break;
        }
        if (shift < required) return false;
        const start = self.start - @as(i64, @intCast(shift));
        @memmove(self.cells[shift..], self.cells[0..keep]);
        @memset(self.cells[0..shift], null);
        self.start = start;
        return true;
    }

    /// Returns the start of the populated byte run or the end of the window.
    fn nextText(self: *const Buffer, start: usize) usize {
        var index = start;
        while (index < self.cells.len) : (index += 1) {
            const cell = self.cells[index] orelse continue;
            if (printable(cell.byte)) break;
        }
        return index;
    }
};

const Scan = struct {
    allocator: std.mem.Allocator,
    dictionary: ?*const Dictionary,
    data: []const u8,
    data_address: u64,
    matches: *std.ArrayList(Match),
    backfill_register: ?u8,
    scalar: [REGISTER_COUNT]Scalar = @splat(unknown_scalar),
    vector: [VECTOR_COUNT]?[]const u8 = @splat(null),
    buffers: [REGISTER_COUNT]Buffer = @splat(.{}),
    active: u16 = 0,
    aliases: [REGISTER_COUNT]u16 = @splat(0),
    alias_offsets: [REGISTER_COUNT]i128 = @splat(0),

    /// Reports pending candidates and resets state across a control-flow boundary.
    fn reset(self: *Scan) !void {
        try self.flush(self.active);
        self.scalar = @splat(unknown_scalar);
        self.vector = @splat(null);
        self.aliases = @splat(0);
        self.alias_offsets = @splat(0);
    }

    /// Reports buffers that can no longer be tracked.
    fn flush(self: *Scan, mask: u16) !void {
        var pending = self.active & mask;
        while (pending != 0) {
            const index = @ctz(pending);
            pending &= pending - 1;
            try self.report(&self.buffers[index], index + 1);
        }
        self.active &= ~mask;
    }

    /// Reports maximal printable runs, matching exact keys when a dictionary is supplied.
    fn report(self: *Scan, buffer: *const Buffer, base: u8) !void {
        var cursor: usize = 0;
        var text: [BUFFER_SIZE]u8 = undefined;
        while (true) {
            const start = buffer.nextText(cursor);
            if (start == BUFFER_SIZE) break;
            const initial_store = buffer.cells[start].?.store;
            var first = initial_store;
            var last = initial_store;
            cursor = start;
            while (cursor < BUFFER_SIZE) : (cursor += 1) {
                const cell = buffer.cells[cursor] orelse break;
                if (!printable(cell.byte)) break;
                text[cursor - start] = cell.byte;
                first = @min(first, cell.store);
                last = @max(last, cell.store);
            }
            const length = cursor - start;
            if (self.dictionary != null and length < MIN_TEXT_LENGTH) continue;
            const original = text[0..length];
            const entry = if (self.dictionary) |dictionary|
                dictionary.entries.getEntry(.{ .original_string = original }) orelse continue
            else
                null;
            const terminator = if (cursor < BUFFER_SIZE) buffer.cells[cursor] else null;
            const terminated = if (terminator) |cell| cell.byte == 0 else false;
            try self.matches.append(self.allocator, .{
                .text = if (entry) |item| item.key_ptr.original_string else try self.allocator.dupe(u8, original),
                .translation_bytes = if (entry) |item| item.value_ptr.len else 0,
                .first_store = first,
                .last_store = last,
                .base_register_slot = base,
                .displacement = buffer.start + @as(i64, @intCast(start)),
                .terminated = terminated,
                .multiple_text_stores = first != last,
            });
        }
    }

    /// Records a fixed buffer write, clearing cells whose new contents are unknown.
    fn write(self: *Scan, effects: decoder.Effects, source: []const ?u8, address: u64) !void {
        const base = effects.memory_base;
        if (base == 0) {
            try self.flush(self.active);
            return;
        }
        const width = effects.memory_width;
        const offset = effects.displacement;
        const index = base - 1;
        const bit = @as(u16, 1) << @intCast(index);
        var aliases = self.aliases[index] & self.active & ~bit;
        while (aliases != 0) {
            const alias_index = @ctz(aliases);
            const alias = &self.buffers[alias_index];
            aliases &= aliases - 1;
            const displacement = offset + self.alias_offsets[index] - self.alias_offsets[alias_index];
            writeCells(
                alias,
                displacement,
                width,
                source,
                address,
            );
        }
        const buffer = &self.buffers[index];
        if (source.len != 0 and (self.active & bit == 0 or
            offset + width > buffer.start + BUFFER_SIZE or
            (offset < buffer.start and (self.backfill_register != base or !buffer.makeRoomBefore(offset)))))
        {
            try self.flush(bit);
            buffer.* = .{ .start = offset - BACKWARD_ROOM };
            self.active |= bit;
        }
        if (self.active & bit == 0) return;
        writeCells(
            buffer,
            offset,
            width,
            source,
            address,
        );
    }

    /// Records each overlapping byte using the write's coordinates in this buffer.
    fn writeCells(
        buffer: *Buffer,
        offset: i128,
        width: u16,
        source: []const ?u8,
        address: u64,
    ) void {
        var position = @max(offset, buffer.start);
        const end = @min(offset + width, @as(i128, buffer.start) + BUFFER_SIZE);
        while (position < end) : (position += 1) {
            const cell: usize = @intCast(position - buffer.start);
            const byte: usize = @intCast(position - offset);
            buffer.cells[cell] = if (byte < source.len and source[byte] != null)
                .{ .byte = source[byte].?, .store = address }
            else
                null;
        }
    }

    /// Tracks register copies and simple LEAs derived from another buffer base.
    fn updateAliases(self: *Scan, effects: decoder.Effects) void {
        const base = effects.base_address orelse decoder.BaseAddress{
            .register = if (effects.move_width == 8) effects.source_register else 0,
            .displacement = 0,
        };
        const source = base.register -| 1;
        const related = if (base.register != 0) self.aliases[source] | decoderRegisterMask(source) else 0;
        const origin = self.alias_offsets[source] + base.displacement;
        if (effects.registers_written != 0) {
            for (&self.aliases, &self.alias_offsets, 0..) |*aliases, *offset, index| {
                if (effects.registers_written & decoderRegisterMask(@intCast(index)) != 0) {
                    aliases.* = 0;
                    offset.* = 0;
                } else {
                    aliases.* &= ~effects.registers_written;
                }
            }
        }
        if (base.register == 0 or effects.destination_register == 0) return;
        const destination = effects.destination_register - 1;
        const group = (related & ~effects.registers_written) | decoderRegisterMask(destination);
        self.alias_offsets[destination] = origin;
        var members = group;
        while (members != 0) {
            self.aliases[@ctz(members)] = group;
            members &= members - 1;
        }
    }

    /// Reads a supported RIP-relative scalar load from the same read-only section as vector fragments.
    fn ripScalar(self: Scan, target: ?u64, code: []const u8) ?Scalar {
        const address = target orelse return null;
        const width: usize = if (std.mem.startsWith(u8, code, x86.MOV_EAX_RIP_PREFIX))
            4
        else if (std.mem.startsWith(u8, code, encoder.movzxRipPrefix(.rax, 2)))
            2
        else if (std.mem.startsWith(u8, code, encoder.movzxRipPrefix(.rax, 1)))
            1
        else
            return null;
        if (address < self.data_address or address - self.data_address >= self.data.len) return null;
        const offset: usize = @intCast(address - self.data_address);
        if (width > self.data.len - offset) return null;
        var bytes: Scalar = @splat(0);
        for (self.data[offset..][0..width], bytes[0..width]) |byte, *slot| slot.* = byte;
        return bytes;
    }

    /// Applies decoded scalar and vector effects in instruction order.
    fn step(self: *Scan, instruction: decoder.Instruction, address: u64, code: []const u8) !void {
        const effects = instruction.effects;
        const load = self.ripScalar(instruction.rip_relative_address, code);
        const source = load orelse scalarSource(instruction, &self.scalar);
        const move_width = if (load != null) 4 else effects.move_width;
        const vector = instruction.vector;
        if (effects.writes_memory) {
            if (vector.store_register != 0) {
                var bytes: [16]?u8 = @splat(null);
                const loaded = self.vector[vector.store_register - 1] orelse &.{};
                const count = @min(loaded.len, vector.width);
                for (loaded[0..count], bytes[0..count]) |byte, *cell| cell.* = byte;
                try self.write(effects, bytes[0..count], address);
            } else {
                try self.write(effects, source[0..knownWidth(source, effects.move_width)], address);
            }
        }
        try self.flush(effects.registers_written & self.active);
        self.updateAliases(effects);
        var written = effects.registers_written;
        while (written != 0) {
            self.scalar[@ctz(written)] = unknown_scalar;
            written &= written - 1;
        }
        if (effects.destination_register != 0 and knownWidth(source, move_width) != 0) {
            const register = &self.scalar[effects.destination_register - 1];
            register.* = source;
            if (move_width == 4) @memset(register[4..], 0);
        }
        var vector_written = vector.written;
        while (vector_written != 0) {
            self.vector[@ctz(vector_written)] = null;
            vector_written &= vector_written - 1;
        }
        if (vector.load_register != 0) {
            const target = instruction.rip_relative_address orelse return;
            if (target < self.data_address) return;
            const offset = target - self.data_address;
            if (offset <= self.data.len and vector.width <= self.data.len - offset)
                self.vector[vector.load_register - 1] = self.data[@intCast(offset)..][0..vector.width];
        }
    }
};

/// Converts a zero-based register index into an alias mask bit.
fn decoderRegisterMask(index: u8) u16 {
    return @as(u16, 1) << @intCast(index);
}

/// Checks whether a byte can be part of the printable dictionary run.
fn printable(byte: u8) bool {
    return byte >= ' ' and byte <= '~';
}

/// Returns zero when the transfer has no known bytes.
fn knownWidth(source: Scalar, width: u8) usize {
    for (source[0..width]) |byte| {
        if (byte != null) return width;
    }
    return 0;
}

/// Resolves immediate, zeroing, and register operands to scalar bytes.
fn scalarSource(instruction: decoder.Instruction, registers: *const [REGISTER_COUNT]Scalar) Scalar {
    const effects = instruction.effects;
    var source = unknown_scalar;
    if (effects.immediate_source) {
        if (instruction.immediates[0]) |immediate| {
            var value = immediate.value;
            if (immediate.bit_size == 32 and effects.move_width == 8) {
                const low: u32 = @truncate(value);
                const signed: i32 = @bitCast(low);
                value = @bitCast(@as(i64, signed));
            }
            for (source[0..effects.move_width], 0..) |*byte, index|
                byte.* = @truncate(value >> @intCast(index * 8));
        }
    } else if (effects.zero_source) {
        @memset(source[0..effects.move_width], 0);
    } else if (effects.source_register != 0) {
        const width = @min(effects.source_size, effects.move_width);
        @memcpy(source[0..width], registers[effects.source_register - 1][0..width]);
    }
    return source;
}

/// Appends matches found by a linear sweep, resetting state at control transfers.
/// Supply an arena allocator when scanning without a dictionary to own the reconstructed text.
pub fn scanCode(
    allocator: std.mem.Allocator,
    code: []const u8,
    code_address: u64,
    data: []const u8,
    data_address: u64,
    dictionary: ?*const Dictionary,
    matches: *std.ArrayList(Match),
) !void {
    return scanCodeWithBackfill(
        allocator,
        code,
        code_address,
        data,
        data_address,
        dictionary,
        matches,
        null,
    );
}

/// Preserves early high-offset stores for a caller-verified buffer register.
pub fn scanCodeWithBackfill(
    allocator: std.mem.Allocator,
    code: []const u8,
    code_address: u64,
    data: []const u8,
    data_address: u64,
    dictionary: ?*const Dictionary,
    matches: *std.ArrayList(Match),
    backfill_register: ?u8,
) !void {
    var scan: Scan = .{
        .allocator = allocator,
        .dictionary = dictionary,
        .data = data,
        .data_address = data_address,
        .matches = matches,
        .backfill_register = backfill_register,
    };
    var offset: usize = 0;
    while (offset < code.len) {
        const address = code_address + offset;
        const instruction = decoder.decode(code[offset..], address) catch {
            try scan.reset();
            offset += 1;
            continue;
        };
        offset += instruction.length;
        if (instruction.flow == .next) {
            try scan.step(instruction, address, code[offset - instruction.length .. offset]);
        } else {
            try scan.reset();
        }
    }
    try scan.reset();
}

test "assembled_strings: reconstructs scalar and RIP-relative SIMD buffers" {
    const load_csv_dictionary = @import("../../dictionary/load_csv_dictionary.zig");
    const allocator = std.testing.allocator;
    var dictionary = try load_csv_dictionary.loadFromBytes(
        allocator,
        "Other skills,translation\nYou are terrified.,translation\n",
        .context_free,
    );
    defer dictionary.deinit();
    var matches: std.ArrayList(Match) = .empty;
    defer matches.deinit(allocator);
    // Write the scalar tail before the head. The next candidate starts after a call.
    const scalar =
        "H\xb9Other sk" ++ // movabs rcx,0x6b7320726568744f
        "\xc7@\x08ills" ++ // mov    DWORD PTR [rax+0x8],0x736c6c69
        "H\x89\x08" ++ // mov    QWORD PTR [rax],rcx
        "\xe8\x00\x00\x00\x00"; // call   0x19
    const vector =
        "\x0f\x10\x05\x00\x00\x00\x00" ++ // movups xmm0,XMMWORD PTR [rip+0x0]
        "f\xc7@\x10d." ++ // mov    WORD PTR [rax+0x10],0x2e64
        "\xc6@\x12\x00" ++ // mov    BYTE PTR [rax+0x12],0x0
        "\x0f\x11\x00" ++ // movups XMMWORD PTR [rax],xmm0
        "\xc3"; // ret
    try scanCode(
        allocator,
        scalar ++ vector,
        0,
        "You are terrifie",
        scalar.len + 7,
        &dictionary,
        &matches,
    );
    try std.testing.expectEqual(@as(usize, 2), matches.items.len);
    try std.testing.expectEqualStrings("Other skills", matches.items[0].text);
    try std.testing.expect(!matches.items[0].terminated);
    try std.testing.expectEqualStrings("You are terrified.", matches.items[1].text);
    try std.testing.expect(matches.items[1].terminated);
    try std.testing.expect(matches.items[1].multiple_text_stores);
}

test "assembled_strings: does not join writes across jumps or base changes" {
    const load_csv_dictionary = @import("../../dictionary/load_csv_dictionary.zig");
    const allocator = std.testing.allocator;
    var dictionary = try load_csv_dictionary.loadFromBytes(allocator, "ABC,translation\n", .context_free);
    defer dictionary.deinit();
    var matches: std.ArrayList(Match) = .empty;
    defer matches.deinit(allocator);
    const prefix = "\x66\xc7\x00AB";
    const suffix =
        "f\xc7@\x02C\x00" ++ // mov    WORD PTR [rax+0x2],0x43
        "\xc3"; // ret
    try scanCode(
        allocator,
        prefix ++ "\xeb\x00" ++ suffix,
        0,
        "",
        0,
        &dictionary,
        &matches,
    );
    try scanCode(
        allocator,
        prefix ++ "\x48\x89\xc8" ++ suffix,
        0,
        "",
        0,
        &dictionary,
        &matches,
    );
    const alias_write =
        "\x48\x89\xc1" ++ // mov rcx, rax
        "\xc6\x01X"; // mov byte [rcx], 'X'
    try scanCode(
        allocator,
        prefix ++ alias_write ++ suffix,
        0,
        "",
        0,
        &dictionary,
        &matches,
    );
    try std.testing.expectEqual(@as(usize, 0), matches.items.len);

    const displaced_alias =
        "\x48\x8d\x48\x01" ++ // lea rcx, [rax+1]
        "\xc6\x01X"; // mov byte ptr [rcx], 'X'
    try scanCode(
        allocator,
        prefix ++ displaced_alias ++ suffix,
        0,
        "",
        0,
        &dictionary,
        &matches,
    );
    try std.testing.expectEqual(@as(usize, 0), matches.items.len);

    const disjoint =
        "\x48\x89\xc1" ++ // mov rcx, rax
        "\xc6\x41\x08X"; // mov byte [rcx+8], 'X'
    try scanCode(
        allocator,
        prefix ++ disjoint ++ suffix,
        0,
        "",
        0,
        &dictionary,
        &matches,
    );
    try std.testing.expectEqual(@as(usize, 1), matches.items.len);
    try std.testing.expectEqualStrings("ABC", matches.items[0].text);
}

test "assembled_strings: retains an early tail when the head moves the buffer window left" {
    var buffer: Buffer = .{ .start = 36 };
    buffer.cells[32] = .{ .byte = 's', .store = 0x1000 };
    try std.testing.expect(buffer.makeRoomBefore(0));
    try std.testing.expectEqual(@as(i64, -32), buffer.start);
    try std.testing.expectEqual(@as(u8, 's'), buffer.cells[100].?.byte);
    buffer.cells[255] = .{ .byte = 'x', .store = 0x1010 };
    try std.testing.expect(!buffer.makeRoomBefore(-33));
    try std.testing.expectEqual(@as(u8, 'x'), buffer.cells[255].?.byte);
}

test "assembled_strings: reduces left reserve to keep a long tail" {
    var buffer: Buffer = .{ .start = 239 - BACKWARD_ROOM };
    for (239..255) |offset| {
        buffer.cells[offset - @as(usize, @intCast(buffer.start))] = .{ .byte = 'x', .store = 0x1000 };
    }
    try std.testing.expect(buffer.makeRoomBefore(0));
    try std.testing.expectEqual(@as(i64, -1), buffer.start);
    for (buffer.cells[240..256]) |cell| {
        try std.testing.expectEqual(Cell{ .byte = 'x', .store = 0x1000 }, cell.?);
    }
    try std.testing.expect(!buffer.makeRoomBefore(-2));
    try std.testing.expectEqual(@as(i64, -1), buffer.start);
}
