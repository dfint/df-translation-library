const std = @import("std");

const max_log_path_bytes = std.fs.max_path_bytes;

var log_path_mutex: std.Io.Mutex = .init;
var log_path_buffer: [max_log_path_bytes]u8 = undefined;
var log_path_len: usize = 0;

/// Configures the destination log file path, or disables file logging when `path` is null.
pub fn setLogPath(path: ?[]const u8) !void {
    const value = path orelse {
        clearLogPath();
        return;
    };
    if (value.len == 0) return error.InvalidLogPath;
    if (value.len > log_path_buffer.len) return error.NameTooLong;

    log_path_mutex.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
    defer log_path_mutex.unlock(std.Io.Threaded.global_single_threaded.io());

    @memcpy(log_path_buffer[0..value.len], value);
    log_path_len = value.len;
}

/// Clears the configured log file path and disables file logging.
pub fn clearLogPath() void {
    log_path_mutex.lockUncancelable(std.Io.Threaded.global_single_threaded.io());
    defer log_path_mutex.unlock(std.Io.Threaded.global_single_threaded.io());

    log_path_len = 0;
}

/// Appends an error entry to the configured log file; does nothing if no log path is set.
pub fn logError(
    io: std.Io,
    operation: []const u8,
    reason: []const u8,
    detail: ?[]const u8,
) void {
    var path_copy: [max_log_path_bytes]u8 = undefined;
    const log_path = copyConfiguredPath(&path_copy) orelse return;

    appendError(
        io,
        log_path,
        operation,
        reason,
        detail,
    ) catch |err| {
        std.debug.print("Unable to write error log: {s}\n", .{@errorName(err)});
    };
}

/// Prints a path-scoped error to stderr and appends it to the configured log file.
pub fn logPathError(
    io: std.Io,
    operation: []const u8,
    prefix: []const u8,
    path: ?[]const u8,
    err: anyerror,
) void {
    const reason = @errorName(err);
    var detail_buf: [512]u8 = undefined;
    const detail = if (path) |subpath| blk: {
        std.debug.print("{s}/{s}: {s}\n", .{ prefix, subpath, reason });
        break :blk std.fmt.bufPrint(&detail_buf, "{s}/{s}", .{ prefix, subpath }) catch subpath;
    } else blk: {
        std.debug.print("{s}: {s}\n", .{ prefix, reason });
        break :blk prefix;
    };
    logError(io, operation, reason, detail);
}

/// Copies the configured log path into `buffer` under lock, returning null when unset.
fn copyConfiguredPath(buffer: *[max_log_path_bytes]u8) ?[]const u8 {
    const lock_io = std.Io.Threaded.global_single_threaded.io();
    log_path_mutex.lockUncancelable(lock_io);
    defer log_path_mutex.unlock(lock_io);

    if (log_path_len == 0) return null;
    @memcpy(buffer[0..log_path_len], log_path_buffer[0..log_path_len]);
    return buffer[0..log_path_len];
}

/// Appends a formatted error entry to `log_path`.
fn appendError(
    io: std.Io,
    log_path: []const u8,
    operation: []const u8,
    reason: []const u8,
    detail: ?[]const u8,
) !void {
    var file = if (std.fs.path.isAbsolute(log_path))
        try std.Io.Dir.createFileAbsolute(io, log_path, .{
            .truncate = false,
            .lock = .exclusive,
        })
    else
        try std.Io.Dir.cwd().createFile(io, log_path, .{
            .truncate = false,
            .lock = .exclusive,
        });
    defer file.close(io);

    const stat = try file.stat(io);
    const timestamp = formatIsoUtcTimestamp(std.Io.Clock.now(.real, io).toSeconds());
    var buffer: [256]u8 = undefined;
    var writer = file.writer(io, &buffer);
    writer.pos = stat.size;
    if (detail) |value| {
        try writer.interface.print("{s} | {s}: {s}: {s}\n", .{ &timestamp, operation, reason, value });
    } else {
        try writer.interface.print("{s} | {s}: {s}\n", .{ &timestamp, operation, reason });
    }
    try writer.interface.flush();
}

/// Formats Unix seconds as an ISO 8601 UTC timestamp.
fn formatIsoUtcTimestamp(unix_seconds: i64) [20]u8 {
    const timestamp = std.time.epoch.EpochSeconds{ .secs = @intCast(unix_seconds) };
    const year_day = timestamp.getEpochDay().calculateYearDay();
    const month_day = year_day.calculateMonthDay();
    const day_seconds = timestamp.getDaySeconds();

    var result: [20]u8 = undefined;
    writePaddedDecimal(result[0..4], year_day.year);
    result[4] = '-';
    writePaddedDecimal(result[5..7], month_day.month.numeric());
    result[7] = '-';
    writePaddedDecimal(result[8..10], month_day.day_index + 1);
    result[10] = 'T';
    writePaddedDecimal(result[11..13], day_seconds.getHoursIntoDay());
    result[13] = ':';
    writePaddedDecimal(result[14..16], day_seconds.getMinutesIntoHour());
    result[16] = ':';
    writePaddedDecimal(result[17..19], day_seconds.getSecondsIntoMinute());
    result[19] = 'Z';
    return result;
}

/// Writes an unsigned value as a zero-padded decimal field.
fn writePaddedDecimal(output: []u8, value: anytype) void {
    var remaining: u64 = @intCast(value);
    var index = output.len;
    while (index > 0) : (index -= 1) {
        output[index - 1] = '0' + @as(u8, @intCast(remaining % 10));
        remaining /= 10;
    }
}

/// Verifies a numeric Unix timestamp prefix and the rest of a log entry.
fn expectLogEntry(line: []const u8, expected_message: []const u8) !void {
    const separator = std.mem.indexOf(u8, line, " | ") orelse return error.InvalidLogEntry;
    try std.testing.expectEqual(@as(usize, 20), separator);
    const timestamp = line[0..separator];
    for (timestamp, 0..) |character, index| {
        switch (index) {
            4, 7 => try std.testing.expectEqual(@as(u8, '-'), character),
            10 => try std.testing.expectEqual(@as(u8, 'T'), character),
            13, 16 => try std.testing.expectEqual(@as(u8, ':'), character),
            19 => try std.testing.expectEqual(@as(u8, 'Z'), character),
            else => try std.testing.expect(std.ascii.isDigit(character)),
        }
    }
    try std.testing.expectEqualStrings(expected_message, line[separator + " | ".len ..]);
}

test "error_log: formats Unix timestamps as ISO 8601 UTC" {
    try std.testing.expectEqualStrings("1970-01-01T00:00:00Z", &formatIsoUtcTimestamp(0));
    try std.testing.expectEqualStrings("2021-06-05T20:28:26Z", &formatIsoUtcTimestamp(1622924906));
}

test "error_log: skips logging when log path is unset and appends when configured" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();

    try setLogPath(null);
    logError(io, "clean", "AccessDenied", null);

    const directory = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(directory);
    const log_path = try std.fs.path.join(allocator, &.{ directory, "custom.log" });
    defer allocator.free(log_path);

    try setLogPath(log_path);
    defer clearLogPath();

    logError(io, "clean", "AccessDenied", null);
    logError(io, "clean", "FileNotFound", "game");
    logPathError(
        io,
        "translate_external_files",
        "data/vanilla",
        "creature.txt",
        error.FileNotFound,
    );
    logPathError(
        io,
        "clean",
        "data/init",
        null,
        error.AccessDenied,
    );

    const contents = try temp.dir.readFileAlloc(io, "custom.log", allocator, .unlimited);
    defer allocator.free(contents);
    var lines = std.mem.splitScalar(u8, contents, '\n');
    try expectLogEntry(lines.next() orelse return error.MissingLogEntry, "clean: AccessDenied");
    try expectLogEntry(lines.next() orelse return error.MissingLogEntry, "clean: FileNotFound: game");
    try expectLogEntry(
        lines.next() orelse return error.MissingLogEntry,
        "translate_external_files: FileNotFound: data/vanilla/creature.txt",
    );
    try expectLogEntry(lines.next() orelse return error.MissingLogEntry, "clean: AccessDenied: data/init");
    try std.testing.expectEqualStrings("", lines.next() orelse return error.MissingLogEntry);
    try std.testing.expect(lines.next() == null);

    try std.testing.expectError(error.InvalidLogPath, setLogPath(""));
}
