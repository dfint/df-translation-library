const builtin = @import("builtin");
const std = @import("std");

const log_file_name = "df-translation-library.log";
const DlInfo = extern struct {
    file_name: ?[*:0]const u8,
    file_base: ?*anyopaque,
    symbol_name: ?[*:0]const u8,
    symbol_address: ?*anyopaque,
};

extern "dl" fn dladdr(address: *const anyopaque, info: *DlInfo) c_int;
extern "kernel32" fn GetModuleHandleExW(
    flags: std.os.windows.DWORD,
    module_name: std.os.windows.LPCWSTR,
    module: *std.os.windows.HMODULE,
) callconv(.winapi) std.os.windows.BOOL;
extern "kernel32" fn GetModuleFileNameW(
    module: std.os.windows.HMODULE,
    file_name: std.os.windows.LPWSTR,
    size: std.os.windows.DWORD,
) callconv(.winapi) std.os.windows.DWORD;

const ModulePathError = std.mem.Allocator.Error || error{
    ModulePathUnavailable,
    ModulePathTooLong,
};

/// Appends a C ABI error to the log beside the loaded DLL or SO.
pub fn logError(
    io: std.Io,
    allocator: std.mem.Allocator,
    operation: []const u8,
    reason: []const u8,
    detail: ?[]const u8,
) void {
    if (builtin.os.tag != .windows and builtin.os.tag != .linux) return;

    const module_path = getModulePath(allocator) catch |err| {
        std.debug.print("Unable to locate library for error log: {s}\n", .{@errorName(err)});
        return;
    };
    defer allocator.free(module_path);

    appendError(io, allocator, module_path, operation, reason, detail) catch |err| {
        std.debug.print("Unable to write library error log: {s}\n", .{@errorName(err)});
    };
}

/// Resolves the path of the module containing this code.
fn getModulePath(allocator: std.mem.Allocator) ModulePathError![]u8 {
    const return_address = @returnAddress();
    return switch (builtin.os.tag) {
        .windows => getWindowsModulePath(allocator, return_address),
        .linux => getLinuxModulePath(allocator, return_address),
        else => error.ModulePathUnavailable,
    };
}

/// Resolves a Linux shared object's path from an address in its code.
fn getLinuxModulePath(allocator: std.mem.Allocator, address: usize) ModulePathError![]u8 {
    // SAFETY: dladdr initializes the output structure before reporting success.
    var info: DlInfo = undefined;
    if (dladdr(@ptrFromInt(address), &info) == 0) return error.ModulePathUnavailable;
    const file_name = info.file_name orelse return error.ModulePathUnavailable;
    return allocator.dupe(u8, std.mem.span(file_name));
}

/// Resolves a Windows DLL path from an address in its code.
fn getWindowsModulePath(allocator: std.mem.Allocator, address: usize) ModulePathError![]u8 {
    const windows = std.os.windows;

    const from_address: windows.DWORD = 0x0000_0004;
    const unchanged_refcount: windows.DWORD = 0x0000_0002;
    const module_name: windows.LPCWSTR = @ptrFromInt(address);
    // SAFETY: GetModuleHandleExW writes the handle before returning non-FALSE.
    var module: windows.HMODULE = undefined;
    if (GetModuleHandleExW(from_address | unchanged_refcount, module_name, &module) == .FALSE) {
        return error.ModulePathUnavailable;
    }

    var file_name: [32768]u16 = undefined;
    const length = GetModuleFileNameW(module, @ptrCast(&file_name), @intCast(file_name.len));
    if (length == 0) return error.ModulePathUnavailable;
    if (length >= file_name.len) return error.ModulePathTooLong;
    return std.unicode.wtf16LeToWtf8Alloc(allocator, file_name[0..length]);
}

/// Appends an error if `module_path` names a DLL or SO, leaving executables untouched.
fn appendError(
    io: std.Io,
    allocator: std.mem.Allocator,
    module_path: []const u8,
    operation: []const u8,
    reason: []const u8,
    detail: ?[]const u8,
) !void {
    if (!isSharedLibrary(module_path)) return;

    const absolute_module_path = if (std.fs.path.isAbsolute(module_path))
        try allocator.dupe(u8, module_path)
    else
        try std.Io.Dir.cwd().realPathFileAlloc(io, module_path, allocator);
    defer allocator.free(absolute_module_path);

    const module_dir = std.fs.path.dirname(absolute_module_path) orelse return error.InvalidModulePath;
    const log_path = try std.fs.path.join(allocator, &.{ module_dir, log_file_name });
    defer allocator.free(log_path);

    var file = try std.Io.Dir.createFileAbsolute(io, log_path, .{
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

/// Identifies library file names while excluding CLI and test executables.
fn isSharedLibrary(module_path: []const u8) bool {
    const basename = std.fs.path.basename(module_path);
    const extension = std.fs.path.extension(basename);
    return std.ascii.eqlIgnoreCase(extension, ".dll") or
        std.ascii.eqlIgnoreCase(extension, ".so") or
        isVersionedSharedObject(basename);
}

/// Recognizes the numeric version suffix used by versioned shared objects.
fn isVersionedSharedObject(basename: []const u8) bool {
    const marker = std.mem.lastIndexOf(u8, basename, ".so.") orelse return false;
    const version = basename[marker + ".so.".len ..];
    if (version.len == 0 or
        !std.ascii.isDigit(version[0]) or
        !std.ascii.isDigit(version[version.len - 1]))
    {
        return false;
    }

    for (version) |character| {
        if (!std.ascii.isDigit(character) and character != '.') return false;
    }
    return true;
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

test "error_log: appends errors beside DLLs and shared objects only" {
    const io = std.testing.io;
    const allocator = std.testing.allocator;
    var temp = std.testing.tmpDir(.{});
    defer temp.cleanup();

    const directory = try temp.dir.realPathFileAlloc(io, ".", allocator);
    defer allocator.free(directory);

    const so_path = try std.fs.path.join(allocator, &.{ directory, "libtranslation.so" });
    defer allocator.free(so_path);
    try appendError(io, allocator, so_path, "clean", "AccessDenied", null);
    try appendError(io, allocator, so_path, "clean", "FileNotFound", "game");

    const contents = try temp.dir.readFileAlloc(io, log_file_name, allocator, .unlimited);
    defer allocator.free(contents);
    var lines = std.mem.splitScalar(u8, contents, '\n');
    try expectLogEntry(lines.next() orelse return error.MissingLogEntry, "clean: AccessDenied");
    try expectLogEntry(lines.next() orelse return error.MissingLogEntry, "clean: FileNotFound: game");
    try std.testing.expectEqualStrings("", lines.next() orelse return error.MissingLogEntry);
    try std.testing.expect(lines.next() == null);

    const dll_path = try std.fs.path.join(allocator, &.{ directory, "translation.dll" });
    defer allocator.free(dll_path);
    try appendError(io, allocator, dll_path, "clean", "Other", null);
    const updated_contents = try temp.dir.readFileAlloc(io, log_file_name, allocator, .unlimited);
    defer allocator.free(updated_contents);
    lines = std.mem.splitScalar(u8, updated_contents, '\n');
    try expectLogEntry(lines.next() orelse return error.MissingLogEntry, "clean: AccessDenied");
    try expectLogEntry(lines.next() orelse return error.MissingLogEntry, "clean: FileNotFound: game");
    try expectLogEntry(lines.next() orelse return error.MissingLogEntry, "clean: Other");
    try std.testing.expectEqualStrings("", lines.next() orelse return error.MissingLogEntry);
    try std.testing.expect(lines.next() == null);

    const executable_path = try std.fs.path.join(allocator, &.{ directory, "translation.exe" });
    defer allocator.free(executable_path);
    try appendError(io, allocator, executable_path, "clean", "Other", null);
    try std.testing.expect(!isSharedLibrary(executable_path));
    try std.testing.expect(isSharedLibrary("/usr/lib/libtranslation.so.1.2"));
    try std.testing.expect(!isSharedLibrary("/usr/lib/libtranslation.so.debug"));
}
