const std = @import("std");

const BackupManager = @import("../common/BackupManager.zig");
const utils = @import("../common/utils.zig");
const Dictionary = @import("../dictionary/Dictionary.zig");
const parse_raws = @import("parse_raws.zig");
const translate_language = @import("translate_language.zig");
const translate_lua = @import("translate_lua.zig");
const translate_raw = @import("translate_raw.zig");
const translate_text_set = @import("translate_text_set.zig");

/// Supported external game file formats.
pub const FileType = enum { raw, text_set, lua, language };
const FileTypeDetection = union(enum) { needs_contents, unsupported, known: FileType };

/// Holds the dictionaries and options selected for the supported external file types.
pub const Dictionaries = struct {
    raw: ?*const Dictionary,
    text_set: ?*const Dictionary,
    lua: ?*const Dictionary,
    strip_language_diacritics: bool = false,

    /// Returns the dictionary for a file type, or null when that type was not selected or uses no dictionary.
    fn forType(self: Dictionaries, file_type: FileType) ?*const Dictionary {
        return switch (file_type) {
            .raw => self.raw,
            .text_set => self.text_set,
            .lua => self.lua,
            .language => null,
        };
    }

    /// Reports whether the file type is enabled for the current translation run.
    fn isSelected(self: Dictionaries, file_type: FileType) bool {
        return switch (file_type) {
            .language => self.strip_language_diacritics,
            .raw, .text_set, .lua => self.forType(file_type) != null,
        };
    }
};

/// Returns the type named by the first OBJECT header, if present.
pub fn getObjectType(raw: []const u8) ?[]const u8 {
    var tokenizer = parse_raws.StringTokenizer{ .raw = raw };
    while (tokenizer.next()) |token| {
        if (!token.is_tag) continue;
        switch (parse_raws.getContextFromTag(token.text, null)) {
            .header => |header| if (header) |name| return name,
            else => {},
        }
    }
    return null;
}

/// Selects a translator by the file's OBJECT header, defaulting to RAW translation.
/// The caller owns the returned buffer.
fn translateExternalFile(allocator: std.mem.Allocator, raw: []const u8, dictionary: *const Dictionary) ![]u8 {
    if (getObjectType(raw)) |name| {
        if (std.mem.eql(u8, name, "TEXT_SET")) {
            return translate_text_set.translateTextSet(allocator, raw, dictionary);
        }
    }
    return translate_raw.translateRawFile(allocator, raw, dictionary);
}

/// Selects Lua translation for a .lua path and otherwise uses OBJECT header detection.
fn translateExternalFileByPath(
    allocator: std.mem.Allocator,
    path: []const u8,
    raw: []const u8,
    dictionary: *const Dictionary,
) ![]u8 {
    if (std.ascii.eqlIgnoreCase(std.fs.path.extension(path), ".lua")) {
        return translate_lua.translateLuaFile(allocator, raw, dictionary);
    }
    return translateExternalFile(allocator, raw, dictionary);
}

/// Backs up and translates an eligible file, returning its type on success.
pub fn translateFile(
    io: std.Io,
    allocator: std.mem.Allocator,
    entry: std.Io.Dir.Walker.Entry,
    target: []const u8,
    dictionaries: Dictionaries,
) !?FileType {
    const path_type = getFileType(target, null);
    if (!hasSelectedDictionary(path_type, dictionaries)) return null;

    var backup = try BackupManager.initKeepingExtension(io, allocator, entry.dir, target);
    defer backup.deinit();
    const lock = try backup.lock();
    defer lock.close(io);
    if (entry.kind == .directory) {
        try processRecoveryDirectory(
            io,
            allocator,
            entry,
            target,
            dictionaries,
            &backup,
        );
        return null;
    }
    return try translateRegularFile(
        io,
        allocator,
        entry,
        target,
        path_type,
        dictionaries,
        &backup,
    );
}

/// Checks whether the detected type, or a possible RAW/TEXT_SET/LANGUAGE type, is enabled.
fn hasSelectedDictionary(path_type: FileTypeDetection, dictionaries: Dictionaries) bool {
    return switch (path_type) {
        .known => |file_type| dictionaries.isSelected(file_type),
        .needs_contents => dictionaries.raw != null or
            dictionaries.text_set != null or
            dictionaries.strip_language_diacritics,
        .unsupported => false,
    };
}

/// Handles a `.patch-recovery` directory entry without treating it as a source file.
fn processRecoveryDirectory(
    io: std.Io,
    allocator: std.mem.Allocator,
    entry: std.Io.Dir.Walker.Entry,
    target: []const u8,
    dictionaries: Dictionaries,
    backup: *BackupManager,
) !void {
    // The regular source entry handles this target when both names are present.
    const stat: ?std.Io.File.Stat = entry.dir.statFile(io, target, .{ .follow_symlinks = false }) catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };
    if (stat) |source_stat| {
        if (source_stat.kind == .file) return;
    }
    const original = backup.readBackup() catch |err| switch (err) {
        error.FileNotFound => null,
        else => return err,
    };
    defer if (original) |contents| allocator.free(contents);
    if (original) |contents| {
        switch (getFileType(target, contents)) {
            .known => |file_type| {
                if (!dictionaries.isSelected(file_type)) return;
            },
            .unsupported => {},
            .needs_contents => unreachable,
        }
    }
    try backup.ensureNoRecovery(entry.basename);
}

/// Translates a regular source entry using its backup (or skips backup when no changes are needed).
fn translateRegularFile(
    io: std.Io,
    allocator: std.mem.Allocator,
    entry: std.Io.Dir.Walker.Entry,
    target: []const u8,
    path_type: FileTypeDetection,
    dictionaries: Dictionaries,
    backup: *BackupManager,
) !?FileType {
    _ = path_type;
    const recovery = try std.mem.concat(allocator, u8, &.{ target, ".patch-recovery" });
    defer allocator.free(recovery);

    if (try backup.isBackupCurrent()) {
        const original = try backup.readBackup();
        defer allocator.free(original);
        const file_type = switch (getFileType(target, original)) {
            .known => |file_type| file_type,
            .unsupported => return null,
            .needs_contents => unreachable,
        };
        if (!dictionaries.isSelected(file_type)) return null;
        try backup.ensureNoRecovery(recovery);

        const translated = try translateSource(allocator, file_type, original, dictionaries) orelse return null;
        defer allocator.free(translated);
        const identity = try backup.identify(original);
        try backup.publishTranslation(identity, translated);
        return file_type;
    }

    const current = try entry.dir.readFileAlloc(io, target, allocator, .unlimited);
    defer allocator.free(current);
    const file_type = switch (getFileType(target, current)) {
        .known => |file_type| file_type,
        .unsupported => return null,
        .needs_contents => unreachable,
    };
    if (!dictionaries.isSelected(file_type)) return null;
    try backup.ensureNoRecovery(recovery);

    const translated = try translateSource(allocator, file_type, current, dictionaries) orelse return null;
    defer allocator.free(translated);
    if (std.mem.eql(u8, current, translated)) {
        if (try backup.hasBackup()) {
            try backup.createTranslationBackup();
            const refreshed = try backup.readBackup();
            defer allocator.free(refreshed);
            if (!std.mem.eql(u8, current, refreshed)) {
                return try publishUpdatedSource(
                    allocator,
                    target,
                    refreshed,
                    dictionaries,
                    backup,
                );
            }
        }
        return file_type;
    }

    try backup.createTranslationBackup();
    const original = try backup.readBackup();
    defer allocator.free(original);
    if (std.mem.eql(u8, current, original)) {
        const identity = try backup.identify(original);
        try backup.publishTranslation(identity, translated);
        return file_type;
    }

    return try publishUpdatedSource(
        allocator,
        target,
        original,
        dictionaries,
        backup,
    );
}

/// Re-detects the file type and translates/publishes `original` when the source changed before backup creation.
fn publishUpdatedSource(
    allocator: std.mem.Allocator,
    target: []const u8,
    original: []const u8,
    dictionaries: Dictionaries,
    backup: *BackupManager,
) !?FileType {
    const updated_type = switch (getFileType(target, original)) {
        .known => |updated| updated,
        .unsupported => return null,
        .needs_contents => unreachable,
    };
    const updated_translated = try translateSource(allocator, updated_type, original, dictionaries) orelse return null;
    defer allocator.free(updated_translated);
    const identity = try backup.identify(original);
    try backup.publishTranslation(identity, updated_translated);
    return updated_type;
}

/// Translates source bytes according to `file_type` and selected options.
/// Returns null when the file type is not selected. The caller owns the returned buffer.
fn translateSource(
    allocator: std.mem.Allocator,
    file_type: FileType,
    source: []const u8,
    dictionaries: Dictionaries,
) !?[]u8 {
    return switch (file_type) {
        .lua => try translate_lua.translateLuaFile(
            allocator,
            source,
            dictionaries.lua orelse return null,
        ),
        .text_set => try translate_text_set.translateTextSet(
            allocator,
            source,
            dictionaries.text_set orelse return null,
        ),
        .raw => try translate_raw.translateRawFile(
            allocator,
            source,
            dictionaries.raw orelse return null,
        ),
        .language => if (dictionaries.strip_language_diacritics)
            try translate_language.translateLanguageFile(allocator, source)
        else
            null,
    };
}

/// Detects Lua from the path and RAW/TEXT_SET/LANGUAGE from contents.
/// Returns .needs_contents when a non-Lua path is provided without contents and .unsupported when contents are unrecognized.
fn getFileType(target: []const u8, raw: ?[]const u8) FileTypeDetection {
    if (std.ascii.eqlIgnoreCase(std.fs.path.extension(target), ".lua")) return .{ .known = .lua };
    const contents = raw orelse return .needs_contents;
    const object_type = getObjectType(contents) orelse return .unsupported;
    if (std.mem.eql(u8, object_type, "LANGUAGE")) return .{ .known = .language };
    if (std.mem.eql(u8, object_type, "TEXT_SET")) return .{ .known = .text_set };
    return .{ .known = .raw };
}

test "translate_external_file: identifies LANGUAGE objects" {
    try std.testing.expectEqual(FileType.language, getFileType("language.txt", "[OBJECT:LANGUAGE]\n").known);
}

test "translate_external_file: selects LANGUAGE only when strip_language_diacritics is enabled" {
    const disabled: Dictionaries = .{ .raw = null, .text_set = null, .lua = null, .strip_language_diacritics = false };
    const enabled: Dictionaries = .{ .raw = null, .text_set = null, .lua = null, .strip_language_diacritics = true };
    try std.testing.expect(!hasSelectedDictionary(.needs_contents, disabled));
    try std.testing.expect(hasSelectedDictionary(.needs_contents, enabled));
    try std.testing.expect(!disabled.isSelected(.language));
    try std.testing.expect(enabled.isSelected(.language));
}

test "translate_external_file: distinguishes undetermined and unsupported file types" {
    try std.testing.expectEqual(.needs_contents, getFileType("objects.txt", null));
    try std.testing.expectEqual(.unsupported, getFileType("objects.txt", "unrecognized content"));
}

test "translate_external_file: translates TEXT_SET phrases and preserves tag-only lines" {
    const allocator = std.testing.allocator;
    const entries = [_]Dictionary.Entry{
        .{ .key = .{ .original_string = "text_dwarf" }, .value = "changed title" },
        .{ .key = .{ .original_string = "[NAME]" }, .value = "changed tag" },
        .{ .key = .{ .original_string = "who forged [PRO_POS] own doom" }, .value = "translated [PRO_POS] phrase" },
        .{ .key = .{ .original_string = "empty translation" }, .value = "" },
    };
    var iterator = utils.ArrayIterator(Dictionary.Entry){ .entries = &entries };
    var dictionary = try Dictionary.loadFromIterator(allocator, &iterator);
    defer dictionary.deinit();

    const header = "text_dwarf\r\n\r\n[OBJECT:TEXT_SET]\r\n[TEXT_SET:SLAIN_DWARF]\r\n";
    const raw = header ++ "\r\n[NAME]\r\nwho forged [PRO_POS] own doom\r\nempty translation\r\nuntranslated";
    const expected = header ++ "\r\n[NAME]\r\ntranslated [PRO_POS] phrase\r\nempty translation\r\nuntranslated";
    const output = try translateExternalFile(allocator, raw, &dictionary);
    defer allocator.free(output);
    try std.testing.expectEqualStrings(expected, output);
}

test "translate_external_file: dispatches Lua by path and preserves source outside replacements" {
    const allocator = std.testing.allocator;
    const entries = [_]Dictionary.Entry{
        .{ .key = .{ .original_string = "hello\nworld", .context = "dialog.lines" }, .value = "say \"hi\"\nnow\\!" },
        .{ .key = .{ .original_string = "keep", .context = "dialog.lines" }, .value = "" },
        .{ .key = .{ .original_string = "outside" }, .value = "new text" },
        .{ .key = .{ .original_string = "match" }, .value = "wrong" },
    };
    var iterator = utils.ArrayIterator(Dictionary.Entry){ .entries = &entries };
    var dictionary = try Dictionary.loadFromIterator(allocator, &iterator);
    defer dictionary.deinit();

    const raw = "dialog.lines = {\r\n  \"hello\\nworld\", \"keep\" -- \"hello\\nworld\"\r\n}\r\n" ++
        "if x == \"match\" then print(\"outside\") end";
    const expected = "dialog.lines = {\r\n  \"say \\\"hi\\\"\\nnow\\\\!\", \"keep\" -- \"hello\\nworld\"\r\n}\r\n" ++
        "if x == \"match\" then print(\"new text\") end";
    const output = try translateExternalFileByPath(allocator, "data/dialog.lua", raw, &dictionary);
    defer allocator.free(output);
    try std.testing.expectEqualStrings(expected, output);
}

test "translate_external_file: propagates an unterminated Lua literal after a replacement" {
    const allocator = std.testing.allocator;
    const entries = [_]Dictionary.Entry{.{ .key = .{ .original_string = "hello" }, .value = "translated" }};
    var iterator = utils.ArrayIterator(Dictionary.Entry){ .entries = &entries };
    var dictionary = try Dictionary.loadFromIterator(allocator, &iterator);
    defer dictionary.deinit();

    const raw = "print(\"hello\")\nprint(\"hello -- world)";
    try std.testing.expectError(
        error.UnterminatedLuaLiteral,
        translateExternalFileByPath(allocator, "dialog.lua", raw, &dictionary),
    );
}
