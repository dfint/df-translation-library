pub const parse_raws = @import("parse_raws.zig");
pub const parse_text_set = @import("parse_text_set.zig");
pub const parse_lua = @import("parse_lua.zig");
pub const translate_lua = @import("translate_lua.zig");
pub const parse_csv = @import("parse_csv.zig");
pub const translate_external_file = @import("translate_external_file.zig");
pub const translate_text_set = @import("translate_text_set.zig");
pub const translate_raw = @import("translate_raw.zig");
pub const Dictionary = @import("Dictionary.zig");
pub const BackupManager = @import("BackupManager.zig");

test "root: imports public modules" {
    _ = parse_raws;
    _ = parse_csv;
    _ = parse_lua;
    _ = translate_lua;
    _ = parse_text_set;
    _ = translate_external_file;
    _ = translate_raw;
    _ = translate_text_set;
    _ = BackupManager;
}

// TODO: replace with exported dll functions
pub export fn add(a: i32, b: i32) i32 {
    return a + b;
}
