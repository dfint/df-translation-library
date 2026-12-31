const std = @import("std");
const executable_layout = @import("../common/executable_layout.zig");

pub const DOS_MAGIC = "MZ";
pub const STRING_SECTION_NAME = ".rdata\x00\x00";
const SECTION_NAME_SIZE = @sizeOf(@FieldType(std.coff.SectionHeader, "name"));
pub const TRANSLATION_SECTION_NAME = &(executable_layout.TRANSLATION_SECTION_NAME.* ++
    @as([SECTION_NAME_SIZE - executable_layout.TRANSLATION_SECTION_NAME.len]u8, @splat(0)));
pub const COPY_CODE_SECTION_NAME = &(executable_layout.COPY_CODE_SECTION_NAME.* ++
    @as([SECTION_NAME_SIZE - executable_layout.COPY_CODE_SECTION_NAME.len]u8, @splat(0)));
pub const SECURITY_DIRECTORY_INDEX = 4;
pub const DEBUG_DIRECTORY_INDEX = 6;
pub const IMPORT_DIRECTORY_INDEX = 1;
pub const MAX_IMAGE_SECTIONS = 96;
pub const MIN_SECTION_ALIGNMENT = 4096;
