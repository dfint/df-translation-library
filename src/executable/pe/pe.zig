//! PE32+ section lookup.

const std = @import("std");
const branch_index = @import("../common/branch_index.zig");
const executable_layout = @import("../common/executable_layout.zig");
const x86_constants = @import("../x86/x86_constants.zig");
const decoder = @import("../x86/x86_decoder.zig");
const encoder = @import("../x86/x86_encoder.zig");
const registers = @import("../x86/x86_registers.zig");
const Gpr = registers.Gpr;
const spec = @import("pe_constants.zig");

const coff = std.coff;
const STRING_ALIGNMENT = 4;
const OptionalHeader = coff.OptionalHeader.@"PE32+";

const Image = struct {
    optional: OptionalHeader,
    sections: []const u8,
    directories: []const u8,
};

/// Reads the AMD64 image headers and the file-backed section table.
pub fn readImage(bytes: []const u8) executable_layout.FormatError!Image {
    if (!std.mem.startsWith(u8, bytes, spec.DOS_MAGIC)) return error.InvalidExecutable;
    const pe_offset = try executable_layout.read(u32, bytes, coff.pe_pointer_offset);
    const pe = try executable_layout.region(bytes, pe_offset, bytes.len -| pe_offset);
    if (!std.mem.startsWith(u8, pe, coff.pe_signature)) return error.InvalidExecutable;
    const header = try executable_layout.read(coff.Header, pe, coff.pe_signature.len);
    if (header.machine != .AMD64 or !header.flags.EXECUTABLE_IMAGE or header.flags.DLL)
        return error.UnsupportedExecutable;

    const optional_offset = coff.pe_signature.len + @sizeOf(coff.Header);
    if (header.size_of_optional_header < @sizeOf(OptionalHeader)) return error.UnsupportedExecutable;
    const optional = try executable_layout.read(OptionalHeader, pe, optional_offset);
    if (optional.standard.magic != .@"PE32+") return error.UnsupportedExecutable;

    const table_offset = optional_offset + @as(u64, header.size_of_optional_header);
    const table = try executable_layout.region(pe, table_offset, @as(u64, header.number_of_sections) *
        @sizeOf(coff.SectionHeader));
    if (optional.size_of_headers < @as(u64, pe_offset) + table_offset + table.len or optional.size_of_headers > bytes.len)
        return error.InvalidExecutable;

    return .{
        .optional = optional,
        .sections = table,
        .directories = pe[optional_offset + @sizeOf(OptionalHeader) .. @intCast(table_offset)],
    };
}

/// Finds the initialized, read-only PE string section, excluding file alignment padding.
pub fn stringSection(bytes: []const u8) executable_layout.FormatError!executable_layout.Section {
    const image = try readImage(bytes);
    const table = image.sections;
    var found: ?executable_layout.Section = null;
    for (0..table.len / @sizeOf(coff.SectionHeader)) |index| {
        const entry = try executable_layout.read(coff.SectionHeader, table, @as(u64, index) *
            @sizeOf(coff.SectionHeader));
        if (!std.mem.eql(u8, &entry.name, spec.STRING_SECTION_NAME)) continue;
        if (found != null or !entry.flags.CNT_INITIALIZED_DATA or !entry.flags.MEM_READ or entry.flags.MEM_EXECUTE or entry.flags.MEM_WRITE)
            return error.InvalidExecutable;
        const offset = entry.pointer_to_raw_data;
        if (offset < image.optional.size_of_headers) return error.InvalidExecutable;
        const raw = try executable_layout.region(bytes, offset, entry.size_of_raw_data);
        found = .{ .offset = offset, .size = @min(
            raw.len,
            entry.virtual_size,
        ), .address = entry.virtual_address, .literal_alignment = STRING_ALIGNMENT };
    }
    return found orelse error.MissingStringSection;
}

pub const R8D_LOAD_PREFIX = encoder.movImm32Prefix(.r8);
pub const R8D_LOAD_SIZE = 6;
pub const LENGTH_SETUP_WINDOW = 96;
pub const LENGTH_REGISTERS: u16 = Gpr.maskOf(&.{ .rdx, .r8 });

/// Direct or relocated reference into a PE string section with nearby register-length hints.
pub const CrossReference = struct {
    kind: enum { rip_relative, dir64 },
    source_rva: u32,
    source_file_offset: usize,
    code_bytes_remaining: usize = 0,
    target_rva: u32,
    offset_in_string: u32,
    instruction_length: ?u8 = null,
    preceding_r8d_distance: u8 = 0,
    next_entry_distance: u8 = std.math.maxInt(u8),
};

const ReferenceSearch = struct {
    allocator: std.mem.Allocator,
    image_base: u64,
    string_rva: u32,
    string_size: u32,
    references: std.ArrayList(CrossReference) = .empty,
    branches: ?*std.ArrayList(branch_index.DirectBranch) = null,
    branch_targets: std.AutoHashMapUnmanaged(u32, void) = .empty,

    /// Records a source if its target falls inside the requested byte range.
    fn record(search: *ReferenceSearch, reference: CrossReference) !void {
        if (reference.target_rva < search.string_rva) return;
        const offset = reference.target_rva - search.string_rva;
        if (offset >= search.string_size) return;
        var matched = reference;
        matched.offset_in_string = offset;
        try search.references.append(search.allocator, matched);
    }

    /// Rejects a setup if a direct entry can bypass one of the argument loads.
    fn guardLengthSetup(search: *const ReferenceSearch, ref: *CrossReference) void {
        if (ref.preceding_r8d_distance != 0) {
            const load = ref.source_rva - ref.preceding_r8d_distance;
            for (1..@as(usize, ref.preceding_r8d_distance) + 1) |distance| {
                if (!search.branch_targets.contains(load + @as(u32, @intCast(distance)))) continue;
                ref.preceding_r8d_distance = 0;
                break;
            }
        }
        for (1..LENGTH_SETUP_WINDOW + 1) |distance| {
            const address = std.math.add(u32, ref.source_rva, @intCast(distance)) catch break;
            if (!search.branch_targets.contains(address)) continue;
            ref.next_entry_distance = @intCast(distance);
            break;
        }
    }
};

/// Finds candidate references to a string range in an AMD64 PE image.
/// The range excludes its terminator. RIP-relative hits come from a linear
/// sweep and require control-flow validation before rewriting instructions.
/// DIR64 hits include table entries and describe pointers without classifying them.
/// The caller owns the returned slice.
pub fn findCrossReferences(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    string_rva: u32,
    string_size: u32,
) ![]CrossReference {
    return findCrossReferencesAndBranches(
        allocator,
        bytes,
        string_rva,
        string_size,
        null,
    );
}

/// Collects string references and optionally records direct branches from the same sweep.
pub fn findCrossReferencesAndBranches(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    string_rva: u32,
    string_size: u32,
    branches: ?*std.ArrayList(branch_index.DirectBranch),
) ![]CrossReference {
    const image = try readImage(bytes);
    if (string_size == 0) return allocator.alloc(CrossReference, 0);
    const string_offset = try rvaToOffset(image, string_rva, string_size);
    _ = try executable_layout.region(bytes, string_offset, string_size);
    var search: ReferenceSearch = .{
        .allocator = allocator,
        .image_base = image.optional.image_base,
        .string_rva = string_rva,
        .string_size = string_size,
        .branches = branches,
    };
    defer search.references.deinit(allocator);
    defer search.branch_targets.deinit(allocator);

    const stride = @sizeOf(coff.SectionHeader);
    for (0..image.sections.len / stride) |index| {
        const entry = try executable_layout.read(coff.SectionHeader, image.sections, index * stride);
        if (entry.flags.MEM_EXECUTE and entry.size_of_raw_data != 0)
            try scanInstructions(&search, entry, bytes);
    }
    for (search.references.items) |*ref| {
        if (ref.instruction_length != x86_constants.RIP_LEA_SIZE or !decoder.isRipLea(bytes[ref.source_file_offset..])) continue;
        search.guardLengthSetup(ref);
    }
    try scanRelocations(&search, image, bytes);
    return search.references.toOwnedSlice(allocator);
}

/// Maps an RVA range to its backing bytes without using virtual padding.
fn rvaToOffset(image: Image, rva: u32, size: u32) executable_layout.FormatError!u64 {
    if (rva < image.optional.size_of_headers and size <= image.optional.size_of_headers - rva) return rva;
    const stride = @sizeOf(coff.SectionHeader);
    for (0..image.sections.len / stride) |index| {
        const entry = try executable_layout.read(coff.SectionHeader, image.sections, index * stride);
        if (rva < entry.virtual_address) continue;
        const start = rva - entry.virtual_address;
        const extent = @min(entry.virtual_size, entry.size_of_raw_data);
        if (start < extent and size <= extent - start) return @as(u64, entry.pointer_to_raw_data) + start;
    }
    return error.InvalidExecutable;
}

/// Checks whether any instruction in `window` breaks a preceding `mov r8d, imm32` setup.
fn breaksR8dSetup(window: []const u8, start_address: u64) bool {
    var cursor: usize = 0;
    while (cursor < window.len) {
        const step = decoder.decode(window[cursor..], start_address + cursor) catch return true;
        if (step.flow != .next or step.effects.registers_accessed & LENGTH_REGISTERS != 0) return true;
        cursor += step.length;
    }
    return false;
}

/// Decodes an executable section in file order, advancing a byte after decode errors.
fn scanInstructions(search: *ReferenceSearch, entry: coff.SectionHeader, bytes: []const u8) !void {
    const code = try executable_layout.region(bytes, entry.pointer_to_raw_data, @min(
        entry.virtual_size,
        entry.size_of_raw_data,
    ));
    var offset: usize = 0;
    var preceding_r8d_load: ?usize = null;
    while (offset < code.len) {
        const source = std.math.cast(u32, @as(u64, entry.virtual_address) + offset) orelse
            return error.InvalidExecutable;
        const address = std.math.add(u64, search.image_base, source) catch return error.InvalidExecutable;
        const instruction = decoder.scanAddresses(code[offset..], address) catch {
            offset += 1;
            preceding_r8d_load = null;
            continue;
        };
        defer {
            if (instruction.length == R8D_LOAD_SIZE and std.mem.startsWith(u8, code[offset..], R8D_LOAD_PREFIX)) {
                preceding_r8d_load = offset;
            }
            offset += instruction.length;
        }
        if (instruction.branch_target) |target| {
            if (search.branches) |edges| try edges.append(
                search.allocator,
                .{ .source = source, .target = target -% search.image_base },
            );
            if (target >= search.image_base) {
                if (std.math.cast(u32, target - search.image_base)) |rva|
                    try search.branch_targets.put(search.allocator, rva, {});
            }
        }
        const target = instruction.rip_relative_address orelse continue;
        if (target < search.image_base) continue;
        const target_rva = std.math.cast(u32, target - search.image_base) orelse continue;
        if (target_rva < search.string_rva or target_rva - search.string_rva >= search.string_size) continue;
        const r8d_distance: u8 = if (preceding_r8d_load) |load| blk: {
            const distance = offset - load;
            if (distance > LENGTH_SETUP_WINDOW) break :blk 0;
            const load_end = load + R8D_LOAD_SIZE;
            const window_addr = search.image_base + entry.virtual_address + load_end;
            break :blk if (breaksR8dSetup(code[load_end..offset], window_addr)) 0 else @intCast(distance);
        } else 0;
        try search.record(.{
            .kind = .rip_relative,
            .source_rva = source,
            .source_file_offset = @as(usize, entry.pointer_to_raw_data) + offset,
            .target_rva = target_rva,
            .offset_in_string = 0,
            .code_bytes_remaining = code.len - offset,
            .instruction_length = instruction.length,
            .preceding_r8d_distance = r8d_distance,
        });
    }
}

/// Finds relocated absolute pointers in file-backed PE data or code.
fn scanRelocations(search: *ReferenceSearch, image: Image, bytes: []const u8) !void {
    const base_relocation_index = 5;
    if (image.optional.number_of_rva_and_sizes <= base_relocation_index) return;
    const directory = try executable_layout.read(coff.ImageDataDirectory, image.directories, base_relocation_index *
        @sizeOf(coff.ImageDataDirectory));
    if (directory.size == 0) return;
    const start = try rvaToOffset(image, directory.virtual_address, directory.size);
    const relocations = try executable_layout.region(bytes, start, directory.size);

    const header_size = @sizeOf(coff.BaseRelocationDirectoryEntry);
    const entry_size = @sizeOf(coff.BaseRelocation);
    var cursor: usize = 0;
    while (cursor < relocations.len) {
        const header = try executable_layout.read(coff.BaseRelocationDirectoryEntry, relocations, cursor);
        if (header.block_size < header_size or header.block_size % entry_size != 0)
            return error.InvalidExecutable;
        const block = try executable_layout.region(relocations, cursor, header.block_size);
        cursor += block.len;
        var index: usize = header_size;
        while (index < block.len) {
            const relocation = try executable_layout.read(coff.BaseRelocation, block, index);
            index += entry_size;
            if (relocation.type == .HIGHADJ) {
                _ = try executable_layout.region(block, index, entry_size);
                index += entry_size;
                continue;
            }
            if (relocation.type != .DIR64) continue;
            const source = std.math.add(u32, header.page_rva, relocation.offset) catch return error.InvalidExecutable;
            const offset = try rvaToOffset(image, source, @sizeOf(u64));
            const pointer = try executable_layout.read(u64, bytes, offset);
            if (pointer < search.image_base) continue;
            const target = std.math.cast(u32, pointer - search.image_base) orelse continue;
            try search.record(.{
                .kind = .dir64,
                .source_rva = source,
                .source_file_offset = @intCast(offset),
                .target_rva = target,
                .offset_in_string = 0,
            });
        }
    }
}

test "pe: finds direct and relocated references to the start and interior of a string" {
    const pe_fixture = @import("pe_fixture.zig");
    const allocator = std.testing.allocator;
    var bytes: [640]u8 = undefined;
    try pe_fixture.buildWithReferences(&bytes);
    const refs = try findCrossReferences(allocator, &bytes, 0x2000, 5);
    defer allocator.free(refs);
    const expected = [_]CrossReference{
        .{
            .kind = .rip_relative,
            .source_rva = 0x1000,
            .source_file_offset = 544,
            .code_bytes_remaining = 21,
            .target_rva = 0x2000,
            .offset_in_string = 0,
            .instruction_length = 7,
        },
        .{
            .kind = .rip_relative,
            .source_rva = 0x1007,
            .source_file_offset = 551,
            .code_bytes_remaining = 14,
            .target_rva = 0x2003,
            .offset_in_string = 3,
            .instruction_length = 7,
        },
        .{
            .kind = .dir64,
            .source_rva = 0x2010,
            .source_file_offset = 528,
            .target_rva = 0x2002,
            .offset_in_string = 2,
        },
    };
    try std.testing.expectEqualSlices(CrossReference, &expected, refs);
}

test "pe: rejects a malformed base relocation block" {
    const pe_fixture = @import("pe_fixture.zig");
    var bytes: [640]u8 = undefined;
    try pe_fixture.buildWithReferences(&bytes);
    executable_layout.writeFixture(u32, &bytes, 580, 4);
    try std.testing.expectError(error.InvalidExecutable, findCrossReferences(std.testing.allocator, &bytes, 0x2000, 5));
}

/// Returns the file-backed executable bytes starting at an RVA.
pub fn codeAt(bytes: []const u8, rva: u64) executable_layout.FormatError!?[]const u8 {
    const section = (try codeSectionAt(bytes, rva)) orelse return null;
    const offset: usize = @intCast(rva - section.address);
    return bytes[section.offset + offset ..][0 .. section.size - offset];
}

/// Maps an instruction address to the full file-backed executable section that contains it.
pub fn codeSectionAt(bytes: []const u8, rva: u64) executable_layout.FormatError!?executable_layout.Section {
    const image = try readImage(bytes);
    const stride = @sizeOf(coff.SectionHeader);
    for (0..image.sections.len / stride) |index| {
        const entry = try executable_layout.read(coff.SectionHeader, image.sections, index * stride);
        const size = @min(entry.virtual_size, entry.size_of_raw_data);
        if (!entry.flags.MEM_EXECUTE or rva < entry.virtual_address or rva - entry.virtual_address >= size) continue;
        const code = try executable_layout.region(bytes, entry.pointer_to_raw_data, size);
        return .{ .offset = entry.pointer_to_raw_data, .size = code.len, .address = entry.virtual_address };
    }
    return null;
}

/// Maps a file offset inside an executable section to its RVA.
pub fn codeOffsetToRva(bytes: []const u8, file_offset: usize) executable_layout.FormatError!?u64 {
    const image = try readImage(bytes);
    const stride = @sizeOf(coff.SectionHeader);
    for (0..image.sections.len / stride) |index| {
        const entry = try executable_layout.read(coff.SectionHeader, image.sections, index * stride);
        const size = @min(entry.virtual_size, entry.size_of_raw_data);
        if (!entry.flags.MEM_EXECUTE or file_offset < entry.pointer_to_raw_data or file_offset - entry.pointer_to_raw_data >= size) continue;
        return entry.virtual_address + (file_offset - entry.pointer_to_raw_data);
    }
    return null;
}

// MSVC wrappers that compute the byte count from RDX before passing it in R8.
pub const C_STRING_LENGTH_LOOP =
    "\x49\xc7\xc0\xff\xff\xff\xff" ++ // mov r8, 0xffffffffffffffff
    "\x66" ++ x86_constants.NOP_8_BYTES ++ // nop WORD PTR [rax+rax*1+0x0]
    "\x49\xff\xc0" ++ // inc r8
    "\x42\x80\x3c\x02\x00" ++ // cmp BYTE PTR [rdx+r8*1], 0x0
    "\x75\xf6" ++ // jne rel8 -0xa
    x86_constants.JMP_REL32_PREFIX; // jmp rel32
const C_STRING_CONSTRUCTOR =
    "\x40\x53" ++ // rex push rbx
    "\x48\x83\xec\x20" ++ // sub rsp, 0x20
    "\x33\xc0" ++ // xor eax, eax
    x86_constants.XORPS_XMM0_XMM0 ++ // xorps xmm0, xmm0
    "\x0f\x11\x01" ++ // movups XMMWORD PTR [rcx], xmm0
    "\x48\x89\x41\x10" ++ // mov QWORD PTR [rcx+0x10], rax
    "\x48\x8b\xd9" ++ // mov rbx, rcx
    "\x48\x89\x41\x18" ++ // mov QWORD PTR [rcx+0x18], rax
    "\x49\xc7\xc0\xff\xff\xff\xff" ++ // mov r8, 0xffffffffffffffff
    "\x49\xff\xc0" ++ // inc r8
    "\x42\x38\x04\x02" ++ // cmp BYTE PTR [rdx+r8*1], al
    "\x75\xf7" ++ // jne rel8 -0x9
    x86_constants.CALL_REL32_PREFIX; // call rel32
const C_STRING_CONSTRUCTOR_RETURN =
    "\x48\x8b\xc3" ++ // mov rax, rbx
    "\x48\x83\xc4\x20" ++ // add rsp, 0x20
    "\x5b" ++ // pop rbx
    "\xc3"; // ret
// MSVC stream insertion saves the pointer in R15 and measures its length in R14.
const C_STRING_STREAM_PREFIX =
    "\x48\x89\x5c\x24\x10" ++ // mov QWORD PTR [rsp+0x10], rbx
    "\x48\x89\x4c\x24\x08" ++ // mov QWORD PTR [rsp+0x8], rcx
    "\x56" ++ // push rsi
    "\x57" ++ // push rdi
    "\x41\x54" ++ // push r12
    "\x41\x56" ++ // push r14
    "\x41\x57" ++ // push r15
    "\x48\x83\xec\x30" ++ // sub rsp, 0x30
    "\x4c\x8b\xfa" ++ // mov r15, rdx
    "\x48\x8b\xf1" ++ // mov rsi, rcx
    "\x33\xdb" ++ // xor ebx, ebx
    "\x89\x5c\x24\x70" ++ // mov DWORD PTR [rsp+0x70], ebx
    "\x49\xc7\xc6\xff\xff\xff\xff" ++ // mov r14, 0xffffffffffffffff
    "\x0f\x1f\x80\x00\x00\x00\x00" ++ // nop DWORD PTR [rax+0x0]
    "\x49\xff\xc6" ++ // inc r14
    "\x42\x38\x1c\x32" ++ // cmp BYTE PTR [rdx+r14*1], bl
    "\x75\xf7"; // jne rel8 -0x9
// R8 and RDX receive that length and pointer before the stream-buffer write.
const C_STRING_STREAM_WRITE =
    "\x48\x8b\x06" ++ // mov rax, QWORD PTR [rsi]
    "\x48\x63\x48\x04" ++ // movsxd rcx, DWORD PTR [rax+0x4]
    "\x4d\x8b\xc6" ++ // mov r8, r14
    "\x49\x8b\xd7" ++ // mov rdx, r15
    "\x48\x8b\x4c\x31\x48" ++ // mov rcx, QWORD PTR [rcx+rsi*1+0x48]
    "\xff\x15"; // call QWORD PTR [rip + disp32] (operand follows)

// A nullable string is copied into a heap-allocated, initially empty MSVC string object.
const HEAP_C_STRING_SETUP =
    "\x48\x89\x5c\x24\x18" ++ // mov QWORD PTR [rsp+0x18], rbx
    "\x56" ++ // push rsi
    "\x48\x83\xec\x20" ++ // sub rsp, 0x20
    "\x48\x8b\xf1" ++ // mov rsi, rcx
    "\x48\x89\x7c\x24\x30" ++ // mov QWORD PTR [rsp+0x30], rdi
    "\xb9\x20\x00\x00\x00" ++ // mov ecx, 0x20
    "\x48\x8b\xda"; // mov rbx, rdx
const HEAP_C_STRING_SCAN =
    x86_constants.XORPS_XMM0_XMM0 ++ // xorps xmm0, xmm0
    "\x48\x89\x44\x24\x38" ++ // mov QWORD PTR [rsp+0x38], rax
    "\x48\x8b\xf8" ++ // mov rdi, rax
    "\x49\xc7\xc0\xff\xff\xff\xff" ++ // mov r8, 0xffffffffffffffff
    x86_constants.MOVUPS_AT_RAX_XMM0 ++ // movups XMMWORD PTR [rax], xmm0
    "\x48\xc7\x40\x10\x00\x00\x00\x00" ++ // mov QWORD PTR [rax+0x10], 0x0
    "\x48\xc7\x40\x18\x0f\x00\x00\x00" ++ // mov QWORD PTR [rax+0x18], 0xf
    "\xc6\x00\x00" ++ // mov BYTE PTR [rax], 0x0
    "\x49\xff\xc0" ++ // inc r8
    "\x42\x80\x3c\x03\x00" ++ // cmp BYTE PTR [rbx+r8*1], 0x0
    "\x75\xf6" ++ // jne rel8 -0xa
    "\x48\x8b\xd3" ++ // mov rdx, rbx
    "\x48\x8b\xcf"; // mov rcx, rdi
const HEAP_C_STRING_ALLOCATOR =
    "\x40\x53" ++ // rex push rbx
    "\x48\x83\xec\x20" ++ // sub rsp, 0x20
    "\x48\x8b\xd9" ++ // mov rbx, rcx
    "\xeb\x0f" ++ // jmp rel8 +0xf
    "\x48\x8b\xcb" ++ // mov rcx, rbx
    x86_constants.CALL_REL32_PREFIX; // call rel32
const DIRECT_CALL_SIZE = 5;
const HEAP_NULL_JUMP_OFFSET = x86_constants.TEST_RDX_RDX.len;
const HEAP_SETUP_OFFSET = HEAP_NULL_JUMP_OFFSET + x86_constants.JE_REL32_PREFIX.len + @sizeOf(i32);
const HEAP_ALLOCATE_OFFSET = HEAP_SETUP_OFFSET + HEAP_C_STRING_SETUP.len;
const HEAP_SCAN_OFFSET = HEAP_ALLOCATE_OFFSET + DIRECT_CALL_SIZE;
const HEAP_ASSIGN_OFFSET = HEAP_SCAN_OFFSET + HEAP_C_STRING_SCAN.len;

// Win64 operator+(const char*, const std::string&) measures the prefix in RBX.
const C_STRING_CONCAT_SCAN =
    "\x40\x53" ++ // rex push rbx
    "\x55" ++ // push rbp
    "\x56" ++ // push rsi
    "\x41\x56" ++ // push r14
    "\x41\x57" ++ // push r15
    "\x48\x83\xec\x30" ++ // sub rsp, 0x30
    "\x48\x8b\xf2" ++ // mov rsi, rdx
    "\x4d\x8b\xf0" ++ // mov r14, r8
    "\x33\xd2" ++ // xor edx, edx
    "\x4c\x8b\xf9" ++ // mov r15, rcx
    "\x48\xc7\xc3\xff\xff\xff\xff" ++ // mov rbx, 0xffffffffffffffff
    x86_constants.NOP_2_BYTES ++ // xchg ax, ax
    "\x48\xff\xc3" ++ // inc rbx
    "\x38\x14\x1e" ++ // cmp BYTE PTR [rsi+rbx*1], dl
    "\x75\xf8" ++ // jne rel8 -0x8
    "\x49\x8b\x68\x10" ++ // mov rbp, QWORD PTR [r8+0x10]
    "\x48\xb9\xff\xff\xff\xff\xff\xff\xff\x7f" ++ // movabs rcx, 0x7fffffffffffffff
    "\x48\x8b\xc1" ++ // mov rax, rcx
    "\x48\x2b\xc5" ++ // sub rax, rbp
    "\x48\x3b\xc3" ++ // cmp rax, rbx
    "\x0f\x82"; // jb rel32
// Selects the source string storage and reserves prefix length plus source length.
const C_STRING_CONCAT_ALLOCATE =
    "\x49\x83\x78\x18\x0f" ++ // cmp QWORD PTR [r8+0x18], 0xf
    "\x48\x89\x7c\x24\x60" ++ // mov QWORD PTR [rsp+0x60], rdi
    "\x4c\x89\x64\x24\x68" ++ // mov QWORD PTR [rsp+0x68], r12
    "\x4c\x89\x6c\x24\x70" ++ // mov QWORD PTR [rsp+0x70], r13
    "\x76\x03" ++ // jbe rel8 +0x3
    "\x4d\x8b\x30" ++ // mov r14, QWORD PTR [r8]
    x86_constants.XORPS_XMM0_XMM0 ++ // xorps xmm0, xmm0
    "\x4c\x8d\x2c\x2b" ++ // lea r13, [rbx+rbp*1]
    "\x41\x0f\x11\x07" ++ // movups XMMWORD PTR [r15], xmm0
    "\xbf\x0f\x00\x00\x00" ++ // mov edi, 0xf
    "\x49\x89\x57\x10" ++ // mov QWORD PTR [r15+0x10], rdx
    "\x49\x89\x57\x18" ++ // mov QWORD PTR [r15+0x18], rdx
    "\x4d\x8b\xe7" ++ // mov r12, r15
    "\x4c\x3b\xef" ++ // cmp r13, rdi
    "\x76\x2c" ++ // jbe rel8 +0x2c
    "\x49\x8b\xfd" ++ // mov rdi, r13
    "\x48\x83\xcf\x0f" ++ // or rdi, 0xf
    "\x48\x3b\xf9" ++ // cmp rdi, rcx
    "\x76\x05" ++ // jbe rel8 +0x5
    "\x48\x8b\xf9" ++ // mov rdi, rcx
    "\xeb\x0c" ++ // jmp rel8 +0xc
    "\xb8\x16\x00\x00\x00" ++ // mov eax, 0x16
    "\x48\x3b\xf8" ++ // cmp rdi, rax
    "\x48\x0f\x42\xf8" ++ // cmovb rdi, rax
    encoder.leaBase(.rcx, .rdi, @as(i8, 1)); // lea rcx, [rdi+0x1]
const C_STRING_CONCAT_PREFIX_COPY =
    "\x4c\x8b\xe0" ++ // mov r12, rax
    "\x49\x89\x07" ++ // mov QWORD PTR [r15], rax
    "\x4c\x8b\xc3" ++ // mov r8, rbx
    "\x4d\x89\x6f\x10" ++ // mov QWORD PTR [r15+0x10], r13
    "\x48\x8b\xd6" ++ // mov rdx, rsi
    "\x49\x89\x7f\x18" ++ // mov QWORD PTR [r15+0x18], rdi
    "\x49\x8b\xcc"; // mov rcx, r12
const C_STRING_CONCAT_SUFFIX_COPY =
    "\x49\x8d\x0c\x1c" ++ // lea rcx, [r12+rbx*1]
    "\x4c\x8b\xc5" ++ // mov r8, rbp
    "\x49\x8b\xd6"; // mov rdx, r14
const C_STRING_CONCAT_ALLOCATOR =
    "\x48\x83\xec\x28" ++ // sub rsp, 0x28
    "\x48\x85\xc9" ++ // test rcx, rcx
    "\x75\x07" ++ // jne rel8 +0x7
    "\x33\xc0" ++ // xor eax, eax
    "\x48\x83\xc4\x28" ++ // add rsp, 0x28
    "\xc3" ++ // ret
    "\x48\x81\xf9\x00\x10\x00\x00" ++ // cmp rcx, 0x1000
    "\x72\x31"; // jb rel8 +0x31
const C_STRING_CONCAT_RETURN =
    "\x48\x8b\x7c\x24\x60" ++ // mov rdi, QWORD PTR [rsp+0x60]
    "\x49\x8b\xc7" ++ // mov rax, r15
    "\x43\xc6\x04\x2c\x00" ++ // mov BYTE PTR [r12+r13*1], 0x0
    "\x4c\x8b\x6c\x24\x70" ++ // mov r13, QWORD PTR [rsp+0x70]
    "\x4c\x8b\x64\x24\x68" ++ // mov r12, QWORD PTR [rsp+0x68]
    "\x48\x83\xc4\x30" ++ // add rsp, 0x30
    "\x41\x5f" ++ // pop r15
    "\x41\x5e" ++ // pop r14
    "\x5e" ++ // pop rsi
    "\x5d" ++ // pop rbp
    "\x5b" ++ // pop rbx
    "\xc3"; // ret
const CONCAT_CAPACITY_OFFSET = C_STRING_CONCAT_SCAN.len + @sizeOf(i32);
const CONCAT_ALLOCATE_OFFSET = CONCAT_CAPACITY_OFFSET + C_STRING_CONCAT_ALLOCATE.len;
const CONCAT_PREFIX_OFFSET = CONCAT_ALLOCATE_OFFSET + DIRECT_CALL_SIZE;
const CONCAT_FIRST_COPY_OFFSET = CONCAT_PREFIX_OFFSET + C_STRING_CONCAT_PREFIX_COPY.len;
const CONCAT_SUFFIX_OFFSET = CONCAT_FIRST_COPY_OFFSET + DIRECT_CALL_SIZE;
const CONCAT_SECOND_COPY_OFFSET = CONCAT_SUFFIX_OFFSET + C_STRING_CONCAT_SUFFIX_COPY.len;
const CONCAT_RETURN_OFFSET = CONCAT_SECOND_COPY_OFFSET + DIRECT_CALL_SIZE;
const CONCAT_END = CONCAT_RETURN_OFFSET + C_STRING_CONCAT_RETURN.len;

// MSVC std::string::find(size_t, size_t, const char* ptr, size_t count) reads ptr via R9.
pub const STRING_FIND_PREFIX =
    "\x48\x89\x5c\x24\x08" ++ // mov QWORD PTR [rsp+0x8], rbx
    "\x48\x89\x6c\x24\x10" ++ // mov QWORD PTR [rsp+0x10], rbp
    "\x48\x89\x74\x24\x18" ++ // mov QWORD PTR [rsp+0x18], rsi
    "\x57\x41\x56\x41\x57" ++ // push rdi; push r14; push r15
    "\x48\x83\xec\x20" ++ // sub rsp, 0x20
    "\x48\x8b\x7c\x24\x60" ++ // mov rdi, QWORD PTR [rsp+0x60]
    "\x49\x8b\xf1" ++ // mov rsi, r9
    "\x4c\x8b\xf9" ++ // mov r15, rcx
    "\x48\x3b\xfa" ++ // cmp rdi, rdx
    "\x77\x77" ++ // ja rel8
    "\x48\x8b\xc2" ++ // mov rax, rdx
    "\x48\x2b\xc7" ++ // sub rax, rdi
    "\x4c\x3b\xc0" ++ // cmp r8, rax
    "\x77\x6c" ++ // ja rel8
    "\x48\x85\xff" ++ // test rdi, rdi
    "\x75\x05" ++ // jne +5
    "\x49\x8b\xc0" ++ // mov rax, r8
    "\xeb\x69" ++ // jmp rel8
    "\x45\x0f\xbe\x31"; // movsx r14d, BYTE PTR [r9]

// MSVC assignment compares R8 with capacity and stores it as the new byte count.
pub const STRING_ASSIGN_PREFIX =
    "\x48\x89\x5c\x24\x10" ++ // mov QWORD PTR [rsp+0x10], rbx
    "\x48\x89\x6c\x24\x18" ++ // mov QWORD PTR [rsp+0x18], rbp
    "\x56" ++ // push rsi
    "\x57" ++ // push rdi
    "\x41\x57" ++ // push r15
    "\x48\x83\xec\x20" ++ // sub rsp, 0x20
    "\x48\x8b\x69\x18" ++ // mov rbp, QWORD PTR [rcx+0x18]
    "\x49\x8b\xf0" ++ // mov rsi, r8
    "\x4c\x8b\xfa" ++ // mov r15, rdx
    "\x48\x8b\xd9" ++ // mov rbx, rcx
    "\x4c\x3b\xc5" ++ // cmp r8, rbp
    "\x77\x21" ++ // ja rel8 +0x21
    "\x48\x8b\xf9" ++ // mov rdi, rcx
    "\x48\x83\xfd\x0f" ++ // cmp rbp, 0xf
    "\x76\x03" ++ // jbe rel8 +0x3
    "\x48\x8b\x39" ++ // mov rdi, QWORD PTR [rcx]
    "\x48\x89\x71\x10"; // mov QWORD PTR [rcx+0x10], rsi

// Saves the R8 pointer, counts bytes through NUL, then passes RDX and R8 to append.
const R8_C_STRING_APPEND_WRAPPER_PREFIX =
    "\x48\x89\x5c\x24\x08" ++ // mov QWORD PTR [rsp+0x8], rbx
    "\x57" ++ // push rdi
    "\x48\x83\xec\x30" ++ // sub rsp, 0x30
    "\x49\x8b\xc0" ++ // mov rax, r8
    "\x4c\x8b\xca" ++ // mov r9, rdx
    "\x49\xc7\xc0\xff\xff\xff\xff" ++ // mov r8, 0xffffffffffffffff
    "\x48\x8b\xd9" ++ // mov rbx, rcx
    "\x33\xff" ++ // xor edi, edi
    x86_constants.NOP_4_BYTES ++ // nop DWORD PTR [rax+0x0]
    "\x49\xff\xc0" ++ // inc r8
    "\x42\x38\x3c\x00" ++ // cmp BYTE PTR [rax+r8*1], dil
    "\x75\xf7" ++ // jne rel8 -0x9
    encoder.movRmToReg(.rdx, .rax) ++ // mov rdx, rax
    "\x49\x8b\xc9" ++ // mov rcx, r9
    x86_constants.CALL_REL32_PREFIX; // call rel32

pub const STRING_APPEND_PREFIX =
    "\x48\x89\x5c\x24\x18" ++ // mov QWORD PTR [rsp+0x18], rbx
    "\x55" ++ // push rbp
    "\x56" ++ // push rsi
    "\x57" ++ // push rdi
    "\x41\x55" ++ // push r13
    "\x41\x56" ++ // push r14
    "\x48\x83\xec\x20" ++ // sub rsp, 0x20
    "\x48\x8b\x69\x18" ++ // mov rbp, QWORD PTR [rcx+0x18]
    "\x49\x8b\xf0" ++ // mov rsi, r8
    "\x4c\x8b\x71\x10" ++ // mov r14, QWORD PTR [rcx+0x10]
    "\x48\x8b\xc5" ++ // mov rax, rbp
    "\x49\x2b\xc6" ++ // sub rax, r14
    "\x4c\x8b\xea" ++ // mov r13, rdx
    "\x48\x8b\xf9" ++ // mov rdi, rcx
    "\x4c\x3b\xc0" ++ // cmp r8, rax
    "\x77\x29" ++ // ja rel8 +0x29
    "\x4b\x8d\x04\x06" ++ // lea rax, [r14+r8*1]
    "\x48\x89\x41\x10"; // mov QWORD PTR [rcx+0x10], rax

/// Verifies the R8 wrapper's call to the explicit-length MSVC append routine.
fn isR8CStringAppendWrapper(bytes: []const u8, address: u64, body: []const u8) !bool {
    if (!std.mem.startsWith(u8, body, R8_C_STRING_APPEND_WRAPPER_PREFIX)) return false;
    const call_offset = R8_C_STRING_APPEND_WRAPPER_PREFIX.len - 1;
    const target = directCallTarget(body, address, call_offset) orelse return false;
    const append = (try codeAt(bytes, target)) orelse return false;
    return std.mem.startsWith(u8, append, STRING_APPEND_PREFIX);
}

const R8_C_STRING_CONSTRUCTOR_WRAPPER_PREFIX =
    "\x40\x53" ++ // rex push rbx
    "\x48\x83\xec\x20" ++ // sub rsp, 0x20
    "\x8b\x02" ++ // mov eax, DWORD PTR [rdx]
    "\x48\x8b\xd9" ++ // mov rbx, rcx
    "\x89\x01" ++ // mov DWORD PTR [rcx], eax
    x86_constants.XORPS_XMM0_XMM0 ++ // xorps xmm0, xmm0
    "\x48\x83\xc1\x08" ++ // add rcx, 0x8
    "\x4d\x8b\xc8" ++ // mov r9, r8
    "\x33\xc0" ++ // xor eax, eax
    "\x49\xc7\xc0\xff\xff\xff\xff" ++ // mov r8, 0xffffffffffffffff
    "\x0f\x11\x01" ++ // movups XMMWORD PTR [rcx], xmm0
    "\x48\x89\x41\x10" ++ // mov QWORD PTR [rcx+0x10], rax
    "\x48\x89\x41\x18" ++ // mov QWORD PTR [rcx+0x18], rax
    x86_constants.NOP_5_BYTES ++ // nop DWORD PTR [rax+rax*1+0x0]
    "\x49\xff\xc0" ++ // inc r8
    "\x43\x38\x04\x01" ++ // cmp BYTE PTR [r9+r8*1], al
    "\x75\xf7" ++ // jne rel8 -0x9
    "\x49\x8b\xd1"; // mov rdx, r9
const R8_C_STRING_CONSTRUCTOR_WRAPPER_RETURN =
    "\x48\x8b\xc3" ++ // mov rax, rbx
    "\x48\x83\xc4\x20" ++ // add rsp, 0x20
    "\x5b" ++ // pop rbx
    "\xc3"; // ret

// Both paths copy the measured byte count and terminate the destination at that count.
const LENGTH_CONSTRUCTOR_INLINE_SETUP =
    "\x48\x89\x6c\x24\x10" ++ // mov QWORD PTR [rsp+0x10], rbp
    "\x48\x89\x74\x24\x18" ++ // mov QWORD PTR [rsp+0x18], rsi
    "\x48\x89\x7c\x24\x20" ++ // mov QWORD PTR [rsp+0x20], rdi
    "\x41\x56" ++ // push r14
    "\x48\x83\xec\x20" ++ // sub rsp, 0x20
    "\x48\xbd\xff\xff\xff\xff\xff\xff\xff\x7f" ++ // movabs rbp, 0x7fffffffffffffff
    "\x49\x8b\xf8" ++ // mov rdi, r8
    "\x4c\x8b\xf2" ++ // mov r14, rdx
    "\x48\x8b\xf1" ++ // mov rsi, rcx
    "\x4c\x3b\xc5" ++ // cmp r8, rbp
    "\x0f\x87\x81\x00\x00\x00" ++ // ja rel32 +0x81
    "\x49\x83\xf8\x0f" ++ // cmp r8, 0xf
    "\x77\x17" ++ // ja rel8 +0x17
    "\x4c\x89\x41\x10" ++ // mov QWORD PTR [rcx+0x10], r8
    "\x48\xc7\x41\x18\x0f\x00\x00\x00"; // mov QWORD PTR [rcx+0x18], 0xf
const LENGTH_CONSTRUCTOR_HEAP_SETUP =
    "\xc6\x04\x37\x00" ++ // mov BYTE PTR [rdi+rsi*1], 0x0
    "\xeb\x4e" ++ // jmp rel8 +0x4e
    "\x48\x8b\xc7" ++ // mov rax, rdi
    "\x48\x89\x5c\x24\x30" ++ // mov QWORD PTR [rsp+0x30], rbx
    "\x48\x83\xc8\x0f" ++ // or rax, 0xf
    "\x48\x3b\xc5" ++ // cmp rax, rbp
    "\x77\x0f" ++ // ja rel8 +0xf
    "\xb9\x16\x00\x00\x00" ++ // mov ecx, 0x16
    "\x48\x8b\xe8" ++ // mov rbp, rax
    "\x48\x3b\xc1" ++ // cmp rax, rcx
    "\x48\x0f\x42\xe9" ++ // cmovb rbp, rcx
    encoder.leaBase(.rcx, .rbp, @as(i8, 1)); // lea rcx, [rbp+0x1]
const LENGTH_CONSTRUCTOR_HEAP_COPY_SETUP =
    "\x4c\x8b\xc7" ++ // mov r8, rdi
    "\x48\x89\x06" ++ // mov QWORD PTR [rsi], rax
    "\x49\x8b\xd6" ++ // mov rdx, r14
    "\x48\x89\x7e\x10" ++ // mov QWORD PTR [rsi+0x10], rdi
    encoder.movRmToReg(.rcx, .rax) ++ // mov rcx, rax
    "\x48\x89\x6e\x18" ++ // mov QWORD PTR [rsi+0x18], rbp
    "\x48\x8b\xd8"; // mov rbx, rax
const LENGTH_CONSTRUCTOR_RETURN =
    "\xc6\x04\x3b\x00" ++ // mov BYTE PTR [rbx+rdi*1], 0x0
    "\x48\x8b\x5c\x24\x30" ++ // mov rbx, QWORD PTR [rsp+0x30]
    "\x48\x8b\x6c\x24\x38" ++ // mov rbp, QWORD PTR [rsp+0x38]
    "\x48\x8b\x74\x24\x40" ++ // mov rsi, QWORD PTR [rsp+0x40]
    "\x48\x8b\x7c\x24\x48" ++ // mov rdi, QWORD PTR [rsp+0x48]
    "\x48\x83\xc4\x20" ++ // add rsp, 0x20
    "\x41\x5e" ++ // pop r14
    "\xc3"; // ret
const LENGTH_CONSTRUCTOR_ALLOCATOR_PREFIX =
    "\x48\x83\xec\x28" ++ // sub rsp, 0x28
    "\x48\x85\xc9" ++ // test rcx, rcx
    "\x75\x07" ++ // jne rel8 +0x7
    "\x33\xc0" ++ // xor eax, eax
    "\x48\x83\xc4\x28" ++ // add rsp, 0x28
    "\xc3" ++ // ret
    "\x48\x81\xf9\x00\x10\x00\x00"; // cmp rcx, 0x1000

/// Confirms the NUL scan, capacity calculation and memcpy on both constructor paths.
fn isR8CStringConstructorWrapper(bytes: []const u8, address: u64, body: []const u8) !bool {
    const wrapper_call = R8_C_STRING_CONSTRUCTOR_WRAPPER_PREFIX.len;
    const wrapper_return = wrapper_call + DIRECT_CALL_SIZE;
    if (body.len < wrapper_return + R8_C_STRING_CONSTRUCTOR_WRAPPER_RETURN.len or !std.mem.startsWith(u8, body, R8_C_STRING_CONSTRUCTOR_WRAPPER_PREFIX) or !std.mem.startsWith(u8, body[wrapper_return..], R8_C_STRING_CONSTRUCTOR_WRAPPER_RETURN)) return false;
    const target = directCallTarget(body, address, wrapper_call) orelse return false;
    return isLengthConstructor(bytes, target);
}

/// Checks the allocator used for heap-backed MSVC strings.
pub fn isHeapStringAllocator(bytes: []const u8, address: u64) !bool {
    return std.mem.startsWith(u8, (try codeAt(bytes, address)) orelse
        return false, LENGTH_CONSTRUCTOR_ALLOCATOR_PREFIX);
}

/// Locates the verified constructor by its instructions in the executable's code section.
pub fn findLengthConstructor(bytes: []const u8, text: executable_layout.Section) !?u64 {
    const code = bytes[text.offset..][0..text.size];
    var cursor: usize = 0;
    while (std.mem.indexOfPos(u8, code, cursor, LENGTH_CONSTRUCTOR_INLINE_SETUP)) |offset| {
        const address = text.address + offset;
        const entry = try functionStart(bytes, address);
        if (entry != null and entry.? == address and try isLengthConstructor(bytes, address)) return address;
        cursor = offset + 1;
    }
    return null;
}

/// Checks both storage paths of the explicit-length MSVC string constructor.
fn isLengthConstructor(bytes: []const u8, target: u64) !bool {
    const constructor = (try codeAt(bytes, target)) orelse return false;
    const inline_call = LENGTH_CONSTRUCTOR_INLINE_SETUP.len;
    const heap_setup = inline_call + DIRECT_CALL_SIZE;
    const allocation_call = heap_setup + LENGTH_CONSTRUCTOR_HEAP_SETUP.len;
    const copy_setup = allocation_call + DIRECT_CALL_SIZE;
    const heap_call = copy_setup + LENGTH_CONSTRUCTOR_HEAP_COPY_SETUP.len;
    const return_offset = heap_call + DIRECT_CALL_SIZE;
    if (constructor.len < return_offset + LENGTH_CONSTRUCTOR_RETURN.len or !std.mem.startsWith(u8, constructor, LENGTH_CONSTRUCTOR_INLINE_SETUP) or !std.mem.startsWith(u8, constructor[heap_setup..], LENGTH_CONSTRUCTOR_HEAP_SETUP) or !std.mem.startsWith(u8, constructor[copy_setup..], LENGTH_CONSTRUCTOR_HEAP_COPY_SETUP) or !std.mem.startsWith(u8, constructor[return_offset..], LENGTH_CONSTRUCTOR_RETURN)) return false;
    if (!try callsWithPrefix(
        bytes,
        target,
        constructor,
        allocation_call,
        LENGTH_CONSTRUCTOR_ALLOCATOR_PREFIX,
    ))
        return false;
    const first = directCallTarget(constructor, target, inline_call) orelse return false;
    const second = directCallTarget(constructor, target, heap_call) orelse return false;
    return first == second and try isMemcpyThunk(bytes, first);
}

// The interface wrapper passes the address of the saved R8 argument to the label builder.
const R8_UI_LABEL_WRAPPER_SETUP =
    "\x48\x89\x5c\x24\x08" ++ // mov QWORD PTR [rsp+0x8], rbx
    "\x4c\x89\x44\x24\x18" ++ // mov QWORD PTR [rsp+0x18], r8
    "\x48\x89\x54\x24\x10" ++ // mov QWORD PTR [rsp+0x10], rdx
    "\x56" ++ // push rsi
    "\x57" ++ // push rdi
    "\x41\x56" ++ // push r14
    "\x48\x83\xec\x40" ++ // sub rsp, 0x40
    "\x4c\x8b\xf2" ++ // mov r14, rdx
    "\x48\x8b\xf1" ++ // mov rsi, rcx
    "\x33\xdb" ++ // xor ebx, ebx
    "\x89\x5c\x24\x20" ++ // mov DWORD PTR [rsp+0x20], ebx
    encoder.leaBase(.rdx, .rsp, @as(i8, 0x70)) ++ // lea rdx, [rsp+0x70]
    "\x49\x8b\xce"; // mov rcx, r14
const UI_LABEL_COOKIE_SETUP =
    "\x48\x89\x5c\x24\x18" ++ // mov QWORD PTR [rsp+0x18], rbx
    "\x48\x89\x6c\x24\x20" ++ // mov QWORD PTR [rsp+0x20], rbp
    "\x56" ++ // push rsi
    "\x57" ++ // push rdi
    "\x41\x56" ++ // push r14
    "\x48\x83\xec\x60" ++ // sub rsp, 0x60
    "\x48\x8b\x05"; // mov rax, QWORD PTR [rip + disp32] (operand follows)
const UI_LABEL_ALLOCATE_SETUP =
    "\x48\x33\xc4" ++ // xor rax, rsp
    "\x48\x89\x44\x24\x58" ++ // mov QWORD PTR [rsp+0x58], rax
    "\x48\x8b\xda" ++ // mov rbx, rdx
    "\x48\x8b\xf1" ++ // mov rsi, rcx
    "\x48\x89\x4c\x24\x28" ++ // mov QWORD PTR [rsp+0x28], rcx
    "\x33\xed" ++ // xor ebp, ebp
    "\xb9\x90\x01\x00\x00"; // mov ecx, 0x190
const UI_LABEL_OBJECT_SETUP =
    "\x4c\x8b\xf0" ++ // mov r14, rax
    "\x48\x89\x44\x24\x28" ++ // mov QWORD PTR [rsp+0x28], rax
    x86_constants.XORPS_XMM0_XMM0 ++ // xorps xmm0, xmm0
    x86_constants.MOVUPS_AT_RAX_XMM0 ++ // movups XMMWORD PTR [rax], xmm0
    "\xc7\x40\x08\x01\x00\x00\x00" ++ // mov DWORD PTR [rax+0x8], 0x1
    "\xc7\x40\x0c\x01\x00\x00\x00" ++ // mov DWORD PTR [rax+0xc], 0x1
    "\x48\x8d\x05"; // lea rax, [rip + disp32] (operand follows)
const UI_LABEL_LENGTH_SCAN =
    "\x49\x89\x06" ++ // mov QWORD PTR [r14], rax
    encoder.leaBase(.rdi, .r14, @as(i8, 0x10)) ++ // lea rdi, [r14+0x10]
    "\x48\x89\x7c\x24\x30" ++ // mov QWORD PTR [rsp+0x30], rdi
    "\x48\x8b\x13" ++ // mov rdx, QWORD PTR [rbx]
    "\x0f\x11\x44\x24\x38" ++ // movups XMMWORD PTR [rsp+0x38], xmm0
    "\x48\x89\x6c\x24\x48" ++ // mov QWORD PTR [rsp+0x48], rbp
    "\x48\x89\x6c\x24\x50" ++ // mov QWORD PTR [rsp+0x50], rbp
    "\x49\xc7\xc0\xff\xff\xff\xff" ++ // mov r8, 0xffffffffffffffff
    "\x49\xff\xc0" ++ // inc r8
    "\x42\x80\x3c\x02\x00" ++ // cmp BYTE PTR [rdx+r8*1], 0x0
    "\x75\xf6" ++ // jne rel8 -0xa
    encoder.leaBase(.rcx, .rsp, @as(i8, 0x38)); // lea rcx, [rsp+0x38]
const UI_LABEL_BASE_SETUP =
    x86_constants.NOP_1_BYTE ++ // nop
    "\x48\x8b\xcf"; // mov rcx, rdi
const UI_LABEL_TYPE_SETUP =
    x86_constants.NOP_1_BYTE ++ // nop
    "\x48\x8d\x05"; // lea rax, [rip + disp32] (operand follows)
const UI_LABEL_ASSIGN_SETUP =
    "\x48\x89\x07" ++ // mov QWORD PTR [rdi], rax
    encoder.leaBase(.rcx, .rdi, @as(i32, 0x150)) ++ // lea rcx, [rdi+0x150]
    x86_constants.XORPS_XMM0_XMM0 ++ // xorps xmm0, xmm0
    "\x0f\x11\x01" ++ // movups XMMWORD PTR [rcx], xmm0
    "\x48\x89\x69\x10" ++ // mov QWORD PTR [rcx+0x10], rbp
    "\x48\xc7\x41\x18\x0f\x00\x00\x00" ++ // mov QWORD PTR [rcx+0x18], 0xf
    "\xc6\x01\x00" ++ // mov BYTE PTR [rcx], 0x0
    "\xc7\x87\x72\x01\x00\x00\x00\x00\x01\x00" ++ // mov DWORD PTR [rdi+0x172], 0x10000
    "\x48\x89\xaf\x78\x01\x00\x00" ++ // mov QWORD PTR [rdi+0x178], rbp
    "\x66\xc7\x87\x70\x01\x00\x00\x07\x00" ++ // mov WORD PTR [rdi+0x170], 0x7
    encoder.leaBase(.rax, .rsp, @as(i8, 0x38)) ++ // lea rax, [rsp+0x38]
    "\x48\x3b\xc8" ++ // cmp rcx, rax
    "\x74\x1b" ++ // je rel8 +0x1b
    encoder.leaBase(.rdx, .rsp, @as(i8, 0x38)) ++ // lea rdx, [rsp+0x38]
    "\x48\x83\x7c\x24\x50\x0f" ++ // cmp QWORD PTR [rsp+0x50], 0xf
    "\x48\x0f\x47\x54\x24\x38" ++ // cmova rdx, QWORD PTR [rsp+0x38]
    "\x4c\x8b\x44\x24\x48"; // mov r8, QWORD PTR [rsp+0x48]

/// Verifies the saved pointer, NUL scan, and construction and assignment of the label.
fn isR8UiLabelWrapper(bytes: []const u8, address: u64, body: []const u8) !bool {
    const wrapper_call = R8_UI_LABEL_WRAPPER_SETUP.len;
    if (body.len < wrapper_call + DIRECT_CALL_SIZE or !std.mem.startsWith(u8, body, R8_UI_LABEL_WRAPPER_SETUP)) return false;
    const target = directCallTarget(body, address, wrapper_call) orelse return false;
    const builder = (try codeAt(bytes, target)) orelse return false;

    const allocate_setup = UI_LABEL_COOKIE_SETUP.len + @sizeOf(i32);
    const allocation = allocate_setup + UI_LABEL_ALLOCATE_SETUP.len;
    const object_setup = allocation + DIRECT_CALL_SIZE;
    const scan = object_setup + UI_LABEL_OBJECT_SETUP.len + @sizeOf(i32);
    const constructor = scan + UI_LABEL_LENGTH_SCAN.len;
    const base_setup = constructor + DIRECT_CALL_SIZE;
    const base_call = base_setup + UI_LABEL_BASE_SETUP.len;
    const type_setup = base_call + DIRECT_CALL_SIZE;
    const assign_setup = type_setup + UI_LABEL_TYPE_SETUP.len + @sizeOf(i32);
    const assign = assign_setup + UI_LABEL_ASSIGN_SETUP.len;
    if (builder.len < assign + DIRECT_CALL_SIZE or !std.mem.startsWith(u8, builder, UI_LABEL_COOKIE_SETUP) or !std.mem.startsWith(u8, builder[allocate_setup..], UI_LABEL_ALLOCATE_SETUP) or !std.mem.startsWith(u8, builder[object_setup..], UI_LABEL_OBJECT_SETUP) or !std.mem.startsWith(u8, builder[scan..], UI_LABEL_LENGTH_SCAN) or !std.mem.startsWith(u8, builder[base_setup..], UI_LABEL_BASE_SETUP) or !std.mem.startsWith(u8, builder[type_setup..], UI_LABEL_TYPE_SETUP) or !std.mem.startsWith(u8, builder[assign_setup..], UI_LABEL_ASSIGN_SETUP)) return false;

    const base_target = directCallTarget(builder, target, base_call) orelse return false;
    if ((try codeAt(bytes, base_target)) == null) return false;
    const constructor_target = directCallTarget(builder, target, constructor) orelse return false;
    return (try callsWithPrefix(
        bytes,
        target,
        builder,
        allocation,
        HEAP_C_STRING_ALLOCATOR,
    )) and (try isLengthConstructor(bytes, constructor_target)) and (try callsWithPrefix(
        bytes,
        target,
        builder,
        assign,
        STRING_ASSIGN_PREFIX,
    ));
}

pub const CALLEE_SAVED_MASK: u16 = Gpr.maskOf(&.{ .rbx, .rbp, .rsi, .rdi, .r12, .r13, .r14, .r15 });

/// Classification of a PE C-string reference site for relocation eligibility or rejection.
pub const CStringPath = enum {
    recognized,
    length_consumer,
    lua_field_lookup,
    comparison_lookup,
    protected_consumer,
    mixed_lua_field_lookup,
    mixed_comparison_lookup,
    mixed_protected_consumer,
    unsupported_pointer,
    unsupported_consumer,
    rdx_access,
    r8_access,
    control_flow,
};

/// Matches `cmovCC rdx, src` for any 64-bit GPR slot.
fn isCmovRdxFrom(code: []const u8, src_slot: u8) bool {
    if (code.len < 4 or src_slot == 0) return false;
    const enc = src_slot - 1;
    const rex: u8 = if (enc >= 8) 0x49 else 0x48;
    const modrm: u8 = 0xd0 | (enc & 7);
    return code[0] == rex and code[1] == x86_constants.TWO_BYTE_OPCODE_ESCAPE and (code[2] & 0xf0) == 0x40 and code[3] == modrm;
}

/// Matches `cmovCC rdx, src` for any 64-bit GPR source other than `rdx` and `rsp`.
fn isCmovRdx(code: []const u8) bool {
    if (code.len < 4) return false;
    if ((code[0] != 0x48 and code[0] != 0x49) or code[1] != x86_constants.TWO_BYTE_OPCODE_ESCAPE or (code[2] & 0xf0) != 0x40 or (code[3] & 0xf8) != 0xd0) return false;
    const src_slot: u8 = (code[3] & 7) + (if (code[0] == 0x49) @as(u8, 8) else 0) + 1;
    return src_slot != Gpr.rdx.slot() and src_slot != Gpr.rsp.slot();
}

const MAX_CSTRING_EXPLORE_STATES = 64;
const MAX_CSTRING_CHOICES: u8 = 12;
const PRE_TRANSFER_STEP_LIMIT: u8 = 4;
const CONSUMER_STEP_LIMIT: u8 = 12;

const CStringPathState = struct {
    address: u64,
    ptr_slot: u8,
    alt_register: u16,
    seen_cmov: bool,
    pre_transfer: bool,
    steps_left: u8,
    choices_left: u8,
};

const CStringOutcome = union(enum) {
    dead,
    terminal: CStringPath,
};

const CStringMemoEntry = struct {
    address: u64,
    ptr_slot: u8,
    alt_register: u16,
    seen_cmov: bool,
    pre_transfer: bool,
    steps_left: u8,
    choices_left: u8,
    outcome: CStringOutcome,
};

const R8CalleeKind = enum {
    lua_field,
    protected_consumer,
    recognized,
    other,
};

/// Caches PE C-string path and callee classification across references in one executable.
pub const CStringClassificationCache = struct {
    paths: std.AutoHashMapUnmanaged(u64, CStringPath) = .empty,
    r8_callees: std.AutoHashMapUnmanaged(u64, R8CalleeKind) = .empty,
    rdx_callees: std.AutoHashMapUnmanaged(u64, bool) = .empty,

    /// Releases cached classification entries.
    pub fn deinit(self: *CStringClassificationCache, allocator: std.mem.Allocator) void {
        self.paths.deinit(allocator);
        self.r8_callees.deinit(allocator);
        self.rdx_callees.deinit(allocator);
    }
};

const CStringExplorer = struct {
    bytes: []const u8,
    cache: ?*CStringClassificationCache = null,
    cache_allocator: ?std.mem.Allocator = null,
    visited: usize = 0,
    memo: [MAX_CSTRING_EXPLORE_STATES]CStringMemoEntry,
    memo_len: usize = 0,

    fn lookupMemo(self: *const CStringExplorer, state: CStringPathState) ?CStringOutcome {
        for (self.memo[0..self.memo_len]) |entry| {
            if (entry.address == state.address and entry.ptr_slot == state.ptr_slot and entry.alt_register == state.alt_register and entry.seen_cmov == state.seen_cmov and entry.pre_transfer == state.pre_transfer and entry.steps_left >= state.steps_left and entry.choices_left >= state.choices_left) {
                return entry.outcome;
            }
        }
        return null;
    }

    fn storeMemo(self: *CStringExplorer, state: CStringPathState, outcome: CStringOutcome) void {
        for (self.memo[0..self.memo_len]) |*entry| {
            if (entry.address == state.address and entry.ptr_slot == state.ptr_slot and entry.alt_register == state.alt_register and entry.seen_cmov == state.seen_cmov and entry.pre_transfer == state.pre_transfer) {
                if (state.steps_left >= entry.steps_left and state.choices_left >= entry.choices_left) {
                    entry.steps_left = state.steps_left;
                    entry.choices_left = state.choices_left;
                    entry.outcome = outcome;
                }
                return;
            }
        }
        if (self.memo_len < self.memo.len) {
            self.memo[self.memo_len] = .{
                .address = state.address,
                .ptr_slot = state.ptr_slot,
                .alt_register = state.alt_register,
                .seen_cmov = state.seen_cmov,
                .pre_transfer = state.pre_transfer,
                .steps_left = state.steps_left,
                .choices_left = state.choices_left,
                .outcome = outcome,
            };
            self.memo_len += 1;
        }
    }
};

fn isSuccessPath(path: CStringPath) bool {
    return switch (path) {
        .recognized,
        .lua_field_lookup,
        .comparison_lookup,
        .protected_consumer,
        .mixed_lua_field_lookup,
        .mixed_comparison_lookup,
        .mixed_protected_consumer,
        => true,
        else => false,
    };
}

fn isPureLookupPath(path: CStringPath) bool {
    return path == .lua_field_lookup or path == .comparison_lookup or path == .protected_consumer;
}

fn pointerOverwriteFailure(ptr_slot: u8) CStringPath {
    return switch (ptr_slot) {
        Gpr.r8.slot() => .r8_access,
        Gpr.rdx.slot() => .rdx_access,
        else => .unsupported_pointer,
    };
}

fn combineBranchOutcomes(left: CStringOutcome, right: CStringOutcome) CStringOutcome {
    return switch (left) {
        .dead => right,
        .terminal => |left_path| switch (right) {
            .dead => left,
            .terminal => |right_path| blk: {
                if (left_path == right_path) break :blk left;
                if (left_path == .mixed_lua_field_lookup or right_path == .mixed_lua_field_lookup)
                    break :blk .{ .terminal = .mixed_lua_field_lookup };
                if (left_path == .lua_field_lookup or right_path == .lua_field_lookup) {
                    if (isPureLookupPath(left_path) and isPureLookupPath(right_path))
                        break :blk .{ .terminal = .lua_field_lookup };
                    break :blk .{ .terminal = .mixed_lua_field_lookup };
                }
                if (left_path == .mixed_comparison_lookup or right_path == .mixed_comparison_lookup)
                    break :blk .{ .terminal = .mixed_comparison_lookup };
                if (left_path == .comparison_lookup or right_path == .comparison_lookup) {
                    if (isPureLookupPath(left_path) and isPureLookupPath(right_path))
                        break :blk .{ .terminal = .comparison_lookup };
                    break :blk .{ .terminal = .mixed_comparison_lookup };
                }
                if (left_path == .mixed_protected_consumer or right_path == .mixed_protected_consumer)
                    break :blk .{ .terminal = .mixed_protected_consumer };
                if (left_path == .protected_consumer or right_path == .protected_consumer) {
                    if (isPureLookupPath(left_path) and isPureLookupPath(right_path))
                        break :blk .{ .terminal = .protected_consumer };
                    break :blk .{ .terminal = .mixed_protected_consumer };
                }
                if (left_path == .length_consumer) {
                    if (!isSuccessPath(right_path)) break :blk right;
                    break :blk .{ .terminal = .unsupported_consumer };
                }
                if (right_path == .length_consumer) {
                    if (!isSuccessPath(left_path)) break :blk left;
                    break :blk .{ .terminal = .unsupported_consumer };
                }
                if (!isSuccessPath(left_path)) break :blk left;
                if (!isSuccessPath(right_path)) break :blk right;
                break :blk .{ .terminal = .unsupported_consumer };
            },
        },
    };
}

/// Explores bounded local paths until every live arm reaches a recognized consumer or overwrites the pointer.
/// Evaluates a conditional branch during C-string path exploration and memoizes the combined outcome.
fn exploreCStringConditional(
    explorer: *CStringExplorer,
    initial: CStringPathState,
    state: CStringPathState,
    step: decoder.Instruction,
) anyerror!CStringOutcome {
    const ptr_mask = registers.registerBit(state.ptr_slot);
    if (step.effects.registers_accessed & ptr_mask != 0) {
        return .{
            .terminal = if (state.pre_transfer or state.ptr_slot == Gpr.r9.slot())
                .unsupported_pointer
            else
                pointerOverwriteFailure(state.ptr_slot),
        };
    }
    if (state.alt_register != 0 and step.effects.registers_accessed & state.alt_register != 0) {
        return .{ .terminal = .unsupported_pointer };
    }
    if (state.choices_left == 0) {
        explorer.storeMemo(initial, .{ .terminal = .control_flow });
        return .{ .terminal = .control_flow };
    }

    var fallthrough_state = state;
    fallthrough_state.address += step.length;
    fallthrough_state.choices_left -= 1;
    const fallthrough_outcome = try exploreCStringPath(explorer, fallthrough_state);

    const taken_outcome: CStringOutcome = if (step.branch_target) |target| blk: {
        _ = (try codeAt(explorer.bytes, target)) orelse
            break :blk .{ .terminal = .control_flow };
        var taken_state = state;
        taken_state.address = target;
        taken_state.choices_left -= 1;
        break :blk try exploreCStringPath(explorer, taken_state);
    } else .{ .terminal = .control_flow };

    const combined = combineBranchOutcomes(fallthrough_outcome, taken_outcome);
    explorer.storeMemo(initial, combined);
    return combined;
}

/// Evaluates a `call` or unconditional `jump` step during C-string path exploration.
/// Returns `null` when following a jump and updates `state` in place.
fn stepCStringCallOrJump(
    explorer: *CStringExplorer,
    state: *CStringPathState,
    step: decoder.Instruction,
) !?CStringOutcome {
    const target = step.branch_target orelse return .{ .terminal = .control_flow };
    const body = (try codeAt(explorer.bytes, target)) orelse return .{ .terminal = .control_flow };
    if (state.pre_transfer) {
        if (step.flow == .call and state.ptr_slot == Gpr.rcx.slot() and try isRcxCStringLogger(explorer.bytes, target, body)) {
            return .{ .terminal = .protected_consumer };
        }
        if (step.flow != .jump) return .{ .terminal = .unsupported_pointer };
        state.address = target;
        state.steps_left -= 1;
        return null;
    }
    if (state.ptr_slot == Gpr.r8.slot()) {
        const kind = try classifyR8Callee(
            explorer.bytes,
            target,
            body,
            explorer.cache,
            explorer.cache_allocator,
        );
        if (kind == .lua_field) return .{ .terminal = .lua_field_lookup };
        if (kind == .protected_consumer) return .{ .terminal = .protected_consumer };
        if (kind == .recognized) {
            if (state.alt_register & CALLEE_SAVED_MASK != 0) return .{ .terminal = .unsupported_pointer };
            return .{ .terminal = .recognized };
        }
    } else if (state.ptr_slot == Gpr.r9.slot()) {
        if (step.flow == .call and std.mem.startsWith(u8, body, STRING_FIND_PREFIX)) {
            return .{ .terminal = .comparison_lookup };
        }
        if (step.flow != .jump) return .{ .terminal = .unsupported_pointer };
    } else {
        if (step.flow == .call and (isRdxMemcmpThunk(explorer.bytes, target, body) or isRdxStringEquals(explorer.bytes, target, body))) {
            return .{ .terminal = .comparison_lookup };
        }
        if (step.flow == .call and isRdxZlibErrorHandler(body)) {
            return .{ .terminal = .protected_consumer };
        }
        if (try isRdxCStringCallee(
            explorer.bytes,
            target,
            body,
            explorer.cache,
            explorer.cache_allocator,
        )) {
            if (state.alt_register & CALLEE_SAVED_MASK != 0) return .{ .terminal = .unsupported_pointer };
            return .{ .terminal = .recognized };
        }
        if (std.mem.startsWith(u8, body, STRING_ASSIGN_PREFIX) or std.mem.startsWith(u8, body, STRING_APPEND_PREFIX)) {
            if (state.alt_register & CALLEE_SAVED_MASK != 0) return .{ .terminal = .unsupported_pointer };
            return .{ .terminal = .length_consumer };
        }
    }
    if (step.flow != .jump) return .{ .terminal = .unsupported_consumer };
    state.address = target;
    state.steps_left -= 1;
    return null;
}

/// Advances `state` for `pre_transfer` or `r9` register transfers and pointer overwrites.
fn stepCStringPointerTransfer(
    state: *CStringPathState,
    step: decoder.Instruction,
    reset_on_transfer: bool,
) ?CStringOutcome {
    const ptr_mask = registers.registerBit(state.ptr_slot);
    if (!step.effects.writes_memory and step.effects.source_register == state.ptr_slot and step.effects.move_width == 8 and (step.effects.destination_register == Gpr.rdx.slot() or step.effects.destination_register == Gpr.r8.slot())) {
        state.alt_register = ptr_mask;
        state.ptr_slot = step.effects.destination_register;
        state.address += step.length;
        if (reset_on_transfer) {
            state.pre_transfer = false;
            state.steps_left = CONSUMER_STEP_LIMIT;
        } else {
            state.steps_left -= 1;
        }
        return null;
    }
    if (step.effects.registers_accessed & ptr_mask != 0) {
        if (step.effects.registers_read & ptr_mask == 0 and step.effects.registers_fully_written & ptr_mask != 0) {
            return .dead;
        }
        return .{ .terminal = .unsupported_pointer };
    }
    state.address += step.length;
    state.steps_left -= 1;
    return null;
}

/// Advances `state` across a sequential instruction during C-string path exploration.
fn stepCStringNext(
    state: *CStringPathState,
    code: []const u8,
    step: decoder.Instruction,
) ?CStringOutcome {
    const ptr_mask = registers.registerBit(state.ptr_slot);
    if (state.pre_transfer) {
        if (step.length == 4 and isCmovRdxFrom(code, state.ptr_slot)) {
            state.alt_register = ptr_mask;
            state.ptr_slot = Gpr.rdx.slot();
            state.seen_cmov = true;
            state.pre_transfer = false;
            state.address += step.length;
            state.steps_left = CONSUMER_STEP_LIMIT;
            return null;
        }
        return stepCStringPointerTransfer(state, step, true);
    }
    if (state.ptr_slot == Gpr.r9.slot()) {
        return stepCStringPointerTransfer(state, step, false);
    }
    if (state.alt_register != 0 and step.effects.registers_accessed & state.alt_register != 0) {
        if (step.effects.registers_read & state.alt_register != 0 or step.effects.registers_fully_written & state.alt_register == 0) {
            return .{ .terminal = .unsupported_pointer };
        }
        state.alt_register = 0;
    }
    if (step.effects.registers_accessed & ptr_mask != 0) {
        if (state.ptr_slot == Gpr.rdx.slot() and !state.seen_cmov and step.length == 4 and isCmovRdx(code)) {
            state.seen_cmov = true;
            state.address += step.length;
            state.steps_left -= 1;
            return null;
        }
        if (state.alt_register == 0 and step.effects.registers_read & ptr_mask == 0 and step.effects.registers_fully_written & ptr_mask != 0) {
            return .dead;
        }
        return .{ .terminal = pointerOverwriteFailure(state.ptr_slot) };
    }
    state.address += step.length;
    state.steps_left -= 1;
    return null;
}

fn exploreCStringPath(explorer: *CStringExplorer, initial: CStringPathState) !CStringOutcome {
    if (explorer.lookupMemo(initial)) |cached| return cached;
    if (explorer.visited >= MAX_CSTRING_EXPLORE_STATES) return .{ .terminal = .control_flow };
    explorer.visited += 1;

    var state = initial;
    while (state.steps_left > 0) {
        const code = (try codeAt(explorer.bytes, state.address)) orelse {
            explorer.storeMemo(initial, .{ .terminal = .control_flow });
            return .{ .terminal = .control_flow };
        };
        const step = decoder.decode(code, state.address) catch {
            explorer.storeMemo(initial, .{ .terminal = .control_flow });
            return .{ .terminal = .control_flow };
        };

        if (step.flow == .conditional) {
            return try exploreCStringConditional(explorer, initial, state, step);
        }
        if (step.flow == .call or step.flow == .jump) {
            if (try stepCStringCallOrJump(explorer, &state, step)) |outcome| return outcome;
            continue;
        }
        if (step.flow != .next) return .{ .terminal = .control_flow };
        if (stepCStringNext(&state, code, step)) |outcome| return outcome;
    }

    const timeout_result: CStringPath = if (state.pre_transfer) .unsupported_pointer else .control_flow;
    explorer.storeMemo(initial, .{ .terminal = timeout_result });
    return .{ .terminal = timeout_result };
}

/// Checks that the reference reaches a known Win64 C-string consumer with its pointer register untouched.
/// Classifies an R8-receiving callee with optional memoization.
fn classifyR8Callee(
    bytes: []const u8,
    target: u64,
    body: []const u8,
    cache: ?*CStringClassificationCache,
    cache_allocator: ?std.mem.Allocator,
) !R8CalleeKind {
    if (cache) |c| {
        if (c.r8_callees.get(target)) |cached| return cached;
    }
    const kind: R8CalleeKind = if (try isR8LuaFieldWrapper(bytes, target, body))
        .lua_field
    else if (isR8StringInsert(body))
        .protected_consumer
    else if (try isR8CStringAppendWrapper(bytes, target, body) or try isR8CStringConstructorWrapper(bytes, target, body) or try isR8UiLabelWrapper(bytes, target, body) or try isR8StringTreeLabelWrapper(bytes, target, body) or try isR8CStringConcatWrapper(bytes, target, body))
        .recognized
    else
        .other;
    if (cache) |c| {
        if (cache_allocator) |alloc| try c.r8_callees.put(alloc, target, kind);
    }
    return kind;
}

/// Checks whether an RDX-receiving callee is a recognized C-string consumer with optional memoization.
fn isRdxCStringCallee(
    bytes: []const u8,
    target: u64,
    body: []const u8,
    cache: ?*CStringClassificationCache,
    cache_allocator: ?std.mem.Allocator,
) !bool {
    if (cache) |c| {
        if (c.rdx_callees.get(target)) |cached| return cached;
    }
    const recognized = try isCStringLengthWrapper(bytes, target, body) or isCStringStream(body, target) or try isCStringConstructor(bytes, target, body) or try isHeapCStringWrapper(bytes, target, body) or try isCStringConcat(bytes, target, body);
    if (cache) |c| {
        if (cache_allocator) |alloc| try c.rdx_callees.put(alloc, target, recognized);
    }
    return recognized;
}

/// Classifies the C-string path starting at a RIP-relative LEA, using `cache` when provided.
pub fn classifyCStringPathCached(
    cache: ?*CStringClassificationCache,
    allocator: ?std.mem.Allocator,
    bytes: []const u8,
    source: u64,
    code: []const u8,
) !CStringPath {
    if (cache) |c| {
        if (c.paths.get(source)) |cached| return cached;
    }
    const lea_size = x86_constants.RIP_LEA_SIZE;
    if (code.len < lea_size or !decoder.isRipLea(code)) return .unsupported_pointer;
    const lea = decoder.decode(code, source) catch return .unsupported_pointer;
    const ptr_slot = lea.effects.destination_register;
    if (ptr_slot == 0) return .unsupported_pointer;

    const pre_transfer = ptr_slot != Gpr.rdx.slot() and ptr_slot != Gpr.r8.slot() and ptr_slot != Gpr.r9.slot();
    var explorer: CStringExplorer = .{
        .bytes = bytes,
        .cache = cache,
        .cache_allocator = allocator,
        // SAFETY: Only entries in memo[0..memo_len] are read.
        .memo = undefined,
    };
    const outcome = try exploreCStringPath(&explorer, .{
        .address = source + lea_size,
        .ptr_slot = ptr_slot,
        .alt_register = 0,
        .seen_cmov = false,
        .pre_transfer = pre_transfer,
        .steps_left = if (pre_transfer) PRE_TRANSFER_STEP_LIMIT else CONSUMER_STEP_LIMIT,
        .choices_left = MAX_CSTRING_CHOICES,
    });
    const result: CStringPath = switch (outcome) {
        .dead => pointerOverwriteFailure(ptr_slot),
        .terminal => |path| path,
    };
    if (cache) |c| {
        if (allocator) |alloc| try c.paths.put(alloc, source, result);
    }
    return result;
}

/// Classifies the C-string path starting at a RIP-relative LEA.
pub fn classifyCStringPath(bytes: []const u8, source: u64, code: []const u8) !CStringPath {
    return classifyCStringPathCached(
        null,
        null,
        bytes,
        source,
        code,
    );
}

test "pe: bounded choice analysis handles two-way and multi-way C-string selections" {
    const pe_fixture = @import("pe_fixture.zig");
    var bytes: [1024]u8 = undefined;
    @memset(&bytes, x86_constants.NOP_OPCODE);

    // Put a minimal recognized C-string length wrapper at `wrapper`, with room after it in `.text`.
    const body = C_STRING_LENGTH_LOOP ++ "\x00\x00\x00\x00" ++ STRING_ASSIGN_PREFIX;
    const nops: [64]u8 = @splat(x86_constants.NOP_OPCODE);
    const wrapper = try pe_fixture.buildPaddingCandidate(&bytes, body ++ &nops, false);
    const ctor_offset: usize = wrapper;
    const lea_offset: usize = wrapper + body.len;
    const lea_rva: u64 = 0x1000 + (lea_offset - 640);

    // 1) Two-way choice: lea rdx, [rip]; jle +7; lea rdx, [rip]; call ctor
    var disp: [4]u8 = undefined;
    const two_way_call_off = 7 + 2 + 7;
    std.mem.writeInt(
        i32,
        &disp,
        @as(i32, @intCast(ctor_offset)) - @as(i32, @intCast(lea_offset + two_way_call_off + 5)),
        .little,
    );
    const two_way = encoder.leaRipPrefix(.rdx) ++ "\x00\x00\x00\x00" ++
        "\x7e\x07" ++
        encoder.leaRipPrefix(.rdx) ++ "\x00\x00\x00\x00" ++
        "\xe8" ++ disp ++ "\xc3";
    @memcpy(bytes[lea_offset..][0..two_way.len], two_way);
    try std.testing.expectEqual(CStringPath.recognized, try classifyCStringPath(&bytes, lea_rva, bytes[lea_offset..][0..two_way.len]));

    // 2) Three-way choice: lea rdx -> test al, al -> je join -> lea rdx -> test cl, cl -> je join -> lea rdx -> call
    const join_off = 7 + 2 + 2 + 7 + 2 + 2 + 7;
    std.mem.writeInt(
        i32,
        &disp,
        @as(i32, @intCast(ctor_offset)) - @as(i32, @intCast(lea_offset + join_off + 5)),
        .little,
    );
    const three_way = encoder.leaRipPrefix(.rdx) ++ "\x00\x00\x00\x00" ++
        "\x84\xc0" ++ // test al, al
        "\x74\x12" ++ // je +18 -> join
        encoder.leaRipPrefix(.rdx) ++ "\x00\x00\x00\x00" ++
        "\x84\xc9" ++ // test cl, cl
        "\x74\x07" ++ // je +7 -> join
        encoder.leaRipPrefix(.rdx) ++ "\x00\x00\x00\x00" ++
        "\xe8" ++ disp ++ "\xc3";
    @memcpy(bytes[lea_offset..][0..three_way.len], three_way);
    try std.testing.expectEqual(CStringPath.recognized, try classifyCStringPath(&bytes, lea_rva, bytes[lea_offset..][0..three_way.len]));

    // 3) Reject when one arm clobbers RDX by reading it (add rdx, 1) before join.
    var bad = three_way.*;
    @memcpy(bad[7 + 2 + 2 ..][0..4], "\x48\x83\xc2\x01"); // add rdx, 1
    @memcpy(bytes[lea_offset..][0..bad.len], &bad);
    try std.testing.expectEqual(CStringPath.rdx_access, try classifyCStringPath(&bytes, lea_rva, bytes[lea_offset..][0..bad.len]));

    // 4) Pre-transfer choice in RCX transferred to RDX at join.
    const rcx_join_off = 7 + 2 + 2 + 7;
    std.mem.writeInt(
        i32,
        &disp,
        @as(i32, @intCast(ctor_offset)) - @as(i32, @intCast(lea_offset + rcx_join_off + 3 + 5)),
        .little,
    );
    const pre_transfer_choice = encoder.leaRipPrefix(.rcx) ++ "\x00\x00\x00\x00" ++
        "\x84\xc0" ++ // test al, al
        "\x74\x07" ++ // je +7 -> join
        encoder.leaRipPrefix(.rcx) ++ "\x00\x00\x00\x00" ++
        encoder.movRegToRm(.rdx, .rcx) ++
        "\xe8" ++ disp ++ "\xc3";
    @memcpy(bytes[lea_offset..][0..pre_transfer_choice.len], pre_transfer_choice);
    try std.testing.expectEqual(CStringPath.recognized, try classifyCStringPath(&bytes, lea_rva, bytes[lea_offset..][0..pre_transfer_choice.len]));
}

test "pe: combineBranchOutcomes preserves failures when paired with length_consumer" {
    const len_outcome: CStringOutcome = .{ .terminal = .length_consumer };
    const rdx_fail: CStringOutcome = .{ .terminal = .rdx_access };
    const recognized: CStringOutcome = .{ .terminal = .recognized };

    try std.testing.expectEqual(rdx_fail, combineBranchOutcomes(len_outcome, rdx_fail));
    try std.testing.expectEqual(rdx_fail, combineBranchOutcomes(rdx_fail, len_outcome));
    try std.testing.expectEqual(CStringOutcome{ .terminal = .unsupported_consumer }, combineBranchOutcomes(len_outcome, recognized));
    try std.testing.expectEqual(len_outcome, combineBranchOutcomes(len_outcome, len_outcome));
}

/// Checks the NUL scan and the constructor that consumes its measured length.
pub fn isCStringConstructor(bytes: []const u8, address: u64, body: []const u8) !bool {
    const call = C_STRING_CONSTRUCTOR.len - x86_constants.CALL_REL32_PREFIX.len;
    const after_call = call + DIRECT_CALL_SIZE;
    if (!std.mem.startsWith(u8, body, C_STRING_CONSTRUCTOR) or body.len < after_call or !std.mem.startsWith(u8, body[after_call..], C_STRING_CONSTRUCTOR_RETURN)) return false;
    const target = directCallTarget(body, address, call) orelse return false;
    return isLengthConstructor(bytes, target);
}

/// Confirms prefix measurement, allocation, and both copies to the combined buffer.
fn isCStringConcat(bytes: []const u8, address: u64, body: []const u8) !bool {
    if (body.len < CONCAT_END or !std.mem.startsWith(u8, body, C_STRING_CONCAT_SCAN) or std.mem.readInt(i32, body[C_STRING_CONCAT_SCAN.len..][0..4], .little) != CONCAT_END - CONCAT_CAPACITY_OFFSET or !std.mem.startsWith(u8, body[CONCAT_CAPACITY_OFFSET..], C_STRING_CONCAT_ALLOCATE) or !std.mem.startsWith(u8, body[CONCAT_PREFIX_OFFSET..], C_STRING_CONCAT_PREFIX_COPY) or !std.mem.startsWith(u8, body[CONCAT_SUFFIX_OFFSET..], C_STRING_CONCAT_SUFFIX_COPY) or !std.mem.startsWith(u8, body[CONCAT_RETURN_OFFSET..], C_STRING_CONCAT_RETURN)) return false;

    if (!try callsWithPrefix(
        bytes,
        address,
        body,
        CONCAT_ALLOCATE_OFFSET,
        C_STRING_CONCAT_ALLOCATOR,
    )) return false;
    const first = directCallTarget(body, address, CONCAT_FIRST_COPY_OFFSET) orelse return false;
    const second = directCallTarget(body, address, CONCAT_SECOND_COPY_OFFSET) orelse return false;
    return first == second and try isMemcpyThunk(bytes, first);
}

/// Checks that a direct thunk resolves to the runtime memcpy import.
pub fn isMemcpyThunk(bytes: []const u8, address: u64) !bool {
    const thunk = (try codeAt(bytes, address)) orelse return false;
    if (!std.mem.startsWith(u8, thunk, x86_constants.JMP_INDIRECT_RIP_PREFIX)) return false;
    const jump = decoder.decode(thunk, address) catch return false;
    const slot = jump.rip_relative_address orelse return false;
    return isNamedImport(bytes, std.math.cast(u32, slot) orelse return false, "VCRUNTIME140.dll", "memcpy");
}

const R8_CONCAT_PREFIX =
    "\x40\x53" ++ // rex push rbx
    "\x56" ++ // push rsi
    "\x41\x55" ++ // push r13
    "\x41\x56" ++ // push r14
    "\x41\x57" ++ // push r15
    "\x48\x83\xec\x30" ++ // sub rsp, 0x30
    "\x4c\x8b\xf2" ++ // mov r14, rdx
    "\x49\x8b\xf0" ++ // mov rsi, r8
    "\x4c\x8b\xf9" ++ // mov r15, rcx
    "\x33\xd2" ++ // xor edx, edx
    "\x48\xc7\xc3\xff\xff\xff\xff" ++ // mov rbx, -1
    "\x4d\x8b\x6e\x10" ++ // mov r13, [r14+0x10]
    "\x48\xff\xc3" ++ // inc rbx
    "\x41\x38\x14\x18" ++ // cmp byte [r8+rbx], dl
    "\x75\xf7"; // jne -9
const R8_CONCAT_ALLOC_SETUP =
    "\x48\x8d\x4f\x01" ++ // lea rcx, [rdi+0x1]
    "\xe8"; // call alloc
const R8_CONCAT_FIRST_MEMCPY_SETUP =
    "\x4d\x8b\xc5" ++ // mov r8, r13
    "\x49\x89\x6f\x10" ++ // mov [r15+0x10], rbp
    "\x49\x8b\xd6" ++ // mov rdx, r14
    "\x49\x89\x7f\x18" ++ // mov [r15+0x18], rdi
    "\x49\x8b\xcc" ++ // mov rcx, r12
    "\xe8"; // call memcpy
const R8_CONCAT_SECOND_MEMCPY_SETUP =
    "\x4b\x8d\x0c\x2c" ++ // lea rcx, [r12+r13]
    "\x4c\x8b\xc3" ++ // mov r8, rbx
    "\x48\x8b\xd6" ++ // mov rdx, rsi
    "\xe8"; // call memcpy
const R8_CONCAT_ALLOC_OFFSET = 0x9f;
const R8_CONCAT_FIRST_MEMCPY_OFFSET = 0xbb;
const R8_CONCAT_SECOND_MEMCPY_OFFSET = 0xca;

/// Recognizes `operator+(std::string&, const char*)` scanning R8 until NUL and copying via memcpy.
fn isR8CStringConcatWrapper(bytes: []const u8, address: u64, body: []const u8) !bool {
    if (body.len < R8_CONCAT_SECOND_MEMCPY_OFFSET + 5 or !std.mem.startsWith(u8, body, R8_CONCAT_PREFIX) or !std.mem.startsWith(u8, body[R8_CONCAT_ALLOC_OFFSET - (R8_CONCAT_ALLOC_SETUP.len - 1) ..], R8_CONCAT_ALLOC_SETUP) or !std.mem.startsWith(u8, body[R8_CONCAT_FIRST_MEMCPY_OFFSET - (R8_CONCAT_FIRST_MEMCPY_SETUP.len - 1) ..], R8_CONCAT_FIRST_MEMCPY_SETUP) or !std.mem.startsWith(u8, body[R8_CONCAT_SECOND_MEMCPY_OFFSET - (R8_CONCAT_SECOND_MEMCPY_SETUP.len - 1) ..], R8_CONCAT_SECOND_MEMCPY_SETUP)) {
        return false;
    }
    const alloc_target = directCallTarget(body, address, R8_CONCAT_ALLOC_OFFSET) orelse return false;
    if (!try isHeapStringAllocator(bytes, alloc_target)) return false;
    const first = directCallTarget(body, address, R8_CONCAT_FIRST_MEMCPY_OFFSET) orelse return false;
    const second = directCallTarget(body, address, R8_CONCAT_SECOND_MEMCPY_OFFSET) orelse return false;
    return first == second and try isMemcpyThunk(bytes, first);
}

const R8_LUA_GETFIELD_WRAPPER_PREFIX =
    "\x48\x83\xec\x28" ++ // sub rsp, 0x28
    "\x4d\x8b\xd0"; // mov r10, r8
const R8_LUA_GETFIELD_WRAPPER_SUFFIX =
    "\x48\x8b\xd0" ++ // mov rdx, rax
    "\x4d\x8b\xc2" ++ // mov r8, r10
    "\x48\x83\xc4\x28" ++ // add rsp, 0x28
    "\xe9"; // jmp rel32
const R8_LUA_FIELD_WRAPPER_PREFIX =
    "\x48\x89\x5c\x24\x08" ++ // mov QWORD PTR [rsp+0x8], rbx
    "\x48\x89\x74\x24\x10" ++ // mov QWORD PTR [rsp+0x10], rsi
    "\x57" ++ // push rdi
    "\x48\x83\xec\x30" ++ // sub rsp, 0x30
    "\x48\x8b\xfa" ++ // mov rdi, rdx
    "\x48\x8b\xd9" ++ // mov rbx, rcx
    "\x49\x8b\xd0" ++ // mov rdx, r8
    "\xe8"; // call rel32
const LUA_STRING_CACHE_LOOKUP_PREFIX =
    "\x48\x89\x5c\x24\x08" ++ // mov QWORD PTR [rsp+0x8], rbx
    "\x57" ++ // push rdi
    "\x48\x83\xec\x20" ++ // sub rsp, 0x20
    "\x4c\x8b\xd2" ++ // mov r10, rdx
    "\xb8\xb3\xcf\x21\x35" ++ // mov eax, 0x3521cfb3
    "\xf7\xe2"; // mul edx

/// Verifies a Lua field-lookup wrapper that passes R8 as a NUL-terminated key string.
fn isR8LuaFieldWrapper(bytes: []const u8, address: u64, body: []const u8) !bool {
    var field_addr = address;
    var field_body = body;
    const call_offset = R8_LUA_GETFIELD_WRAPPER_PREFIX.len;
    const suffix_offset = call_offset + DIRECT_CALL_SIZE;
    const jmp_offset = suffix_offset + R8_LUA_GETFIELD_WRAPPER_SUFFIX.len - 1;
    if (body.len >= jmp_offset + DIRECT_CALL_SIZE and std.mem.startsWith(u8, body, R8_LUA_GETFIELD_WRAPPER_PREFIX) and body[call_offset] == x86_constants.CALL_REL32_OPCODE and std.mem.startsWith(u8, body[suffix_offset..], R8_LUA_GETFIELD_WRAPPER_SUFFIX)) {
        field_addr = directJumpTarget(body, address, jmp_offset) orelse return false;
        field_body = (try codeAt(bytes, field_addr)) orelse return false;
    }
    const lookup_call = R8_LUA_FIELD_WRAPPER_PREFIX.len - 1;
    if (field_body.len < lookup_call + DIRECT_CALL_SIZE or !std.mem.startsWith(u8, field_body, R8_LUA_FIELD_WRAPPER_PREFIX)) return false;
    const lookup_target = directCallTarget(field_body, field_addr, lookup_call) orelse return false;
    const lookup_body = (try codeAt(bytes, lookup_target)) orelse return false;
    return std.mem.startsWith(u8, lookup_body, LUA_STRING_CACHE_LOOKUP_PREFIX);
}

/// Reads the target of a direct rel32 call.
fn directCallTarget(body: []const u8, address: u64, offset: usize) ?u64 {
    return directBranchTarget(body, address, offset, x86_constants.CALL_REL32_OPCODE);
}

/// Reads the target of a direct rel32 jump.
fn directJumpTarget(body: []const u8, address: u64, offset: usize) ?u64 {
    return directBranchTarget(body, address, offset, x86_constants.JMP_REL32_OPCODE);
}

/// Reads the target of a direct rel32 call or jump matching `opcode`.
fn directBranchTarget(body: []const u8, address: u64, offset: usize, opcode: u8) ?u64 {
    if (offset >= body.len or body[offset] != opcode) return null;
    const instruction = decoder.decode(body[offset..], address + offset) catch return null;
    return instruction.branch_target;
}

/// Resolves an import-address slot through its descriptor and lookup-table entry.
fn isNamedImport(bytes: []const u8, slot: u32, dll: []const u8, symbol: []const u8) bool {
    const image = readImage(bytes) catch return false;
    if (image.optional.number_of_rva_and_sizes <= spec.IMPORT_DIRECTORY_INDEX) return false;
    const directory = executable_layout.read(coff.ImageDataDirectory, image.directories, spec.IMPORT_DIRECTORY_INDEX *
        @sizeOf(coff.ImageDataDirectory)) catch return false;
    if (directory.size < @sizeOf(coff.ImportDirectoryEntry)) return false;
    const start = rvaToOffset(image, directory.virtual_address, directory.size) catch return false;
    const descriptors = executable_layout.region(bytes, start, directory.size) catch return false;
    const entry_size = @sizeOf(coff.ImportDirectoryEntry);
    for (0..descriptors.len / entry_size) |index| {
        const descriptor = executable_layout.read(coff.ImportDirectoryEntry, descriptors, index *
            entry_size) catch return false;
        if (descriptor.name_rva == 0) break;
        if (descriptor.import_address_table_rva == 0 or slot < descriptor.import_address_table_rva) continue;
        const name = importName(bytes, image, descriptor.name_rva, dll.len + 1) orelse continue;
        if (name[dll.len] != 0 or !std.ascii.eqlIgnoreCase(name[0..dll.len], dll)) continue;
        if (matchesImportSlot(
            bytes,
            image,
            descriptor,
            slot,
            symbol,
        )) return true;
    }
    return false;
}

/// Checks a slot within an uninterrupted, file-backed PE32+ import lookup table.
fn matchesImportSlot(
    bytes: []const u8,
    image: Image,
    descriptor: coff.ImportDirectoryEntry,
    slot: u32,
    symbol: []const u8,
) bool {
    const Lookup = coff.ImportLookupTableEntry(.@"PE32+");
    const stride = @sizeOf(Lookup);
    const relative = slot - descriptor.import_address_table_rva;
    if (relative % stride != 0) return false;
    const size = std.math.add(u32, relative, stride) catch return false;
    const table = if (descriptor.import_lookup_table_rva == 0)
        descriptor.import_address_table_rva
    else
        descriptor.import_lookup_table_rva;
    const start = rvaToOffset(image, table, size) catch return false;
    const entries = executable_layout.region(bytes, start, size) catch return false;
    for (0..relative / stride) |index| {
        if ((executable_layout.read(u64, entries, index * stride) catch return false) == 0) return false;
    }
    const entry = executable_layout.read(Lookup, entries, relative) catch return false;
    if (entry.is_ordinal or entry._ != 0 or entry.payload.hint_name_rva == 0) return false;
    const hint_size = @offsetOf(coff.ImportHintNameEntry, "name");
    const name = importName(bytes, image, entry.payload.hint_name_rva, hint_size + symbol.len + 1) orelse return false;
    return name[name.len - 1] == 0 and std.mem.eql(u8, name[hint_size .. name.len - 1], symbol);
}

/// Reads an import name from a file-backed RVA range.
fn importName(bytes: []const u8, image: Image, rva: u32, size: usize) ?[]const u8 {
    const offset = rvaToOffset(image, rva, std.math.cast(u32, size) orelse return null) catch return null;
    return executable_layout.region(bytes, offset, size) catch null;
}

/// Collects sorted, deduplicated RVAs of DLL names and imported symbol names from the PE Import Directory.
pub fn collectImportStringAddresses(allocator: std.mem.Allocator, bytes: []const u8) ![]u64 {
    const image = readImage(bytes) catch return &.{};
    if (image.optional.number_of_rva_and_sizes <= spec.IMPORT_DIRECTORY_INDEX) return &.{};
    const directory = executable_layout.read(
        coff.ImageDataDirectory,
        image.directories,
        spec.IMPORT_DIRECTORY_INDEX * @sizeOf(coff.ImageDataDirectory),
    ) catch return &.{};
    if (directory.size < @sizeOf(coff.ImportDirectoryEntry)) return &.{};
    const start = rvaToOffset(image, directory.virtual_address, directory.size) catch return &.{};
    const descriptors = executable_layout.region(bytes, start, directory.size) catch return &.{};

    var addresses: std.ArrayList(u64) = .empty;
    errdefer addresses.deinit(allocator);

    const entry_size = @sizeOf(coff.ImportDirectoryEntry);
    const Lookup = coff.ImportLookupTableEntry(.@"PE32+");
    const stride = @sizeOf(Lookup);
    const hint_size = @offsetOf(coff.ImportHintNameEntry, "name");

    for (0..descriptors.len / entry_size) |index| {
        const descriptor = executable_layout.read(
            coff.ImportDirectoryEntry,
            descriptors,
            index * entry_size,
        ) catch break;
        if (descriptor.name_rva == 0) break;
        try addresses.append(allocator, descriptor.name_rva);

        const table_rva = if (descriptor.import_lookup_table_rva != 0)
            descriptor.import_lookup_table_rva
        else
            descriptor.import_address_table_rva;
        if (table_rva == 0) continue;

        const table_start = rvaToOffset(image, table_rva, stride) catch continue;
        var cursor: usize = table_start;
        while (cursor + stride <= bytes.len) : (cursor += stride) {
            const raw = executable_layout.read(u64, bytes, cursor) catch break;
            if (raw == 0) break;
            const entry = executable_layout.read(Lookup, bytes, cursor) catch break;
            if (!entry.is_ordinal and entry._ == 0 and entry.payload.hint_name_rva != 0) {
                try addresses.append(allocator, @as(u64, entry.payload.hint_name_rva) + hint_size);
            }
        }
    }

    if (addresses.items.len == 0) return &.{};
    std.mem.sort(u64, addresses.items, {}, std.sort.asc(u64));
    var unique_len: usize = 1;
    for (addresses.items[1..]) |addr| {
        if (addr != addresses.items[unique_len - 1]) {
            addresses.items[unique_len] = addr;
            unique_len += 1;
        }
    }
    addresses.shrinkAndFree(allocator, unique_len);
    return addresses.toOwnedSlice(allocator);
}

/// Returns whether any sorted import string address falls within `[start, start + length)`.
pub fn hasImportAddressInSpan(sorted_addresses: []const u64, start: u64, length: usize) bool {
    if (length == 0 or sorted_addresses.len == 0) return false;
    const end = std.math.add(u64, start, length) catch std.math.maxInt(u64);
    const index = std.sort.lowerBound(u64, sorted_addresses, start, compareAddress);
    return index < sorted_addresses.len and sorted_addresses[index] < end;
}

/// Orders addresses for binary search in `hasImportAddressInSpan`.
fn compareAddress(address: u64, candidate: u64) std.math.Order {
    return std.math.order(address, candidate);
}

/// RVA span `[start, end)` of a PE Debug Directory payload.
pub const DebugRange = struct {
    start: u64,
    end: u64,

    fn lessThan(_: void, left: DebugRange, right: DebugRange) bool {
        return left.start < right.start;
    }
};

const DebugDirectoryEntry = extern struct {
    characteristics: u32,
    time_date_stamp: u32,
    major_version: u16,
    minor_version: u16,
    type: u32,
    size_of_data: u32,
    address_of_raw_data: u32,
    pointer_to_raw_data: u32,
};

/// Collects sorted, merged RVA spans of mapped PE Debug Directory payloads (such as CodeView PDB paths and POGO section tables).
pub fn collectDebugRanges(allocator: std.mem.Allocator, bytes: []const u8) ![]DebugRange {
    const image = readImage(bytes) catch return &.{};
    if (image.optional.number_of_rva_and_sizes <= spec.DEBUG_DIRECTORY_INDEX) return &.{};
    const directory = executable_layout.read(
        coff.ImageDataDirectory,
        image.directories,
        spec.DEBUG_DIRECTORY_INDEX * @sizeOf(coff.ImageDataDirectory),
    ) catch return &.{};
    const entry_size = @sizeOf(DebugDirectoryEntry);
    if (directory.size < entry_size) return &.{};
    const start = rvaToOffset(image, directory.virtual_address, directory.size) catch return &.{};
    const descriptors = executable_layout.region(bytes, start, directory.size) catch return &.{};

    var ranges: std.ArrayList(DebugRange) = .empty;
    errdefer ranges.deinit(allocator);

    for (0..descriptors.len / entry_size) |index| {
        const entry = executable_layout.read(
            DebugDirectoryEntry,
            descriptors,
            index * entry_size,
        ) catch break;
        if (entry.size_of_data == 0 or entry.address_of_raw_data == 0) continue;
        const range_start: u64 = entry.address_of_raw_data;
        const range_end = std.math.add(u64, range_start, entry.size_of_data) catch std.math.maxInt(u64);
        try ranges.append(allocator, .{ .start = range_start, .end = range_end });
    }

    if (ranges.items.len == 0) return &.{};
    std.mem.sort(DebugRange, ranges.items, {}, DebugRange.lessThan);
    var merged_len: usize = 1;
    for (ranges.items[1..]) |range| {
        const prev = &ranges.items[merged_len - 1];
        if (range.start <= prev.end) {
            prev.end = @max(prev.end, range.end);
        } else {
            ranges.items[merged_len] = range;
            merged_len += 1;
        }
    }
    ranges.shrinkAndFree(allocator, merged_len);
    return ranges.toOwnedSlice(allocator);
}

/// Returns whether `[start, start + length)` overlaps any PE Debug Directory payload span.
pub fn hasDebugRangeOverlap(sorted_ranges: []const DebugRange, start: u64, length: usize) bool {
    if (length == 0 or sorted_ranges.len == 0) return false;
    const end = std.math.add(u64, start, length) catch std.math.maxInt(u64);
    for (sorted_ranges) |range| {
        if (range.start >= end) break;
        if (range.end > start) return true;
    }
    return false;
}

/// Verifies the null guard, byte scan, and direct handoff to MSVC string assignment.
fn isHeapCStringWrapper(image: []const u8, address: u64, body: []const u8) !bool {
    if (body.len < HEAP_ASSIGN_OFFSET + DIRECT_CALL_SIZE or !std.mem.startsWith(u8, body, x86_constants.TEST_RDX_RDX ++ x86_constants.JE_REL32_PREFIX) or !std.mem.startsWith(u8, body[HEAP_SETUP_OFFSET..], HEAP_C_STRING_SETUP) or !std.mem.startsWith(u8, body[HEAP_SCAN_OFFSET..], HEAP_C_STRING_SCAN)) return false;

    const guard = decoder.decode(body[HEAP_NULL_JUMP_OFFSET..], address + HEAP_NULL_JUMP_OFFSET) catch return false;
    const on_null = (try codeAt(image, guard.branch_target orelse return false)) orelse return false;
    if (on_null[0] != x86_constants.RET_NEAR_OPCODE) return false;
    return (try callsWithPrefix(
        image,
        address,
        body,
        HEAP_ALLOCATE_OFFSET,
        HEAP_C_STRING_ALLOCATOR,
    )) and try callsWithPrefix(
        image,
        address,
        body,
        HEAP_ASSIGN_OFFSET,
        STRING_ASSIGN_PREFIX,
    );
}

/// Checks that a relative call resolves to a file-backed function with the expected instructions.
fn callsWithPrefix(
    image: []const u8,
    address: u64,
    body: []const u8,
    offset: usize,
    prefix: []const u8,
) !bool {
    const rva = directCallTarget(body, address, offset) orelse return false;
    const target = (try codeAt(image, rva)) orelse return false;
    return std.mem.startsWith(u8, target, prefix);
}

/// Verifies that the measured C-string length reaches an explicit-length routine via the tail jump.
fn isCStringLengthWrapper(bytes: []const u8, address: u64, body: []const u8) !bool {
    if (!std.mem.startsWith(u8, body, C_STRING_LENGTH_LOOP)) return false;
    const jump_offset = C_STRING_LENGTH_LOOP.len - x86_constants.JMP_REL32_PREFIX.len;
    const jump = decoder.decode(body[jump_offset..], address + jump_offset) catch return false;
    if (jump.flow != .jump or jump.length != 5) return false;
    const target = jump.branch_target orelse return false;
    const consumer = (try codeAt(bytes, target)) orelse return false;
    return std.mem.startsWith(u8, consumer, STRING_ASSIGN_PREFIX) or std.mem.startsWith(u8, consumer, STRING_APPEND_PREFIX) or try isLengthConstructor(bytes, target);
}

/// Verifies that the stream write is reachable with the pointer and length from the NUL scan.
fn isCStringStream(body: []const u8, address: u64) bool {
    if (!std.mem.startsWith(u8, body, C_STRING_STREAM_PREFIX)) return false;
    const window = 2048;
    const code = body[0..@min(body.len, window)];
    var pending: std.StaticBitSet(2 * window) = .empty;
    var visited: std.StaticBitSet(2 * window) = .empty;
    pending.set(C_STRING_STREAM_PREFIX.len);
    const measured = Gpr.maskOf(&.{ .r14, .r15 });
    var found_write = false;
    while (pending.findFirstSet()) |state| {
        pending.unset(state);
        const offset = state % window;
        if (offset >= code.len or visited.isSet(state)) continue;
        visited.set(state);
        const rest = code[offset..];
        const clobbered = state >= window;
        if (rest.len >= C_STRING_STREAM_WRITE.len + @sizeOf(i32) and std.mem.startsWith(u8, rest, C_STRING_STREAM_WRITE)) {
            if (clobbered) return false;
            found_write = true;
            continue;
        }
        const step = decoder.decode(rest, address + offset) catch return false;
        const state_base: usize = if (clobbered or step.effects.registers_written & measured != 0) window else 0;
        switch (step.flow) {
            .conditional, .jump => {
                const target = step.branch_target orelse return false;
                if (target < address + C_STRING_STREAM_PREFIX.len or target - address >= code.len) return false;
                pending.set(state_base + @as(usize, @intCast(target - address)));
            },
            else => {},
        }
        if (step.flow == .next or step.flow == .conditional or step.flow == .call) {
            const next = offset + step.length;
            if (next >= code.len) return false;
            pending.set(state_base + next);
        }
    }
    return found_write;
}

const R8_TREE_LABEL_COPY =
    "\x49\xff\xc0" ++ // inc r8
    "\x41\x38\x04\x28" ++ // cmp BYTE PTR [r8 + rbp], al
    "\x75\xf7" ++ // jne -9
    "\x48\x8b\xd5" ++ // mov rdx, rbp
    "\x48\x8d\x4c\x24\x40"; // lea rcx, [rsp+0x40]

/// Recognizes an R8 UI label wrapper that scans NUL into R8 and constructs `[rsp+0x40]`.
fn isR8StringTreeLabelWrapper(bytes: []const u8, address: u64, body: []const u8) !bool {
    const mov_rbp_r8 = "\x49\x8b\xe8"; // mov rbp, r8
    const xor_eax_eax = "\x33\xc0"; // xor eax, eax
    const mov_rdi_neg1 = "\x48\xc7\xc7\xff\xff\xff\xff"; // mov rdi, -1
    const mov_r8_rdi = "\x4c\x8b\xc7"; // mov r8, rdi
    const mov_r8_neg1 = "\x49\xc7\xc0\xff\xff\xff\xff"; // mov r8, -1
    const or_r8_neg1 = "\x49\x83\xc8\xff"; // or r8, -1
    if (body.len < 0x80) return false;
    var cursor: usize = 0;
    var r8_has_incoming = true;
    var rbp_has_r8 = false;
    var al_is_zero = false;
    var rdi_is_neg1 = false;
    var r8_is_neg1 = false;
    while (cursor < 0x78 and cursor < body.len) {
        if (rbp_has_r8 and al_is_zero and r8_is_neg1 and cursor + R8_TREE_LABEL_COPY.len + DIRECT_CALL_SIZE <= body.len and std.mem.startsWith(u8, body[cursor..], R8_TREE_LABEL_COPY)) {
            const call_pos = cursor + R8_TREE_LABEL_COPY.len;
            if (body[call_pos] != x86_constants.CALL_REL32_OPCODE) return false;
            const ctor_target = directCallTarget(body, address, call_pos) orelse return false;
            return try isLengthConstructor(bytes, ctor_target);
        }
        const step = decoder.decode(body[cursor..], address + cursor) catch return false;
        if (step.flow != .next) return false;
        const slice = body[cursor..][0..step.length];

        const is_mov_rbp_r8 = r8_has_incoming and !rbp_has_r8 and slice.len == mov_rbp_r8.len and std.mem.eql(u8, slice, mov_rbp_r8);
        if (rbp_has_r8 and step.effects.registers_read & Gpr.rbp.mask() != 0) return false;
        if (r8_has_incoming and !is_mov_rbp_r8 and step.effects.registers_read & Gpr.r8.mask() != 0) return false;

        if (is_mov_rbp_r8) {
            rbp_has_r8 = true;
        } else if (step.effects.registers_written & Gpr.rbp.mask() != 0) {
            rbp_has_r8 = false;
        }

        if (slice.len == xor_eax_eax.len and std.mem.eql(u8, slice, xor_eax_eax)) {
            al_is_zero = true;
        } else if (step.effects.registers_written & Gpr.rax.mask() != 0) {
            al_is_zero = false;
        }

        if (slice.len == mov_rdi_neg1.len and std.mem.eql(u8, slice, mov_rdi_neg1)) {
            rdi_is_neg1 = true;
        } else if (step.effects.registers_written & Gpr.rdi.mask() != 0) {
            rdi_is_neg1 = false;
        }

        if ((rdi_is_neg1 and slice.len == mov_r8_rdi.len and std.mem.eql(u8, slice, mov_r8_rdi)) or (slice.len == mov_r8_neg1.len and std.mem.eql(u8, slice, mov_r8_neg1)) or (slice.len == or_r8_neg1.len and std.mem.eql(u8, slice, or_r8_neg1))) {
            r8_is_neg1 = true;
            r8_has_incoming = false;
        } else if (step.effects.registers_written & Gpr.r8.mask() != 0) {
            r8_is_neg1 = false;
            r8_has_incoming = false;
        }
        cursor += step.length;
    }
    return false;
}

/// Returns whether `target` is a comparison or protected consumer callee (`memcmp`, `std::string::operator==`, `std::string::find`, zlib).
pub fn isProtectedImmediateCallee(bytes: []const u8, target: u64) !bool {
    const body = (try codeAt(bytes, target)) orelse return false;
    return isRdxMemcmpThunk(bytes, target, body) or isRdxStringEquals(bytes, target, body) or isRdxZlibErrorHandler(body) or std.mem.startsWith(u8, body, STRING_FIND_PREFIX);
}

/// Recognizes a `jmp QWORD PTR [rip+disp32]` IAT thunk to `VCRUNTIME140.dll!memcmp`.
fn isRdxMemcmpThunk(bytes: []const u8, address: u64, body: []const u8) bool {
    if (body.len < 6 or body[0] != 0xff or body[1] != 0x25) return false;
    const disp = std.mem.readInt(i32, body[2..6], .little);
    const slot_u64: u64 = @bitCast(@as(i64, @intCast(address + 6)) + disp);
    const slot = std.math.cast(u32, slot_u64) orelse return false;
    return isNamedImport(bytes, slot, "VCRUNTIME140.dll", "memcmp");
}

const STRING_EQUALS_PREFIX =
    "\x48\x83\xec\x28" ++ // sub rsp, 0x28
    "\x48\xc7\xc0\xff\xff\xff\xff" ++ // mov rax, -1
    "\x0f\x1f\x44\x00\x00" ++ // nop DWORD PTR [rax+rax*1+0x0]
    "\x48\xff\xc0" ++ // inc rax
    "\x80\x3c\x02\x00" ++ // cmp BYTE PTR [rdx+rax*1], 0x0
    "\x75\xf7" ++ // jne -9
    "\x48\x83\x79\x18\x0f" ++ // cmp QWORD PTR [rcx+0x18], 0xf
    "\x4c\x8b\x41\x10" ++ // mov r8, QWORD PTR [rcx+0x10]
    "\x76\x03" ++ // jbe +3
    "\x48\x8b\x09" ++ // mov rcx, QWORD PTR [rcx]
    "\x4c\x3b\xc0" ++ // cmp r8, rax
    "\x75\x10"; // jne +16

/// Recognizes MSVC `std::string::operator==(const std::string&, const char*)` taking RDX.
fn isRdxStringEquals(bytes: []const u8, address: u64, body: []const u8) bool {
    if (body.len < STRING_EQUALS_PREFIX.len + DIRECT_CALL_SIZE or !std.mem.startsWith(u8, body, STRING_EQUALS_PREFIX)) return false;
    const call_target = directCallTarget(body, address, STRING_EQUALS_PREFIX.len) orelse return false;
    const thunk = (codeAt(bytes, call_target) catch return false) orelse return false;
    return isRdxMemcmpThunk(bytes, call_target, thunk);
}

const ZLIB_ERROR_SWITCH =
    "\x48\x8b\xfa" ++ // mov rdi, rdx
    "\x8b\xd1" ++ // mov edx, ecx
    "\x8d\x41\x06" ++ // lea eax, [rcx+0x6]
    "\x83\xf8\x08" ++ // cmp eax, 0x8
    "\x77"; // ja rel8

/// Recognizes the zlib status-code error handler taking a fallback literal in RDX.
fn isRdxZlibErrorHandler(body: []const u8) bool {
    if (body.len < 0x38) return false;
    return std.mem.indexOf(u8, body[0..0x38], ZLIB_ERROR_SWITCH) != null;
}

const STRING_INSERT_PREFIX =
    "\x48\x89\x5c\x24\x18" ++ // mov QWORD PTR [rsp+0x18], rbx
    "\x48\x89\x74\x24\x20" ++ // mov QWORD PTR [rsp+0x20], rsi
    "\x57" ++ // push rdi
    "\x48\x83\xec\x30" ++ // sub rsp, 0x30
    "\x49\x8b\xf0" ++ // mov rsi, r8
    "\x49\x8b\xd9" ++ // mov rbx, r9
    "\x4c\x8b\x41\x10" ++ // mov r8, QWORD PTR [rcx+0x10]
    "\x48\x8b\xf9" ++ // mov rdi, rcx
    "\x4c\x3b\xc2"; // cmp r8, rdx

/// Recognizes MSVC `std::string::insert(pos, ptr, count)` taking the string pointer in R8.
fn isR8StringInsert(body: []const u8) bool {
    return std.mem.startsWith(u8, body, STRING_INSERT_PREFIX);
}

/// Recognizes Win64 `errorlog_string(const char*)` taking a NUL-terminated pointer in RCX.
fn isRcxCStringLogger(bytes: []const u8, address: u64, body: []const u8) !bool {
    const test_rcx_je = "\x48\x85\xc9\x0f\x84"; // test rcx, rcx; je rel32
    if (!std.mem.startsWith(u8, body, test_rcx_je)) return false;
    const strings = stringSection(bytes) catch return false;
    var cursor: usize = test_rcx_je.len + @sizeOf(i32);
    var saw_rdi_copy = false;
    var saw_errorlog = false;
    for (0..32) |_| {
        if (cursor >= body.len) break;
        const step = decoder.decode(body[cursor..], address + cursor) catch break;
        if (step.length == 3 and std.mem.eql(u8, body[cursor..][0..3], "\x48\x8b\xf9")) {
            saw_rdi_copy = true;
        }
        if (step.rip_relative_address) |target| {
            if (target >= strings.address and target - strings.address < strings.size) {
                const offset = strings.offset + @as(usize, @intCast(target - strings.address));
                const log_name = "errorlog.txt\x00";
                if (offset + log_name.len <= bytes.len and std.mem.eql(u8, bytes[offset..][0..log_name.len], log_name)) {
                    saw_errorlog = true;
                }
            }
        }
        if (step.flow == .ret or step.flow == .jump) break;
        if (step.flow == .stop) {
            // Skip past abort/int3 padding if aligned or followed by the continuation block.
            cursor += step.length;
            continue;
        }
        cursor += step.length;
    }
    return saw_rdi_copy and saw_errorlog;
}

/// Maps a forward jump target within the same code window to a file-relative cursor.
pub fn forwardCodeOffset(
    source: u64,
    code: []const u8,
    cursor: usize,
    target: u64,
    mapped: []const u8,
) ?usize {
    if (target <= source + cursor or target - source >= code.len) return null;
    const next: usize = @intCast(target - source);
    return if (mapped.ptr == code[next..].ptr) next else null;
}

/// Returns whether the source reaches a recognized C-string consumer, using `cache` when provided.
pub fn usesNullTerminatorCached(
    cache: ?*CStringClassificationCache,
    allocator: ?std.mem.Allocator,
    bytes: []const u8,
    source: u64,
    code: []const u8,
) !bool {
    return try classifyCStringPathCached(
        cache,
        allocator,
        bytes,
        source,
        code,
    ) == .recognized;
}

/// Returns whether the source reaches a recognized C-string consumer.
pub fn usesNullTerminator(bytes: []const u8, source: u64, code: []const u8) !bool {
    return try classifyCStringPath(bytes, source, code) == .recognized;
}

test "pe: shortens a recognized C string only if RDX is untouched" {
    const pe_fixture = @import("pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    const body = C_STRING_LENGTH_LOOP ++ "\x00\x00\x00\x00" ++ STRING_ASSIGN_PREFIX;
    for ([_]bool{ false, true }) |uses_rdx| {
        var bytes: [768]u8 = undefined;
        const consumer = try pe_fixture.buildPaddingCandidate(&bytes, body, false);
        if (uses_rdx) {
            // Replace the length move with a read through RDX and three NOPs.
            @memcpy(bytes[consumer - 11 ..][0..6], "\x8a\x02\x90\x90\x90\x90");
        }
        const stats = try patch_executable.patch(std.testing.allocator, &bytes, "Hello,Hi");
        try std.testing.expectEqual(@as(usize, if (uses_rdx) 0 else 1), stats.shortened_without_spaces);
        try std.testing.expectEqualSlices(u8, if (uses_rdx) "Hi   \x00" else "Hi\x00\x00\x00\x00", bytes[512..518]);
    }
}

test "pe: relocates strings passed to a heap wrapper only with the verified NUL scan and assignment" {
    const pe_fixture = @import("pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    const allocator = std.testing.allocator;
    const call = x86_constants.CALL_REL32_PREFIX ++ "\x00\x00\x00\x00";
    const wrapper =
        x86_constants.TEST_RDX_RDX ++ x86_constants.JE_REL32_PREFIX ++ "\x00\x00\x00\x00" ++
        HEAP_C_STRING_SETUP ++ call ++ HEAP_C_STRING_SCAN ++ call;
    const null_return = wrapper.len;
    const allocator_target = null_return + 1;
    const assignment_target = allocator_target + HEAP_C_STRING_ALLOCATOR.len;

    for ([_]enum { verified, wrong_scan, wrong_assignment }{ .verified, .wrong_scan, .wrong_assignment }) |shape| {
        var body = (wrapper ++ "\xc3" ++ HEAP_C_STRING_ALLOCATOR ++ STRING_ASSIGN_PREFIX).*;
        std.mem.writeInt(i32, body[HEAP_SETUP_OFFSET - 4 ..][0..4], null_return - HEAP_SETUP_OFFSET, .little);
        std.mem.writeInt(i32, body[HEAP_ALLOCATE_OFFSET + 1 ..][0..4], allocator_target - HEAP_SCAN_OFFSET, .little);
        const target = if (shape == .wrong_assignment) allocator_target else assignment_target;
        std.mem.writeInt(i32, body[HEAP_ASSIGN_OFFSET + 1 ..][0..4], @intCast(target - wrapper.len), .little);
        if (shape == .wrong_scan) body[HEAP_ASSIGN_OFFSET - 7] ^= 1;

        var original: [1024]u8 = undefined;
        _ = try pe_fixture.buildPaddingCandidate(&original, &body, false);
        try pe_fixture.setImageAlignments(&original);
        const result = try patch_executable.patchWithRelocation(
            allocator,
            &original,
            "Hello,Longer text for the heap object",
        );
        defer if (result.expanded_image) |output| allocator.free(output);
        try std.testing.expectEqual(@as(usize, if (shape == .verified) 1 else 0), result.stats.relocated);
    }
}

test "pe: relocates a concatenation prefix only when the measured length reaches memcpy" {
    const pe_fixture = @import("pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    const allocator = std.testing.allocator;
    const call = x86_constants.CALL_REL32_PREFIX ++ "\x00\x00\x00\x00";
    const body = C_STRING_CONCAT_SCAN ++ "\x00\x00\x00\x00" ++ C_STRING_CONCAT_ALLOCATE ++ call ++
        C_STRING_CONCAT_PREFIX_COPY ++ call ++ C_STRING_CONCAT_SUFFIX_COPY ++ call ++ C_STRING_CONCAT_RETURN;
    const thunk = x86_constants.JMP_INDIRECT_RIP_PREFIX ++ "\x00\x00\x00\x00";
    const shapes = [_]enum { verified, wrong_copy_length, wrong_import }{
        .verified,
        .wrong_copy_length,
        .wrong_import,
    };
    for (shapes) |shape| {
        var consumer = (body ++ thunk ++ C_STRING_CONCAT_ALLOCATOR).*;
        std.mem.writeInt(i32, consumer[C_STRING_CONCAT_SCAN.len..][0..4], CONCAT_END - CONCAT_CAPACITY_OFFSET, .little);
        std.mem.writeInt(i32, consumer[CONCAT_ALLOCATE_OFFSET + 1 ..][0..4], body.len +
            thunk.len - CONCAT_PREFIX_OFFSET, .little);
        std.mem.writeInt(i32, consumer[CONCAT_FIRST_COPY_OFFSET +
            1 ..][0..4], body.len - CONCAT_SUFFIX_OFFSET, .little);
        std.mem.writeInt(i32, consumer[CONCAT_SECOND_COPY_OFFSET +
            1 ..][0..4], body.len - CONCAT_RETURN_OFFSET, .little);
        if (shape == .wrong_copy_length) consumer[CONCAT_PREFIX_OFFSET + 7] ^= 1;

        var original: [1152]u8 = undefined;
        const consumer_offset = try pe_fixture.buildPaddingCandidate(&original, &consumer, false);
        try pe_fixture.setImageAlignments(&original);
        const slot = try pe_fixture.addRuntimeImport(&original, if (shape == .wrong_import) "memmove" else "memcpy");
        const code = (try codeAt(&original, 0x1000)).?;
        const text_file_offset = @intFromPtr(code.ptr) - @intFromPtr(&original);
        const thunk_address = 0x1000 + consumer_offset - text_file_offset + body.len;
        std.mem.writeInt(i32, original[consumer_offset + body.len +
            2 ..][0..4], @intCast(slot - thunk_address - thunk.len), .little);

        const result = try patch_executable.patchWithRelocation(allocator, &original, "Hello,A much longer prefix");
        defer if (result.expanded_image) |output| allocator.free(output);
        try std.testing.expectEqual(@as(usize, if (shape == .verified) 1 else 0), result.stats.relocated);
    }
}

/// Placement offsets and virtual addresses for an appended PE translation section.
pub const TranslationLayout = struct {
    header_offset: usize,
    section_offset: usize,
    raw_offset: u32,
    address: u32,
    has_code_header: bool = false,
};

/// Locates room for an appended read-only section without moving existing bytes.
pub fn translationLayout(bytes: []const u8) !?TranslationLayout {
    const image = try readImage(bytes);
    const optional = image.optional;
    if (optional.file_alignment == 0 or optional.section_alignment == 0 or !std.math.isPowerOfTwo(optional.file_alignment) or !std.math.isPowerOfTwo(optional.section_alignment) or optional.section_alignment < spec.MIN_SECTION_ALIGNMENT or optional.section_alignment < optional.file_alignment) return null;

    const directory_size = @sizeOf(coff.ImageDataDirectory);
    if (optional.number_of_rva_and_sizes > spec.SECURITY_DIRECTORY_INDEX) {
        const security = try executable_layout.read(
            coff.ImageDataDirectory,
            image.directories,
            spec.SECURITY_DIRECTORY_INDEX * directory_size,
        );
        if (security.virtual_address != 0 or security.size != 0) return null;
    }

    const stride = @sizeOf(coff.SectionHeader);
    const header_offset = @as(usize, try executable_layout.read(u32, bytes, coff.pe_pointer_offset)) +
        coff.pe_signature.len;
    const section_offset = @intFromPtr(image.sections.ptr) - @intFromPtr(bytes.ptr) + image.sections.len;
    const header = try executable_layout.read(coff.Header, bytes, header_offset);
    if (header.number_of_sections >= spec.MAX_IMAGE_SECTIONS or section_offset + stride > optional.size_of_headers or std.mem.indexOfNone(u8, bytes[section_offset..][0..stride], &.{0}) != null) return null;

    var virtual_end: u64 = optional.size_of_image;
    for (0..image.sections.len / stride) |index| {
        const entry = try executable_layout.read(coff.SectionHeader, image.sections, index * stride);
        if (std.mem.eql(u8, &entry.name, spec.TRANSLATION_SECTION_NAME) or std.mem.eql(u8, &entry.name, spec.COPY_CODE_SECTION_NAME)) return null;
        if (entry.size_of_raw_data != 0) {
            if (entry.pointer_to_raw_data < optional.size_of_headers) return null;
            _ = try executable_layout.region(bytes, entry.pointer_to_raw_data, entry.size_of_raw_data);
        }
        virtual_end = @max(virtual_end, @as(u64, entry.virtual_address) +
            @max(entry.virtual_size, entry.size_of_raw_data));
    }
    return .{
        .header_offset = header_offset,
        .section_offset = section_offset,
        .raw_offset = alignField(bytes.len, optional.file_alignment) orelse return null,
        .address = alignField(virtual_end, optional.section_alignment) orelse return null,
        .has_code_header = header.number_of_sections + 1 < spec.MAX_IMAGE_SECTIONS and section_offset + 2 * stride <= optional.size_of_headers and std.mem.indexOfNone(u8, bytes[section_offset + stride ..][0..stride], &.{0}) == null,
    };
}

/// Aligns an extent and checks that it still fits in a PE header field.
fn alignField(value: u64, alignment: u32) ?u32 {
    if (value > std.math.maxInt(u32)) return null;
    return std.math.cast(u32, std.mem.alignForward(u64, value, alignment));
}

/// Appends the payload and updates the COFF and optional headers.
pub fn addTranslationSection(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    layout: TranslationLayout,
    payload: []const u8,
) ![]u8 {
    return (try addTranslationSections(
        allocator,
        bytes,
        layout,
        payload,
        0,
    )).bytes;
}

/// Appends read-only text data and an optional separately executable code section.
pub fn addTranslationSections(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    layout: TranslationLayout,
    payload: []const u8,
    code_size: usize,
) !struct { bytes: []u8, code: ?executable_layout.Section } {
    const optional_offset = layout.header_offset + @sizeOf(coff.Header);
    var header = try executable_layout.read(coff.Header, bytes, layout.header_offset);
    var optional = try executable_layout.read(OptionalHeader, bytes, optional_offset);
    const raw_size = alignField(payload.len, optional.file_alignment) orelse return error.InvalidExecutable;
    optional.size_of_image = alignField(@as(u64, layout.address) +
        raw_size, optional.section_alignment) orelse return error.InvalidExecutable;
    optional.standard.size_of_initialized_data = try std.math.add(
        u32,
        optional.standard.size_of_initialized_data,
        raw_size,
    );
    optional.checksum = 0;
    header.number_of_sections += 1;
    var output_size = try std.math.add(u32, layout.raw_offset, raw_size);
    const code: ?executable_layout.Section = if (code_size == 0) null else code: {
        if (!layout.has_code_header) return error.InvalidExecutable;
        const section: executable_layout.Section = .{
            .offset = output_size,
            .size = code_size,
            .address = optional.size_of_image,
        };
        const code_raw_size = alignField(code_size, optional.file_alignment) orelse return error.InvalidExecutable;
        output_size = try std.math.add(u32, output_size, code_raw_size);
        optional.size_of_image = alignField(section.address + code_raw_size, optional.section_alignment) orelse
            return error.InvalidExecutable;
        optional.standard.size_of_code = try std.math.add(u32, optional.standard.size_of_code, code_raw_size);
        header.number_of_sections += 1;
        break :code section;
    };
    const result = try allocator.alloc(u8, output_size);
    @memcpy(result[0..bytes.len], bytes);
    @memset(result[bytes.len..], 0);
    @memcpy(result[layout.raw_offset..][0..payload.len], payload);
    executable_layout.write(coff.Header, result, layout.header_offset, header);
    executable_layout.write(OptionalHeader, result, optional_offset, optional);
    var entry = std.mem.zeroes(coff.SectionHeader);
    entry.name = spec.TRANSLATION_SECTION_NAME.*;
    entry.virtual_size = @intCast(payload.len);
    entry.virtual_address = layout.address;
    entry.size_of_raw_data = raw_size;
    entry.pointer_to_raw_data = layout.raw_offset;
    entry.flags.CNT_INITIALIZED_DATA = true;
    entry.flags.MEM_READ = true;
    executable_layout.write(coff.SectionHeader, result, layout.section_offset, entry);
    if (code) |section| {
        var code_entry = std.mem.zeroes(coff.SectionHeader);
        code_entry.name = spec.COPY_CODE_SECTION_NAME.*;
        code_entry.virtual_size = @intCast(section.size);
        code_entry.virtual_address = @intCast(section.address);
        code_entry.size_of_raw_data = output_size - @as(u32, @intCast(section.offset));
        code_entry.pointer_to_raw_data = @intCast(section.offset);
        code_entry.flags.CNT_CODE = true;
        code_entry.flags.MEM_READ = true;
        code_entry.flags.MEM_EXECUTE = true;
        executable_layout.write(coff.SectionHeader, result, layout.section_offset +
            @sizeOf(coff.SectionHeader), code_entry);
    }
    return .{ .bytes = result, .code = code };
}

test "pe: relocates a long C-string translation into an aligned read-only section" {
    const pe_fixture = @import("pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    const allocator = std.testing.allocator;
    var original: [768]u8 = undefined;
    const wrapper = C_STRING_LENGTH_LOOP ++ "\x00\x00\x00\x00" ++ STRING_ASSIGN_PREFIX;
    _ = try pe_fixture.buildPaddingCandidate(&original, wrapper, false);
    try pe_fixture.setImageAlignments(&original);
    const layout = (try translationLayout(&original)).?;
    const before = original;
    const translation = "A much longer translation";
    const result = try patch_executable.patchWithRelocation(allocator, &original, "Hello," ++ translation);
    const output = result.expanded_image.?;
    defer allocator.free(output);
    try std.testing.expectEqual(@as(usize, 1), result.stats.relocated);
    try std.testing.expectEqualSlices(u8, &before, &original);
    try std.testing.expectEqualSlices(u8, "Hello\x00", output[512..518]);
    try std.testing.expectEqualSlices(u8, translation ++ "\x00", output[layout.raw_offset..][0 .. translation.len + 1]);
    const entry = try executable_layout.read(coff.SectionHeader, output, layout.section_offset);
    try std.testing.expectEqualSlices(u8, spec.TRANSLATION_SECTION_NAME, &entry.name);
    try std.testing.expectEqual(@as(u32, 512), entry.size_of_raw_data);
    try std.testing.expect(entry.flags.MEM_READ and !entry.flags.MEM_WRITE and !entry.flags.MEM_EXECUTE);
    const lea = try decoder.decode(output[652..], 0x100c);
    try std.testing.expectEqual(@as(?u64, layout.address), lea.rip_relative_address);
    try std.testing.expectEqual(@as(?TranslationLayout, null), try translationLayout(output));
}

test "pe: relocates C strings on independent paths to a single consumer" {
    const pe_fixture = @import("pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    const allocator = std.testing.allocator;
    var bytes: [768]u8 = undefined;
    try pe_fixture.buildJoinedStringCalls(&bytes, C_STRING_LENGTH_LOOP ++ "\x00\x00\x00\x00" ++ STRING_ASSIGN_PREFIX);
    const result = try patch_executable.patchWithRelocation(
        allocator,
        &bytes,
        "Hello,Hello there friend\nOther,Other longer text",
    );
    const output = result.expanded_image.?;
    defer allocator.free(output);
    try std.testing.expectEqual(@as(usize, 2), result.stats.relocated);
    try std.testing.expectEqualSlices(u8, bytes[649..655], output[649..655]);
    try std.testing.expectEqualSlices(u8, bytes[664..673], output[664..673]);
}

test "pe: stream consumer must pass the measured length to its write" {
    const pe_fixture = @import("pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    const write_offset = 0x10d;
    const body_size = write_offset + C_STRING_STREAM_WRITE.len + @sizeOf(i32);
    var body: [body_size]u8 = @splat(x86_constants.NOP_OPCODE);
    @memcpy(body[0..C_STRING_STREAM_PREFIX.len], C_STRING_STREAM_PREFIX);
    @memcpy(body[write_offset..][0..C_STRING_STREAM_WRITE.len], C_STRING_STREAM_WRITE);
    try std.testing.expect(isCStringStream(&body, 0x1000));
    var early_return = body;
    early_return[C_STRING_STREAM_PREFIX.len] = x86_constants.RET_NEAR_OPCODE;
    try std.testing.expect(!isCStringStream(&early_return, 0x1000));
    var overwritten = body;
    const clear_length = "\x45\x31\xf6"; // xor r14d, r14d
    @memcpy(overwritten[C_STRING_STREAM_PREFIX.len..][0..clear_length.len], clear_length);
    try std.testing.expect(!isCStringStream(&overwritten, 0x1000));
    var detour: [640]u8 = @splat(x86_constants.NOP_OPCODE);
    @memcpy(detour[0..body.len], &body);
    const split = C_STRING_STREAM_PREFIX.len;
    @memcpy(detour[split..][0..x86_constants.JE_REL32_PREFIX.len], x86_constants.JE_REL32_PREFIX);
    std.mem.writeInt(i32, detour[split + 2 ..][0..4], 576 - (split + 6), .little);
    @memcpy(detour[576..][0..clear_length.len], clear_length);
    try encoder.writeNearJump(detour[579..][0..5], 0x1000 + 579, 0x1000 + write_offset);
    try std.testing.expect(!isCStringStream(&detour, 0x1000));
    try std.testing.expect(!isCStringStream(detour[0..512], 0x1000));
    for ([_]bool{ true, false }) |matches| {
        var bytes: [1024]u8 = undefined;
        _ = try pe_fixture.buildPaddingCandidate(&bytes, &body, false);
        const stats = try patch_executable.patch(std.testing.allocator, &bytes, "Hello,Hi");
        try std.testing.expectEqual(@as(usize, if (matches) 1 else 0), stats.shortened_without_spaces);
        body[write_offset + 8] ^= 1;
    }
}

const EXCEPTION_DIRECTORY_INDEX = 3;
const RUNTIME_FUNCTION_SIZE = 3 * @sizeOf(u32);

/// Reads the sorted AMD64 runtime function table.
fn exceptionTable(bytes: []const u8, image: Image) ![]const u8 {
    if (image.optional.number_of_rva_and_sizes <= EXCEPTION_DIRECTORY_INDEX) return &.{};
    const directory = try executable_layout.read(
        coff.ImageDataDirectory,
        image.directories,
        EXCEPTION_DIRECTORY_INDEX * @sizeOf(coff.ImageDataDirectory),
    );
    if (directory.size == 0) return &.{};
    if (directory.size % RUNTIME_FUNCTION_SIZE != 0) return error.InvalidExecutable;
    const offset = try rvaToOffset(image, directory.virtual_address, directory.size);
    return executable_layout.region(bytes, offset, directory.size);
}

/// Locates the runtime function record that covers the given RVA.
fn runtimeFunction(records: []const u8, address: u64) ?*const [RUNTIME_FUNCTION_SIZE]u8 {
    var low: usize = 0;
    var high = records.len / RUNTIME_FUNCTION_SIZE;
    while (low < high) {
        const mid = low + (high - low) / 2;
        const record = records[mid * RUNTIME_FUNCTION_SIZE ..][0..RUNTIME_FUNCTION_SIZE];
        const start = std.mem.readInt(u32, record[0..4], .little);
        const end = std.mem.readInt(u32, record[4..8], .little);
        if (address < start) {
            high = mid;
        } else if (address >= end) {
            low = mid + 1;
        } else {
            return record;
        }
    }
    return null;
}

/// Resolves the start of the AMD64 runtime function containing an RVA.
pub fn functionStart(bytes: []const u8, address: u64) !?u32 {
    const record = runtimeFunction(try exceptionTable(bytes, try readImage(bytes)), address) orelse return null;
    return std.mem.readInt(u32, record[0..4], .little);
}

/// Resolves the `[begin, end)` RVA bounds of the AMD64 runtime function containing `address`.
pub fn runtimeFunctionBounds(bytes: []const u8, address: u64) !?struct { begin: u64, end: u64 } {
    const record = runtimeFunction(try exceptionTable(bytes, try readImage(bytes)), address) orelse return null;
    const begin = std.mem.readInt(u32, record[0..4], .little);
    const end = std.mem.readInt(u32, record[4..8], .little);
    if (end <= begin) return null;
    return .{ .begin = begin, .end = end };
}

/// Estimates `[begin, end)` RVA bounds for a leaf PE function entry without `.pdata` unwind info.
pub fn leafFunctionBoundsAt(
    bytes: []const u8,
    entry_rva: u64,
) executable_layout.FormatError!?struct { begin: u64, end: u64 } {
    const section = (try codeSectionAt(bytes, entry_rva)) orelse return null;
    const code = try executable_layout.region(bytes, section.offset, section.size);
    const bounds = branch_index.scanForwardFunctionBounds(code, section.address, entry_rva);
    return .{ .begin = bounds.begin, .end = bounds.end };
}

/// Address span of a PE stub or code region with optional secondary entry and unwind allowance.
pub const StubRange = struct {
    origin: u64,
    second_entry: ?u64 = null,
    offset: usize,
    size: usize,
    allow_handlers: bool = false,

    /// Sorts runtime entries in increasing order of stub RVA.
    pub fn lessThan(_: void, left: StubRange, right: StubRange) bool {
        return left.offset < right.offset;
    }
};

/// Resolves `rbp - rsp` at `address` from the AMD64 unwind info when `rbp` is the frame register.
pub fn framePointerOffset(bytes: []const u8, address: u64) !?i64 {
    const image = try readImage(bytes);
    const table = try exceptionTable(bytes, image);
    const record = runtimeFunction(table, address) orelse return null;
    const unwind = try unwindHeader(bytes, image, record);
    const start = std.mem.readInt(u32, record[0..4], .little);
    const prologue_end = @as(u64, start) + unwind[1];
    if ((unwind[0] & 0x07) != 1 or (unwind[0] & 0x20) != 0 or address < prologue_end) return null;
    if ((unwind[3] & 0x0f) != Gpr.rbp.slot()) return null;
    return @as(i64, unwind[3] >> 4) * 16;
}

/// Checks that the original frame is established at every entry to a stack-neutral stub.
pub fn supportsStubFrame(bytes: []const u8, origin: u64, second_entry: ?u64) !bool {
    return supportsStubFrameWithOptions(bytes, origin, second_entry, false);
}

/// Checks that the original frame is established, optionally allowing EH/unwind handlers for non-calling stubs.
pub fn supportsStubFrameWithOptions(
    bytes: []const u8,
    origin: u64,
    second_entry: ?u64,
    allow_handlers: bool,
) !bool {
    const image = try readImage(bytes);
    const table = try exceptionTable(bytes, image);
    const record = runtimeFunction(table, origin);
    if (second_entry) |second| {
        if (runtimeFunction(table, second) != record) return false;
    }
    const original = record orelse return true;
    const unwind = try unwindHeader(bytes, image, original);
    const start = std.mem.readInt(u32, original[0..4], .little);
    const prologue_end = @as(u64, start) + unwind[1];
    // A chained frame does not remap handler scopes to the stub RIP.
    // Reject pre-existing chains always, and reject handlers when the stub can raise exceptions.
    const flags_ok = if (allow_handlers) (unwind[0] & 0x27) == 1 else unwind[0] == 1;
    return flags_ok and origin >= prologue_end and (second_entry orelse origin) >= prologue_end;
}

/// Reads the fixed header of an AMD64 UNWIND_INFO record.
fn unwindHeader(bytes: []const u8, image: Image, record: *const [RUNTIME_FUNCTION_SIZE]u8) ![]const u8 {
    const unwind_rva = std.mem.readInt(u32, record[8..12], .little);
    const offset = try rvaToOffset(image, unwind_rva, 4);
    return executable_layout.region(bytes, offset, 4);
}

/// Appends chain records and a replacement exception table for stack-neutral PE stubs.
pub fn addTranslationSectionsWithUnwind(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    layout: TranslationLayout,
    payload: []const u8,
    code_size: usize,
    stubs: []const StubRange,
) !struct { bytes: []u8, code: ?executable_layout.Section } {
    const image = try readImage(bytes);
    const table = try exceptionTable(bytes, image);
    if (stubs.len == 0 or table.len == 0) {
        const result = try addTranslationSections(
            allocator,
            bytes,
            layout,
            payload,
            code_size,
        );
        return .{ .bytes = result.bytes, .code = result.code };
    }
    var data: std.ArrayList(u8) = .empty;
    defer data.deinit(allocator);
    try data.appendSlice(allocator, payload);
    const aligned = try std.math.add(usize, data.items.len, 3) & ~@as(usize, 3);
    try data.appendNTimes(allocator, 0, aligned - data.items.len);
    const chain_size = 4 + RUNTIME_FUNCTION_SIZE;
    var entries: std.ArrayList(RuntimeStub) = .empty;
    defer entries.deinit(allocator);
    for (stubs) |stub| {
        if (!try supportsStubFrameWithOptions(
            bytes,
            stub.origin,
            stub.second_entry,
            stub.allow_handlers,
        )) return error.UnsupportedStubFrame;
        const record = runtimeFunction(table, stub.origin) orelse continue;
        const unwind = try unwindHeader(bytes, image, record);
        const chain_rva = std.math.cast(u32, @as(u64, layout.address) + data.items.len) orelse
            return error.InvalidExecutable;
        const chain = try data.addManyAsSlice(allocator, chain_size);
        chain[0..4].* = .{ 1 | (4 << 3), 0, 0, unwind[3] };
        @memcpy(chain[4..][0..RUNTIME_FUNCTION_SIZE], record);
        try entries.append(allocator, .{ .offset = stub.offset, .size = stub.size, .unwind_rva = chain_rva });
    }
    if (entries.items.len == 0) {
        const result = try addTranslationSections(
            allocator,
            bytes,
            layout,
            payload,
            code_size,
        );
        return .{ .bytes = result.bytes, .code = result.code };
    }
    const directory_offset = data.items.len;
    try data.appendSlice(allocator, table);
    const appended = try data.addManyAsSlice(allocator, entries.items.len * RUNTIME_FUNCTION_SIZE);
    @memset(appended, 0);
    const result = try addTranslationSections(
        allocator,
        bytes,
        layout,
        data.items,
        code_size,
    );
    errdefer allocator.free(result.bytes);
    const code = result.code orelse return error.InvalidExecutable;
    const new_records = result.bytes[layout.raw_offset + directory_offset + table.len ..];
    var previous_end: u64 = code.address;
    for (entries.items, 0..) |entry, index| {
        if (entry.offset > code.size or entry.size > code.size - entry.offset) return error.InvalidExecutable;
        const start = code.address + entry.offset;
        const end = start + entry.size;
        if (start < previous_end) return error.InvalidExecutable;
        previous_end = end;
        const record = new_records[index * RUNTIME_FUNCTION_SIZE ..][0..RUNTIME_FUNCTION_SIZE];
        std.mem.writeInt(u32, record[0..4], @intCast(start), .little);
        std.mem.writeInt(u32, record[4..8], @intCast(end), .little);
        std.mem.writeInt(u32, record[8..12], entry.unwind_rva, .little);
    }
    const offset = layout.header_offset + @sizeOf(coff.Header) + @sizeOf(OptionalHeader) +
        EXCEPTION_DIRECTORY_INDEX * @sizeOf(coff.ImageDataDirectory);
    executable_layout.write(coff.ImageDataDirectory, result.bytes, offset, .{
        .virtual_address = @intCast(@as(u64, layout.address) + directory_offset),
        .size = @intCast(data.items.len - directory_offset),
    });
    return .{ .bytes = result.bytes, .code = result.code };
}

const RuntimeStub = struct { offset: usize, size: usize, unwind_rva: u32 };

/// Finds a named file-backed executable PE section.
pub fn namedCodeSection(bytes: []const u8, name: []const u8) !?executable_layout.Section {
    const image = try readImage(bytes);
    const stride = @sizeOf(coff.SectionHeader);
    for (0..image.sections.len / stride) |index| {
        const entry = try executable_layout.read(coff.SectionHeader, image.sections, index * stride);
        if (!entry.flags.MEM_EXECUTE or !std.mem.eql(u8, std.mem.sliceTo(&entry.name, 0), name)) continue;
        const size = @min(entry.virtual_size, entry.size_of_raw_data);
        _ = try executable_layout.region(bytes, entry.pointer_to_raw_data, size);
        return .{ .offset = entry.pointer_to_raw_data, .address = entry.virtual_address, .size = size };
    }
    return null;
}

/// Collects direct branches from PE executable sections using RVAs.
pub fn collectBranches(
    allocator: std.mem.Allocator,
    bytes: []const u8,
    branches: *std.ArrayList(branch_index.DirectBranch),
) !void {
    const image = try readImage(bytes);
    const stride = @sizeOf(coff.SectionHeader);
    for (0..image.sections.len / stride) |index| {
        const entry = try executable_layout.read(coff.SectionHeader, image.sections, index * stride);
        if (!entry.flags.MEM_EXECUTE) continue;
        const code = try executable_layout.region(bytes, entry.pointer_to_raw_data, @min(
            entry.virtual_size,
            entry.size_of_raw_data,
        ));
        try branch_index.scan(allocator, branches, code, entry.virtual_address);
    }
}

test "pe: relocates a full C string without changing an interior reference" {
    const pe_fixture = @import("pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    const allocator = std.testing.allocator;
    var original: [768]u8 = undefined;
    const wrapper = C_STRING_LENGTH_LOOP ++ "\x00\x00\x00\x00" ++ STRING_ASSIGN_PREFIX;
    _ = try pe_fixture.buildPaddingCandidate(&original, wrapper, false);
    try pe_fixture.setImageAlignments(&original);
    const interior_lea = "\x48\x8d\x05\xfb\x0f\x00\x00";
    @memcpy(original[640..][0..interior_lea.len], interior_lea);
    const layout = (try translationLayout(&original)).?;
    const result = try patch_executable.patchWithRelocation(allocator, &original, "Hello,A much longer translation");
    const output = result.expanded_image.?;
    defer allocator.free(output);
    try std.testing.expectEqual(@as(usize, 1), result.stats.relocated);
    try std.testing.expectEqualSlices(u8, "Hello\x00", output[512..518]);
    try std.testing.expectEqualSlices(u8, interior_lea, output[640..][0..interior_lea.len]);
    const full = try decoder.decode(output[652..], 0x100c);
    try std.testing.expectEqual(@as(?u64, layout.address), full.rip_relative_address);
}

test "pe: R8 C-string wrapper must receive the pointer and call append" {
    const pe_fixture = @import("pe_fixture.zig");
    const body = R8_C_STRING_APPEND_WRAPPER_PREFIX ++ "\x00\x00\x00\x00" ++ STRING_APPEND_PREFIX;
    var bytes: [896]u8 = undefined;
    const wrapper = try pe_fixture.buildPaddingCandidate(&bytes, body, false);
    bytes[wrapper - DIRECT_CALL_SIZE] = x86_constants.CALL_REL32_OPCODE;
    const lea_offset = 652;
    const lea_rva = 0x100c;
    const code = bytes[lea_offset .. wrapper + body.len];
    @memcpy(code[0..encoder.leaRipPrefix(.r8).len], encoder.leaRipPrefix(.r8));
    try std.testing.expectEqual(CStringPath.r8_access, try classifyCStringPath(&bytes, lea_rva, code));
    @memset(code[x86_constants.RIP_LEA_SIZE..][0..R8D_LOAD_SIZE], x86_constants.NOP_OPCODE);
    try std.testing.expectEqual(CStringPath.recognized, try classifyCStringPath(&bytes, lea_rva, code));
    @memcpy(code[0..encoder.leaRipPrefix(.rdx).len], encoder.leaRipPrefix(.rdx));
    try std.testing.expectEqual(CStringPath.unsupported_consumer, try classifyCStringPath(&bytes, lea_rva, code));
    @memcpy(code[0..encoder.leaRipPrefix(.r8).len], encoder.leaRipPrefix(.r8));
    bytes[wrapper + R8_C_STRING_APPEND_WRAPPER_PREFIX.len + 4] = x86_constants.NOP_OPCODE;
    try std.testing.expectEqual(CStringPath.unsupported_consumer, try classifyCStringPath(&bytes, lea_rva, code));
}

test "pe: tracks pointer register transfers into RDX and R8" {
    const pe_fixture = @import("pe_fixture.zig");
    const body = R8_C_STRING_APPEND_WRAPPER_PREFIX ++ "\x00\x00\x00\x00" ++ STRING_APPEND_PREFIX;
    var bytes: [896]u8 = undefined;
    const wrapper = try pe_fixture.buildPaddingCandidate(&bytes, body, false);
    bytes[wrapper - DIRECT_CALL_SIZE] = x86_constants.CALL_REL32_OPCODE;
    const lea_offset = 652;
    const lea_rva = 0x100c;
    const code = bytes[lea_offset .. wrapper + body.len];

    // lea r9, [rip+disp]; mov r8, r9 (4d 89 c8); nops -> call R8 wrapper
    @memcpy(code[0..encoder.leaRipPrefix(.r9).len], encoder.leaRipPrefix(.r9));
    @memset(code[x86_constants.RIP_LEA_SIZE..][0..R8D_LOAD_SIZE], x86_constants.NOP_OPCODE);
    @memcpy(code[x86_constants.RIP_LEA_SIZE..][0..3], encoder.movRegToRm(.r8, .r9));
    try std.testing.expectEqual(CStringPath.recognized, try classifyCStringPath(&bytes, lea_rva, code));

    // Clobbering r9 before transferring it to r8 (add r9, 1 -> 49 83 c1 01) must reject.
    var clobbered = bytes;
    const clobbered_code = clobbered[lea_offset .. wrapper + body.len];
    @memcpy(clobbered_code[x86_constants.RIP_LEA_SIZE..][0..4], "\x49\x83\xc1\x01");
    try std.testing.expectEqual(CStringPath.unsupported_pointer, try classifyCStringPath(&clobbered, lea_rva, clobbered_code));

    // Transferring rcx -> rdx (mov rdx, rcx) reaches RDX consumers (not R8 wrapper).
    @memcpy(code[0..encoder.leaRipPrefix(.rcx).len], encoder.leaRipPrefix(.rcx));
    @memcpy(code[x86_constants.RIP_LEA_SIZE..][0..3], encoder.movRegToRm(.rdx, .rcx));
    try std.testing.expectEqual(CStringPath.unsupported_consumer, try classifyCStringPath(&bytes, lea_rva, code));
}

test "pe: R8 constructor requires memcpy on both buffer paths" {
    const pe_fixture = @import("pe_fixture.zig");
    const call = x86_constants.CALL_REL32_PREFIX ++ "\x00\x00\x00\x00";
    const thunk = x86_constants.JMP_INDIRECT_RIP_PREFIX ++ "\x00\x00\x00\x00";
    const wrapper = R8_C_STRING_CONSTRUCTOR_WRAPPER_PREFIX ++ call ++ R8_C_STRING_CONSTRUCTOR_WRAPPER_RETURN;
    const constructor = LENGTH_CONSTRUCTOR_INLINE_SETUP ++ call ++ LENGTH_CONSTRUCTOR_HEAP_SETUP ++ call ++
        LENGTH_CONSTRUCTOR_HEAP_COPY_SETUP ++ call ++ LENGTH_CONSTRUCTOR_RETURN;
    var body = (wrapper ++ constructor ++ thunk ++ LENGTH_CONSTRUCTOR_ALLOCATOR_PREFIX).*;
    const wrapper_call = R8_C_STRING_CONSTRUCTOR_WRAPPER_PREFIX.len;
    const inline_call = wrapper.len + LENGTH_CONSTRUCTOR_INLINE_SETUP.len;
    const allocator_call = inline_call + call.len + LENGTH_CONSTRUCTOR_HEAP_SETUP.len;
    const heap_call = allocator_call + call.len + LENGTH_CONSTRUCTOR_HEAP_COPY_SETUP.len;
    const thunk_offset = wrapper.len + constructor.len;
    const calls = [_]struct { site: usize, target: usize }{
        .{ .site = wrapper_call, .target = wrapper.len },
        .{ .site = inline_call, .target = thunk_offset },
        .{ .site = allocator_call, .target = thunk_offset + thunk.len },
        .{ .site = heap_call, .target = thunk_offset },
    };
    for (calls) |entry| {
        const displacement: i32 = @intCast(entry.target - entry.site - call.len);
        std.mem.writeInt(i32, body[entry.site + 1 ..][0..4], displacement, .little);
    }

    var bytes: [1152]u8 = undefined;
    const file_offset = try pe_fixture.buildPaddingCandidate(&bytes, &body, false);
    const slot = try pe_fixture.addRuntimeImport(&bytes, "memcpy");
    const address = 0x1000 + file_offset - 640;
    std.mem.writeInt(i32, bytes[file_offset + thunk_offset +
        x86_constants.JMP_INDIRECT_RIP_PREFIX.len ..][0..4], @intCast(
        slot - address - thunk_offset - thunk.len,
    ), .little);

    const mapped = (try codeAt(&bytes, address)).?;
    try std.testing.expect(try isR8CStringConstructorWrapper(&bytes, address, mapped));
    bytes[file_offset + heap_call + 1] ^= 1;
    try std.testing.expect(!try isR8CStringConstructorWrapper(&bytes, address, mapped));
}

test "pe: separates an explicit-length full literal from its interior reference" {
    const pe_fixture = @import("pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    const allocator = std.testing.allocator;
    const translation = "A much longer translation";
    const interior_pointer = "\x48\x8d\x05\xfa\x0f\x00\x00\xc3";
    const shared_pointer = "\x48\x8d\x15\xfa\x0f\x00\x00\xeb\x0a";
    for ([_]bool{ false, true }) |shared_length| {
        var original: [768]u8 = undefined;
        const consumer = try pe_fixture.buildPaddingCandidate(&original, STRING_ASSIGN_PREFIX, false);
        try pe_fixture.setImageAlignments(&original);
        const interior = if (shared_length) shared_pointer else interior_pointer;
        @memcpy(original[640..][0..interior.len], interior);
        const layout = (try translationLayout(&original)).?;
        const result = try patch_executable.patchWithRelocation(allocator, &original, "Hello," ++ translation);
        if (shared_length) {
            try std.testing.expectEqual(@as(usize, 0), result.stats.relocated);
            try std.testing.expect(result.expanded_image == null);
            continue;
        }
        const output = result.expanded_image.?;
        defer allocator.free(output);
        try std.testing.expectEqual(@as(usize, 1), result.stats.relocated);
        try std.testing.expectEqualSlices(u8, "Hello\x00", output[512..518]);
        try std.testing.expectEqualSlices(u8, interior, output[640..][0..interior.len]);
        const full = try decoder.decode(output[652..], 0x100c);
        try std.testing.expectEqual(@as(?u64, layout.address), full.rip_relative_address);
        try std.testing.expectEqual(
            @as(u32, translation.len),
            std.mem.readInt(u32, output[consumer - DIRECT_CALL_SIZE - 4 ..][0..4], .little),
        );
        try std.testing.expectEqualSlices(u8, translation ++
            "\x00", output[layout.raw_offset..][0 .. translation.len + 1]);
    }
}

test "pe: relocates the UI label passed through a saved R8 argument" {
    const pe_fixture = @import("pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    const call = x86_constants.CALL_REL32_PREFIX ++ "\x00\x00\x00\x00";
    const rip_displacement = "\x00\x00\x00\x00";
    const thunk = x86_constants.JMP_INDIRECT_RIP_PREFIX ++ rip_displacement;
    const wrapper = R8_UI_LABEL_WRAPPER_SETUP ++ call;
    const allocate_setup = UI_LABEL_COOKIE_SETUP ++ rip_displacement ++ UI_LABEL_ALLOCATE_SETUP;
    const scan = UI_LABEL_OBJECT_SETUP ++ rip_displacement ++ UI_LABEL_LENGTH_SCAN;
    const assign_setup = UI_LABEL_BASE_SETUP ++ call ++ UI_LABEL_TYPE_SETUP ++
        rip_displacement ++ UI_LABEL_ASSIGN_SETUP;
    const builder = allocate_setup ++ call ++ scan ++ call ++ assign_setup ++ call;
    const constructor = LENGTH_CONSTRUCTOR_INLINE_SETUP ++ call ++ LENGTH_CONSTRUCTOR_HEAP_SETUP ++ call ++
        LENGTH_CONSTRUCTOR_HEAP_COPY_SETUP ++ call ++ LENGTH_CONSTRUCTOR_RETURN;
    const constructor_offset = wrapper.len + builder.len;
    const thunk_offset = constructor_offset + constructor.len;
    const heap_allocator_offset = thunk_offset + thunk.len;
    const object_allocator_offset = heap_allocator_offset + LENGTH_CONSTRUCTOR_ALLOCATOR_PREFIX.len;
    const assign_offset = object_allocator_offset + HEAP_C_STRING_ALLOCATOR.len;
    const base_offset = assign_offset + STRING_ASSIGN_PREFIX.len;
    var body = (wrapper ++ builder ++ constructor ++ thunk ++ LENGTH_CONSTRUCTOR_ALLOCATOR_PREFIX ++
        HEAP_C_STRING_ALLOCATOR ++ STRING_ASSIGN_PREFIX ++ "\xc3").*;

    const inline_copy = constructor_offset + LENGTH_CONSTRUCTOR_INLINE_SETUP.len;
    const heap_allocate = inline_copy + call.len + LENGTH_CONSTRUCTOR_HEAP_SETUP.len;
    const heap_copy = heap_allocate + call.len + LENGTH_CONSTRUCTOR_HEAP_COPY_SETUP.len;
    const object_allocate = wrapper.len + allocate_setup.len;
    const construct_label = object_allocate + call.len + scan.len;
    const build_base = construct_label + call.len + UI_LABEL_BASE_SETUP.len;
    const assign_label = wrapper.len + builder.len - call.len;
    const calls = [_]usize{
        R8_UI_LABEL_WRAPPER_SETUP.len,
        object_allocate,
        construct_label,
        build_base,
        assign_label,
        inline_copy,
        heap_allocate,
        heap_copy,
    };
    const targets = [_]usize{
        wrapper.len,
        object_allocator_offset,
        constructor_offset,
        base_offset,
        assign_offset,
        thunk_offset,
        heap_allocator_offset,
        thunk_offset,
    };
    for (calls, targets) |site, target| {
        std.mem.writeInt(i32, body[site + 1 ..][0..4], @intCast(@as(i64, @intCast(target)) - @as(i64, @intCast(site +
            call.len))), .little);
    }

    var bytes: [1664]u8 = undefined;
    const wrapper_offset = try pe_fixture.buildPaddingCandidate(&bytes, &body, false);
    try pe_fixture.setImageAlignments(&bytes);
    const slot = try pe_fixture.addRuntimeImport(&bytes, "memcpy");
    const address = 0x1000 + wrapper_offset - 640;
    std.mem.writeInt(i32, bytes[wrapper_offset + thunk_offset +
        x86_constants.JMP_INDIRECT_RIP_PREFIX.len ..][0..4], @intCast(
        slot - address - thunk_offset - thunk.len,
    ), .little);
    const lea_offset = 652;
    @memcpy(bytes[lea_offset..][0..encoder.leaRipPrefix(.r8).len], encoder.leaRipPrefix(.r8));
    @memset(bytes[lea_offset + x86_constants.RIP_LEA_SIZE ..][0..R8D_LOAD_SIZE], x86_constants.NOP_OPCODE);

    const translation = "A longer interface label";
    const result = try patch_executable.patchWithRelocation(std.testing.allocator, &bytes, "Hello," ++ translation);
    const output = result.expanded_image.?;
    defer std.testing.allocator.free(output);
    try std.testing.expectEqual(@as(usize, 1), result.stats.relocated);
    const layout = (try translationLayout(&bytes)).?;
    try std.testing.expectEqualSlices(u8, translation ++ "\x00", output[layout.raw_offset..][0 .. translation.len + 1]);

    const mapped = (try codeAt(&bytes, address)).?;
    bytes[wrapper_offset + construct_label + 1] ^= 1;
    try std.testing.expect(!try isR8UiLabelWrapper(&bytes, address, mapped));
    bytes[wrapper_offset + construct_label + 1] ^= 1;
    bytes[wrapper_offset + assign_label + 1] ^= 1;
    try std.testing.expect(!try isR8UiLabelWrapper(&bytes, address, mapped));
}

test "pe: assigns out-of-line code the runtime function's unwind record" {
    const fixture = @import("pe_fixture.zig");
    const allocator = std.testing.allocator;
    var original: [1024]u8 = undefined;
    _ = try fixture.buildPaddingCandidate(&original, STRING_ASSIGN_PREFIX, false);
    try fixture.setImageAlignments(&original);
    _ = try fixture.addRuntimeImport(&original, "memcpy");
    const image = try readImage(&original);
    const import_dir = try executable_layout.read(
        coff.ImageDataDirectory,
        image.directories,
        spec.IMPORT_DIRECTORY_INDEX * @sizeOf(coff.ImageDataDirectory),
    );
    const table_rva = import_dir.virtual_address;
    const table_offset = try rvaToOffset(image, table_rva, 16);
    const record = original[table_offset..][0..RUNTIME_FUNCTION_SIZE];
    std.mem.writeInt(u32, record[0..4], 0x1000, .little);
    std.mem.writeInt(u32, record[4..8], 0x1100, .little);
    std.mem.writeInt(u32, record[8..12], table_rva + RUNTIME_FUNCTION_SIZE, .little);
    original[table_offset + RUNTIME_FUNCTION_SIZE ..][0..4].* = .{ 1, 4, 0, 0 };
    const directory = @intFromPtr(image.directories.ptr) - @intFromPtr(&original) +
        EXCEPTION_DIRECTORY_INDEX * @sizeOf(coff.ImageDataDirectory);
    executable_layout.write(coff.ImageDataDirectory, &original, directory, .{
        .virtual_address = table_rva,
        .size = RUNTIME_FUNCTION_SIZE,
    });
    const runtime = record.*;
    try std.testing.expect(!try supportsStubFrame(&original, 0x1000, null));
    try std.testing.expect(try supportsStubFrame(&original, 0x1008, null));
    const unwind_flags = &original[table_offset + RUNTIME_FUNCTION_SIZE];
    const flags = [_]u8{ 0x09, 0x11, 0x19, 0x21 };
    for (flags) |flag| {
        unwind_flags.* = flag;
        try std.testing.expect(!try supportsStubFrame(&original, 0x1008, null));
        try std.testing.expectEqual(
            flag != 0x21,
            try supportsStubFrameWithOptions(&original, 0x1008, null, true),
        );
    }
    unwind_flags.* = 1;
    const layout = (try translationLayout(&original)).?;
    const stubs = [_]StubRange{.{ .origin = 0x1008, .offset = 0, .size = 8 }};
    const result = try addTranslationSectionsWithUnwind(
        allocator,
        &original,
        layout,
        "new",
        8,
        &stubs,
    );
    defer allocator.free(result.bytes);
    const patched = try readImage(result.bytes);
    const updated = try exceptionTable(result.bytes, patched);
    try std.testing.expectEqualSlices(u8, &runtime, updated[0..RUNTIME_FUNCTION_SIZE]);
    const code = result.code.?;
    const added = runtimeFunction(updated, code.address).?;
    const stub_end = std.mem.readInt(u32, added[4..8], .little);
    try std.testing.expectEqual(@as(u32, @intCast(code.address + code.size)), stub_end);
    const unwind = try unwindHeader(result.bytes, patched, added);
    try std.testing.expectEqual(@as(u8, 0x21), unwind[0]);
    const chained = (try rvaToOffset(patched, std.mem.readInt(u32, added[8..12], .little), 16)) + 4;
    try std.testing.expectEqualSlices(u8, &runtime, result.bytes[chained..][0..RUNTIME_FUNCTION_SIZE]);
}

test "pe: rejects a NUL-scanning wrapper whose callee does not consume the measured length" {
    const fixture = @import("pe_fixture.zig");
    const ignored_length = "\xc3"; // ret
    const body = C_STRING_CONSTRUCTOR ++ "\x00\x00\x00\x00" ++ C_STRING_CONSTRUCTOR_RETURN ++ ignored_length;
    var original: [1024]u8 = undefined;
    const wrapper = try fixture.buildPaddingCandidate(&original, body, false);
    const displacement = wrapper + C_STRING_CONSTRUCTOR.len;
    std.mem.writeInt(i32, original[displacement..][0..4], C_STRING_CONSTRUCTOR_RETURN.len, .little);
    const image = try readImage(&original);
    const text = try executable_layout.read(coff.SectionHeader, image.sections, @sizeOf(coff.SectionHeader));
    const address = text.virtual_address + wrapper - text.pointer_to_raw_data;
    const code = (try codeAt(&original, address)).?;
    try std.testing.expect(!try isCStringConstructor(&original, address, code));
}

test "pe: resolves runtimeFunctionBounds and leafFunctionBoundsAt" {
    const fixture = @import("pe_fixture.zig");
    var bytes: [1024]u8 = undefined;
    try fixture.buildWithReferences(&bytes);

    // Without .pdata, runtimeFunctionBounds returns null and leafFunctionBoundsAt scans the leaf body.
    try std.testing.expect((try runtimeFunctionBounds(&bytes, 0x1000)) == null);
    @memcpy(bytes[544..546], "\x90\xc3"); // nop; ret
    const leaf = (try leafFunctionBoundsAt(&bytes, 0x1000)).?;
    try std.testing.expectEqual(@as(u64, 0x1000), leaf.begin);
    try std.testing.expectEqual(@as(u64, 0x1002), leaf.end);

    // With .pdata, runtimeFunctionBounds returns the declared [begin, end) RVA range.
    const image = try readImage(&bytes);
    const table_rva: u32 = 0x2000;
    const table_offset = 512;
    std.mem.writeInt(u32, bytes[table_offset..][0..4], 0x1000, .little);
    std.mem.writeInt(u32, bytes[table_offset + 4 ..][0..4], 0x1080, .little);
    std.mem.writeInt(u32, bytes[table_offset + 8 ..][0..4], table_rva + RUNTIME_FUNCTION_SIZE, .little);
    const directory = @intFromPtr(image.directories.ptr) - @intFromPtr(&bytes) +
        EXCEPTION_DIRECTORY_INDEX * @sizeOf(coff.ImageDataDirectory);
    executable_layout.write(coff.ImageDataDirectory, &bytes, directory, .{
        .virtual_address = table_rva,
        .size = RUNTIME_FUNCTION_SIZE,
    });
    const bounds = (try runtimeFunctionBounds(&bytes, 0x1020)).?;
    try std.testing.expectEqual(@as(u64, 0x1000), bounds.begin);
    try std.testing.expectEqual(@as(u64, 0x1080), bounds.end);
}

test "pe: relocates shared C-string LEA when other traces pass through it" {
    const pe_fixture = @import("pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    const allocator = std.testing.allocator;
    const consumer = C_STRING_LENGTH_LOOP ++ "\x00\x00\x00\x00" ++ STRING_ASSIGN_PREFIX;
    var bytes: [768]u8 = undefined;
    try pe_fixture.buildJoinedStringCalls(&bytes, consumer);
    // Replace callers (640..670) with a two-way C-string choice where the first trace walks over the second LEA.
    const call_disp = @as(i32, 673) - @as(i32, 640 + 21);
    var disp_bytes: [4]u8 = undefined;
    std.mem.writeInt(i32, &disp_bytes, call_disp, .little);
    const callers =
        "H\x8d\x15\x05\x10\x00\x00" ++ // lea rdx, [rip+0x1005] -> "Other"
        "\x74\x07" ++ // je +7
        "H\x8d\x15\xf0\x0f\x00\x00" ++ // lea rdx, [rip+0xff0] -> "Hello"
        "\xe8" ++ disp_bytes ++ // call consumer
        "\x90\x90\x90\x90\x90\x90\x90\x90\x90"; // nop padding to 30 bytes
    @memcpy(bytes[640..][0..callers.len], callers);

    const result = try patch_executable.patchWithRelocation(
        allocator,
        &bytes,
        "Hello,A longer greeting\nOther,A longer other",
    );
    defer if (result.expanded_image) |image| allocator.free(image);
    try std.testing.expectEqual(@as(usize, 2), result.stats.relocated);
}

test "pe: relocates C-string pointers selected by CMOVcc from RAX and RCX" {
    const pe_fixture = @import("pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    const allocator = std.testing.allocator;
    const consumer = C_STRING_LENGTH_LOOP ++ "\x00\x00\x00\x00" ++ STRING_ASSIGN_PREFIX;
    for ([_]bool{ false, true }) |use_rcx| {
        var bytes: [768]u8 = undefined;
        try pe_fixture.buildJoinedStringCalls(&bytes, consumer);
        const call_disp = @as(i32, 673) - @as(i32, 640 + 23);
        var disp_bytes: [4]u8 = undefined;
        std.mem.writeInt(i32, &disp_bytes, call_disp, .little);
        const lea_alt = if (use_rcx) "H\x8d\x0d" else "H\x8d\x05";
        const cmov_rdx = if (use_rcx) "\x48\x0f\x44\xd1" else "\x48\x0f\x44\xd0";
        const callers =
            lea_alt ++ "\x05\x10\x00\x00" ++ // lea rax/rcx, [rip+0x1005] -> "Other"
            "H\x8d\x15\xf2\x0f\x00\x00" ++ // lea rdx, [rip+0xff2] -> "Hello"
            cmov_rdx ++ // cmove rdx, rax/rcx
            "\xe8" ++ disp_bytes ++ // call consumer
            "\x90\x90\x90\x90\x90\x90\x90"; // nop padding to 30 bytes
        @memcpy(bytes[640..][0..callers.len], callers);

        const result = try patch_executable.patchWithRelocation(
            allocator,
            &bytes,
            "Hello,A longer greeting\nOther,A longer other",
        );
        defer if (result.expanded_image) |image| allocator.free(image);
        try std.testing.expectEqual(@as(usize, 2), result.stats.relocated);
    }
}

test "pe: protects a recognized R8 Lua field wrapper C string from in-place patching" {
    const pe_fixture = @import("pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    var bytes: [1024]u8 = undefined;
    var padding: [200]u8 = undefined;
    @memset(&padding, 0xc3);
    _ = try pe_fixture.buildPaddingCandidate(&bytes, &padding, false);
    @memset(bytes[640..], 0xcc);

    // Place the getfield wrapper at 640 -> field wrapper at 680 -> cache lookup at 720.
    var getfield_disp: [4]u8 = undefined;
    std.mem.writeInt(i32, &getfield_disp, @as(i32, 680) - @as(i32, 640 + 27), .little);
    const getfield =
        R8_LUA_GETFIELD_WRAPPER_PREFIX ++
        "\xe8\x00\x00\x00\x00" ++ // call index2addr
        R8_LUA_GETFIELD_WRAPPER_SUFFIX ++ getfield_disp;
    @memcpy(bytes[640..][0..getfield.len], getfield);

    var lookup_disp: [4]u8 = undefined;
    std.mem.writeInt(i32, &lookup_disp, @as(i32, 720) - @as(i32, 680 + 29), .little);
    const field = R8_LUA_FIELD_WRAPPER_PREFIX ++ lookup_disp;
    @memcpy(bytes[680..][0..field.len], field);
    @memcpy(bytes[720..][0..LUA_STRING_CACHE_LOOKUP_PREFIX.len], LUA_STRING_CACHE_LOOKUP_PREFIX);

    // Caller at 760 (RVA 0x1078): lea r8, [rip+disp] -> 512 (RVA 0x2000), call getfield (640).
    var lea_disp: [4]u8 = undefined;
    std.mem.writeInt(i32, &lea_disp, @as(i32, 0x2000) - @as(i32, 0x1078 + 7), .little);
    var call_disp: [4]u8 = undefined;
    std.mem.writeInt(i32, &call_disp, @as(i32, 640) - @as(i32, 760 + 12), .little);
    const caller = encoder.leaRipPrefix(.r8) ++ lea_disp ++ "\xe8" ++ call_disp ++ "\xc3";
    @memcpy(bytes[760..][0..caller.len], caller);

    for ([_][]const u8{ "Hello,Hi", "Hello,World" }) |csv| {
        var copy = bytes;
        const stats = try patch_executable.patch(std.testing.allocator, &copy, csv);
        try std.testing.expectEqual(@as(usize, 1), stats.protected_lua);
        try std.testing.expectEqualSlices(u8, "Hello\x00", copy[512..518]);
    }

    // Also protect an enclosing literal when an interior slice is passed to the Lua field wrapper.
    @memcpy(bytes[512..521], "SayHello\x00");
    std.mem.writeInt(i32, &lea_disp, @as(i32, 0x2003) - @as(i32, 0x1078 + 7), .little);
    @memcpy(bytes[760 + 3 ..][0..4], &lea_disp);
    const interior_stats = try patch_executable.patch(std.testing.allocator, &bytes, "SayHello,SayWorld");
    try std.testing.expectEqual(@as(usize, 1), interior_stats.protected_lua);
    try std.testing.expectEqualSlices(u8, "SayHello\x00", bytes[512..521]);
}

test "pe: protects literals passed to std::string::find via R9" {
    const pe_fixture = @import("pe_fixture.zig");
    const patch_executable = @import("../patch_executable.zig");
    var bytes: [896]u8 = undefined;
    const padding: [160]u8 = @splat(0xcc);
    _ = try pe_fixture.buildPaddingCandidate(&bytes, &padding, false);
    @memset(bytes[640..], 0xcc);

    @memcpy(bytes[640..][0..STRING_FIND_PREFIX.len], STRING_FIND_PREFIX);

    // Caller at 720 (RVA 0x1050): lea r9, [rip+disp] -> 512 (RVA 0x2000), xor r8d, r8d, call 640.
    var lea_disp: [4]u8 = undefined;
    std.mem.writeInt(i32, &lea_disp, @as(i32, 0x2000) - @as(i32, 0x1050 + 7), .little);
    var call_disp: [4]u8 = undefined;
    std.mem.writeInt(i32, &call_disp, @as(i32, 640) - @as(i32, 720 + 15), .little);
    const caller = encoder.leaRipPrefix(.r9) ++ lea_disp ++ "\x45\x33\xc0" ++ "\xe8" ++ call_disp ++ "\xc3";
    @memcpy(bytes[720..][0..caller.len], caller);

    try std.testing.expectEqual(CStringPath.comparison_lookup, try classifyCStringPath(&bytes, 0x1050, bytes[720..736]));

    for ([_][]const u8{ "Hello,Hi", "Hello,World" }) |csv| {
        var copy = bytes;
        const stats = try patch_executable.patch(std.testing.allocator, &copy, csv);
        try std.testing.expectEqual(@as(usize, 1), stats.protected_comparison);
        try std.testing.expectEqualSlices(u8, "Hello\x00", copy[512..518]);
    }

    // Also recognize longer R9 argument setups (> 4 instructions before call find).
    std.mem.writeInt(i32, &call_disp, @as(i32, 640) - @as(i32, 720 + 30), .little);
    const long_caller = encoder.leaRipPrefix(.r9) ++ lea_disp ++
        "\x48\xc7\x44\x24\x20\x05\x00\x00\x00" ++ // mov qword ptr [rsp+0x20], 5
        "\x45\x33\xc0" ++ // xor r8d, r8d
        encoder.movRegToRm(.rdx, .rbx) ++
        encoder.movRegToRm(.rcx, .rdi) ++
        "\xe8" ++ call_disp ++ "\xc3";
    @memcpy(bytes[720..][0..long_caller.len], long_caller);
    try std.testing.expectEqual(CStringPath.comparison_lookup, try classifyCStringPath(&bytes, 0x1050, bytes[720..][0..long_caller.len]));

    // Mixed branch: one arm enters find while the other returns as a non-lookup consumer.
    std.mem.writeInt(i32, &call_disp, @as(i32, 640) - @as(i32, 720 + 17), .little);
    const mixed_caller =
        encoder.leaRipPrefix(.r9) ++ lea_disp ++ // lea r9, [rip + disp32]
        "\x74\x08" ++ // je +8 (to ret)
        "\x45\x33\xc0" ++ // xor r8d, r8d
        x86_constants.CALL_REL32_PREFIX ++ call_disp ++ // call find
        &[_]u8{x86_constants.RET_NEAR_OPCODE}; // ret
    @memcpy(bytes[720..][0..mixed_caller.len], mixed_caller);
    try std.testing.expectEqual(
        CStringPath.mixed_comparison_lookup,
        try classifyCStringPath(&bytes, 0x1050, bytes[720..][0..mixed_caller.len]),
    );
    const mixed_stats = try patch_executable.patch(std.testing.allocator, &bytes, "Hello,Hi");
    try std.testing.expectEqual(@as(usize, 1), mixed_stats.protected_comparison);
    try std.testing.expectEqualSlices(u8, "Hello\x00", bytes[512..518]);
}

test "pe: follows backward jump to C-string consumer" {
    const pe_fixture = @import("pe_fixture.zig");
    var bytes: [896]u8 = undefined;
    const padding: [160]u8 = @splat(0xcc);
    _ = try pe_fixture.buildPaddingCandidate(&bytes, &padding, false);
    @memset(bytes[640..], 0xcc);
    @memcpy(bytes[640..][0..STRING_FIND_PREFIX.len], STRING_FIND_PREFIX);

    // Place a backward jump from 0x1050 (file 720) to a call at 0x1046 (file 710).
    var call_disp: [4]u8 = undefined;
    std.mem.writeInt(i32, &call_disp, @as(i32, 640) - @as(i32, 710 + 5), .little);
    const tail = x86_constants.CALL_REL32_PREFIX ++ call_disp ++ &[_]u8{x86_constants.RET_NEAR_OPCODE};
    @memcpy(bytes[710..][0..tail.len], tail);

    var lea_disp: [4]u8 = undefined;
    std.mem.writeInt(i32, &lea_disp, @as(i32, 0x2000) - @as(i32, 0x1050 + 7), .little);
    const caller =
        encoder.leaRipPrefix(.r9) ++ lea_disp ++ // lea r9, [rip + disp32]
        &[_]u8{x86_constants.JMP_REL8_OPCODE} ++ &[_]u8{@bitCast(@as(i8, 710 - 729))}; // jmp 0x1046
    @memcpy(bytes[720..][0..caller.len], caller);

    try std.testing.expectEqual(
        CStringPath.comparison_lookup,
        try classifyCStringPath(&bytes, 0x1050, bytes[720..][0..caller.len]),
    );
}

test "pe: recognizes cmovCC rdx from extended registers" {
    const pe_fixture = @import("pe_fixture.zig");
    var bytes: [1024]u8 = undefined;
    const body = C_STRING_LENGTH_LOOP ++ "\x00\x00\x00\x00" ++ STRING_ASSIGN_PREFIX;
    const nops: [64]u8 = @splat(x86_constants.NOP_OPCODE);
    const wrapper = try pe_fixture.buildPaddingCandidate(&bytes, body ++ &nops, false);
    const lea_offset: usize = wrapper + body.len;
    const lea_rva: u64 = 0x1000 + (lea_offset - 640);

    var call_disp: [4]u8 = undefined;
    std.mem.writeInt(i32, &call_disp, @as(i32, @intCast(wrapper)) - @as(i32, @intCast(lea_offset + 7 + 4 + 5)), .little);
    var lea_disp: [4]u8 = undefined;
    std.mem.writeInt(i32, &lea_disp, @as(i32, 0x2000) - @as(i32, @intCast(lea_rva + 7)), .little);
    const caller =
        encoder.leaRipPrefix(.rdx) ++ lea_disp ++ // lea rdx, [rip + disp32]
        "\x49\x0f\x45\xd2" ++ // cmovne rdx, r10
        x86_constants.CALL_REL32_PREFIX ++ call_disp ++ // call assign
        &[_]u8{x86_constants.RET_NEAR_OPCODE}; // ret
    @memcpy(bytes[lea_offset..][0..caller.len], caller);

    try std.testing.expectEqual(
        CStringPath.recognized,
        try classifyCStringPath(&bytes, lea_rva, bytes[lea_offset..][0..caller.len]),
    );
}

test "pe: isR8CStringConcatWrapper setups align with directCallTarget offsets" {
    var wrapper: [R8_CONCAT_SECOND_MEMCPY_OFFSET + 16]u8 = @splat(x86_constants.NOP_OPCODE);
    @memcpy(wrapper[0..R8_CONCAT_PREFIX.len], R8_CONCAT_PREFIX);
    @memcpy(wrapper[R8_CONCAT_ALLOC_OFFSET - (R8_CONCAT_ALLOC_SETUP.len - 1) ..][0..R8_CONCAT_ALLOC_SETUP.len], R8_CONCAT_ALLOC_SETUP);
    @memcpy(wrapper[R8_CONCAT_FIRST_MEMCPY_OFFSET - (R8_CONCAT_FIRST_MEMCPY_SETUP.len - 1) ..][0..R8_CONCAT_FIRST_MEMCPY_SETUP.len], R8_CONCAT_FIRST_MEMCPY_SETUP);
    @memcpy(wrapper[R8_CONCAT_SECOND_MEMCPY_OFFSET - (R8_CONCAT_SECOND_MEMCPY_SETUP.len - 1) ..][0..R8_CONCAT_SECOND_MEMCPY_SETUP.len], R8_CONCAT_SECOND_MEMCPY_SETUP);

    const base_rva: u64 = 0x1100;
    std.mem.writeInt(i32, wrapper[R8_CONCAT_ALLOC_OFFSET + 1 ..][0..4], @intCast(@as(i64, 0x1300) - @as(i64, @intCast(base_rva + R8_CONCAT_ALLOC_OFFSET + 5))), .little);
    std.mem.writeInt(i32, wrapper[R8_CONCAT_FIRST_MEMCPY_OFFSET + 1 ..][0..4], @intCast(@as(i64, 0x1380) - @as(i64, @intCast(base_rva + R8_CONCAT_FIRST_MEMCPY_OFFSET + 5))), .little);
    std.mem.writeInt(i32, wrapper[R8_CONCAT_SECOND_MEMCPY_OFFSET + 1 ..][0..4], @intCast(@as(i64, 0x1380) - @as(i64, @intCast(base_rva + R8_CONCAT_SECOND_MEMCPY_OFFSET + 5))), .little);

    try std.testing.expectEqual(@as(?u64, 0x1300), directCallTarget(&wrapper, base_rva, R8_CONCAT_ALLOC_OFFSET));
    try std.testing.expectEqual(@as(?u64, 0x1380), directCallTarget(&wrapper, base_rva, R8_CONCAT_FIRST_MEMCPY_OFFSET));
    try std.testing.expectEqual(@as(?u64, 0x1380), directCallTarget(&wrapper, base_rva, R8_CONCAT_SECOND_MEMCPY_OFFSET));
    try std.testing.expect(std.mem.startsWith(u8, wrapper[R8_CONCAT_ALLOC_OFFSET - (R8_CONCAT_ALLOC_SETUP.len - 1) ..], R8_CONCAT_ALLOC_SETUP));
    try std.testing.expect(std.mem.startsWith(u8, wrapper[R8_CONCAT_FIRST_MEMCPY_OFFSET - (R8_CONCAT_FIRST_MEMCPY_SETUP.len - 1) ..], R8_CONCAT_FIRST_MEMCPY_SETUP));
    try std.testing.expect(std.mem.startsWith(u8, wrapper[R8_CONCAT_SECOND_MEMCPY_OFFSET - (R8_CONCAT_SECOND_MEMCPY_SETUP.len - 1) ..], R8_CONCAT_SECOND_MEMCPY_SETUP));
}

test "pe: collectImportStringAddresses extracts DLL and symbol name RVAs" {
    const allocator = std.testing.allocator;
    const pe_fixture = @import("pe_fixture.zig");
    var bytes: [2048]u8 = @splat(0);
    try pe_fixture.buildDirectStringCall(&bytes, STRING_ASSIGN_PREFIX, true, false);
    const iat_rva = try pe_fixture.addRuntimeImport(&bytes, "SDL_Delay");
    _ = iat_rva;

    const addrs = try collectImportStringAddresses(allocator, &bytes);
    defer allocator.free(addrs);
    try std.testing.expectEqual(@as(usize, 2), addrs.len);
    const image = try readImage(&bytes);
    var found_dll = false;
    var found_sym = false;
    for (addrs) |addr| {
        const offset = try rvaToOffset(image, @intCast(addr), 1);
        const text = std.mem.sliceTo(bytes[offset..], 0);
        if (std.mem.eql(u8, text, "VCRUNTIME140.dll")) found_dll = true;
        if (std.mem.eql(u8, text, "SDL_Delay")) found_sym = true;
    }
    try std.testing.expectEqual(true, found_dll);
    try std.testing.expectEqual(true, found_sym);
}

test "pe: collectDebugRanges and hasDebugRangeOverlap handle merging, RVAs, and boundary queries" {
    const allocator = std.testing.allocator;
    const pe_offset: usize = 64;
    const coff_offset: usize = pe_offset + coff.pe_signature.len;
    const optional_offset: usize = coff_offset + @sizeOf(coff.Header);
    const directory_offset: usize = optional_offset + @sizeOf(OptionalHeader);
    const section_table_offset: usize = directory_offset + 7 * @sizeOf(coff.ImageDataDirectory);
    const rdata_offset: u32 = 0x200;
    const rdata_rva: u32 = 0x2000;
    const rdata_size: u32 = 0x300;
    const debug_dir_rva: u32 = rdata_rva + 0x40;
    const debug_dir_offset: usize = rdata_offset + 0x40;

    var bytes: [0x600]u8 = @splat(0);
    @memcpy(bytes[0..spec.DOS_MAGIC.len], spec.DOS_MAGIC);
    executable_layout.writeFixture(u32, &bytes, coff.pe_pointer_offset, pe_offset);
    @memcpy(bytes[pe_offset..][0..coff.pe_signature.len], coff.pe_signature);

    var header = std.mem.zeroes(coff.Header);
    header.machine = .AMD64;
    header.number_of_sections = 1;
    header.size_of_optional_header = @sizeOf(OptionalHeader) + 7 * @sizeOf(coff.ImageDataDirectory);
    header.flags.EXECUTABLE_IMAGE = true;
    executable_layout.writeFixture(coff.Header, &bytes, coff_offset, header);

    var optional = std.mem.zeroes(OptionalHeader);
    optional.standard.magic = .@"PE32+";
    optional.size_of_headers = rdata_offset;
    optional.number_of_rva_and_sizes = 7;
    executable_layout.writeFixture(OptionalHeader, &bytes, optional_offset, optional);

    executable_layout.writeFixture(
        coff.ImageDataDirectory,
        &bytes,
        directory_offset + spec.DEBUG_DIRECTORY_INDEX * @sizeOf(coff.ImageDataDirectory),
        .{ .virtual_address = debug_dir_rva, .size = 6 * @sizeOf(DebugDirectoryEntry) },
    );

    var rdata_header = std.mem.zeroes(coff.SectionHeader);
    rdata_header.name = spec.STRING_SECTION_NAME.*;
    rdata_header.virtual_size = rdata_size;
    rdata_header.virtual_address = rdata_rva;
    rdata_header.size_of_raw_data = rdata_size;
    rdata_header.pointer_to_raw_data = rdata_offset;
    rdata_header.flags.CNT_INITIALIZED_DATA = true;
    rdata_header.flags.MEM_READ = true;
    executable_layout.writeFixture(coff.SectionHeader, &bytes, section_table_offset, rdata_header);

    const entries = [_]DebugDirectoryEntry{
        .{ .characteristics = 0, .time_date_stamp = 0, .major_version = 0, .minor_version = 0, .type = 2, .size_of_data = 0x20, .address_of_raw_data = rdata_rva + 0x100, .pointer_to_raw_data = rdata_offset + 0x100 },
        .{ .characteristics = 0, .time_date_stamp = 0, .major_version = 0, .minor_version = 0, .type = 2, .size_of_data = 0x10, .address_of_raw_data = rdata_rva + 0x108, .pointer_to_raw_data = rdata_offset + 0x108 },
        .{ .characteristics = 0, .time_date_stamp = 0, .major_version = 0, .minor_version = 0, .type = 13, .size_of_data = 0x10, .address_of_raw_data = rdata_rva + 0x118, .pointer_to_raw_data = rdata_offset + 0x118 },
        .{ .characteristics = 0, .time_date_stamp = 0, .major_version = 0, .minor_version = 0, .type = 13, .size_of_data = 0x10, .address_of_raw_data = rdata_rva + 0x128, .pointer_to_raw_data = rdata_offset + 0x128 },
        .{ .characteristics = 0, .time_date_stamp = 0, .major_version = 0, .minor_version = 0, .type = 13, .size_of_data = 0x18, .address_of_raw_data = rdata_rva + 0x200, .pointer_to_raw_data = rdata_offset + 0x200 },
        .{ .characteristics = 0, .time_date_stamp = 0, .major_version = 0, .minor_version = 0, .type = 12, .size_of_data = 0x10, .address_of_raw_data = 0, .pointer_to_raw_data = rdata_offset + 0x220 },
    };
    for (entries, 0..) |entry, idx| {
        executable_layout.writeFixture(DebugDirectoryEntry, &bytes, debug_dir_offset + idx * @sizeOf(DebugDirectoryEntry), entry);
    }

    const ranges = try collectDebugRanges(allocator, &bytes);
    defer allocator.free(ranges);
    try std.testing.expectEqual(@as(usize, 2), ranges.len);
    try std.testing.expectEqual(DebugRange{ .start = rdata_rva + 0x100, .end = rdata_rva + 0x138 }, ranges[0]);
    try std.testing.expectEqual(DebugRange{ .start = rdata_rva + 0x200, .end = rdata_rva + 0x218 }, ranges[1]);

    try std.testing.expectEqual(false, hasDebugRangeOverlap(ranges, rdata_rva + 0x110, 0));
    try std.testing.expectEqual(false, hasDebugRangeOverlap(ranges, rdata_rva + 0xF8, 8));
    try std.testing.expectEqual(false, hasDebugRangeOverlap(ranges, rdata_rva + 0x138, 4));
    try std.testing.expectEqual(false, hasDebugRangeOverlap(ranges, rdata_offset + 0x100, 4));
    try std.testing.expectEqual(true, hasDebugRangeOverlap(ranges, rdata_rva + 0x110, 4));
    try std.testing.expectEqual(true, hasDebugRangeOverlap(ranges, rdata_rva + 0x1FE, 4));
}
