//! Recognizes and patches 2-byte immediate string constants in Win64 PE code sections.

const std = @import("std");
const Dictionary = @import("../../dictionary/Dictionary.zig");
const executable_layout = @import("../common/executable_layout.zig");
const lua_protection = @import("../common/lua_protection.zig");
const path_protection = @import("../common/path_protection.zig");
const xml_protection = @import("../common/xml_protection.zig");
const decoder = @import("../x86/x86_decoder.zig");
const registers = @import("../x86/x86_registers.zig");
const pe = @import("pe.zig");

const MAX_SCAN_STEPS = 8;
const RECENT_HEADER_WINDOW = 32;

const RecentInstruction = struct {
    step: decoder.Instruction,
};

/// Returns true if `recent` contains MSVC inline `std::string` header stores (length `2` at `+0x10` and capacity `15` at `+0x18`).
fn hasInlineStringHeaderBefore(recent: []const RecentInstruction, word_base: u8, word_disp: i64) bool {
    var has_len = false;
    var has_cap = false;
    for (recent) |entry| {
        const eff = entry.step.effects;
        if (!eff.writes_memory or eff.indexed_write != null or eff.memory_base != word_base or eff.memory_width != 8) continue;
        if (!eff.immediate_source or entry.step.immediates[0] == null) continue;
        const val = entry.step.immediates[0].?.value;
        if (eff.displacement == word_disp + 0x10 and val == 2) {
            has_len = true;
        } else if (eff.displacement == word_disp + 0x18 and val == 15) {
            has_cap = true;
        }
    }
    return has_len and has_cap;
}

/// Planned in-place 2-byte immediate replacement in a PE code section.
pub const Edit = struct {
    file_offset: usize,
    address: u64,
    bytes: [2]u8,
    original_key: []const u8,
};

fn isPrintableAsciiLetterPair(b0: u8, b1: u8) bool {
    const p0 = b0 >= 0x20 and b0 <= 0x7e;
    const p1 = b1 >= 0x20 and b1 <= 0x7e;
    const a0 = (b0 >= 'a' and b0 <= 'z') or (b0 >= 'A' and b0 <= 'Z');
    const a1 = (b1 >= 'a' and b1 <= 'z') or (b1 >= 'A' and b1 <= 'Z');
    return p0 and p1 and (a0 or a1);
}

fn isProtectedCode(
    va: u64,
    lua_protected: ?*const lua_protection.Protected,
    path_protected: ?*const path_protection.Protected,
    xml_protected: ?*const xml_protection.Protected,
) bool {
    if (lua_protected) |lp| if (lp.isLuaCode(va)) return true;
    if (path_protected) |pp| if (pp.isPathCode(va)) return true;
    if (xml_protected) |xp| if (xp.isXmlCode(va)) return true;
    return false;
}

/// Verifies that `reg_mask` is overwritten without being read, without non-RIP memory reads/reloads,
/// and reaches `ret` on all paths after both stores.
fn isRegisterDeadAfter(
    executable: []const u8,
    start_code: []const u8,
    start_address: u64,
    reg_mask: u16,
    base_mask: u16,
    initial_reg_live: bool,
    steps_left: u8,
    choices_left: u8,
    lua_protected: ?*const lua_protection.Protected,
    path_protected: ?*const path_protection.Protected,
    xml_protected: ?*const xml_protection.Protected,
) !bool {
    var code = start_code;
    var pc = start_address;
    var remaining = steps_left;
    var reg_live = initial_reg_live;
    while (remaining > 0) : (remaining -= 1) {
        if (code.len == 0) return false;
        const step = decoder.decode(code, pc) catch return false;
        if (step.flow == .ret) return !reg_live;
        if (step.effects.writes_memory) return false;
        if ((step.effects.registers_written & base_mask) != 0) return false;
        if (step.effects.reads_memory) {
            const is_rip_overwrite = reg_live and step.rip_relative_address != null and (step.effects.registers_fully_written & reg_mask) != 0 and (step.effects.zero_source or (step.effects.registers_read & reg_mask) == 0);
            if (!is_rip_overwrite) return false;
            reg_live = false;
        }
        if (reg_live) {
            if (!step.effects.zero_source and (step.effects.registers_read & reg_mask) != 0) return false;
            if ((step.effects.registers_fully_written & reg_mask) != 0) {
                reg_live = false;
            }
        }

        if (step.flow == .jump) {
            const target = step.branch_target orelse return false;
            if (isProtectedCode(target, lua_protected, path_protected, xml_protected)) return false;
            code = (try pe.codeAt(executable, target)) orelse return false;
            pc = target;
            continue;
        }
        if (step.flow == .conditional) {
            if (choices_left == 0) return false;
            const target = step.branch_target orelse return false;
            if (isProtectedCode(target, lua_protected, path_protected, xml_protected)) return false;
            if (!try isRegisterDeadAfter(
                executable,
                code[step.length..],
                pc + step.length,
                reg_mask,
                base_mask,
                reg_live,
                remaining - 1,
                choices_left - 1,
                lua_protected,
                path_protected,
                xml_protected,
            )) {
                return false;
            }
            const taken_code = (try pe.codeAt(executable, target)) orelse return false;
            return isRegisterDeadAfter(
                executable,
                taken_code,
                target,
                reg_mask,
                base_mask,
                reg_live,
                remaining - 1,
                choices_left - 1,
                lua_protected,
                path_protected,
                xml_protected,
            );
        }
        if (step.flow != .next) return false;
        code = code[step.length..];
        pc += step.length;
    }
    return false;
}

fn isStackBaseSlot(slot: u8) bool {
    return slot == registers.Gpr.rbp.slot() or slot == registers.Gpr.rsp.slot();
}

/// Checks whether a `mov reg32, imm16` at `address` writes a 2-byte NUL-terminated string to a buffer.
fn matchesTwoByteStore(
    executable: []const u8,
    start_code: []const u8,
    start_address: u64,
    reg_slot: u8,
    recent: []const RecentInstruction,
    lua_protected: ?*const lua_protection.Protected,
    path_protected: ?*const path_protection.Protected,
    xml_protected: ?*const xml_protection.Protected,
) !bool {
    var code = start_code;
    var pc = start_address;
    var followed_jump = false;
    const reg_mask = registers.registerBit(reg_slot);

    var word_base: ?u8 = null;
    var word_disp: i64 = 0;
    var nul_base: ?u8 = null;
    var nul_disp: i64 = 0;
    var base_mask: u16 = 0;

    for (0..MAX_SCAN_STEPS) |_| {
        if (code.len == 0) return false;
        const step = decoder.decode(code, pc) catch return false;
        if (step.flow == .jump) {
            if (followed_jump) return false;
            const target = step.branch_target orelse return false;
            if (isProtectedCode(target, lua_protected, path_protected, xml_protected)) return false;
            code = (try pe.codeAt(executable, target)) orelse return false;
            pc = target;
            followed_jump = true;
            continue;
        }
        if (step.flow != .next) return false;

        if (word_base == null and step.effects.writes_memory and step.effects.indexed_write == null and !step.effects.reads_memory and step.effects.memory_width == 2 and isStackBaseSlot(step.effects.memory_base) and step.effects.displacement != 0 and step.effects.source_register == reg_slot) {
            word_base = step.effects.memory_base;
            word_disp = step.effects.displacement;
            base_mask = registers.registerBit(word_base.?);
            if (nul_base) |nb| {
                if (nb == word_base.? and nul_disp == word_disp + 2) {
                    if (!hasInlineStringHeaderBefore(recent, word_base.?, word_disp)) return false;
                    return isRegisterDeadAfter(
                        executable,
                        code[step.length..],
                        pc + step.length,
                        reg_mask,
                        base_mask,
                        true,
                        24,
                        4,
                        lua_protected,
                        path_protected,
                        xml_protected,
                    );
                }
                return false;
            }
            code = code[step.length..];
            pc += step.length;
            continue;
        }

        if (nul_base == null and step.effects.writes_memory and step.effects.indexed_write == null and !step.effects.reads_memory and step.effects.memory_width == 1 and isStackBaseSlot(step.effects.memory_base) and step.effects.immediate_source and step.immediates[0] != null and step.immediates[0].?.value == 0) {
            nul_base = step.effects.memory_base;
            nul_disp = step.effects.displacement;
            base_mask = registers.registerBit(nul_base.?);
            if (word_base) |wb| {
                if (wb == nul_base.? and nul_disp == word_disp + 2) {
                    if (!hasInlineStringHeaderBefore(recent, wb, word_disp)) return false;
                    return isRegisterDeadAfter(
                        executable,
                        code[step.length..],
                        pc + step.length,
                        reg_mask,
                        base_mask,
                        true,
                        24,
                        4,
                        lua_protected,
                        path_protected,
                        xml_protected,
                    );
                }
                return false;
            }
            code = code[step.length..];
            pc += step.length;
            continue;
        }

        if ((step.effects.registers_read & reg_mask) != 0) return false;
        if (word_base == null and (step.effects.registers_written & reg_mask) != 0) return false;
        if ((word_base != null or nul_base != null) and (step.effects.reads_memory or step.effects.writes_memory)) return false;
        if (base_mask != 0 and (step.effects.registers_written & base_mask) != 0) return false;
        code = code[step.length..];
        pc += step.length;
    }
    return false;
}

/// Scans PE executable sections for equal-length 2-byte immediate string initializers.
pub fn findEqualLengthEdits(
    allocator: std.mem.Allocator,
    executable: []const u8,
    dictionary: *const Dictionary,
    lua_protected: ?*const lua_protection.Protected,
    path_protected: ?*const path_protection.Protected,
    xml_protected: ?*const xml_protection.Protected,
) ![]Edit {
    var edits: std.ArrayList(Edit) = .empty;
    errdefer edits.deinit(allocator);

    const image = pe.readImage(executable) catch return edits.toOwnedSlice(allocator);
    const stride = @sizeOf(std.coff.SectionHeader);
    for (0..image.sections.len / stride) |sec_index| {
        const entry = try executable_layout.read(std.coff.SectionHeader, image.sections, sec_index * stride);
        const size = @min(entry.virtual_size, entry.size_of_raw_data);
        if (!entry.flags.MEM_EXECUTE or size == 0) continue;
        const bytes = try executable_layout.region(executable, entry.pointer_to_raw_data, size);
        const section: executable_layout.Section = .{
            .offset = entry.pointer_to_raw_data,
            .size = bytes.len,
            .address = entry.virtual_address,
        };
        var recent: [RECENT_HEADER_WINDOW]RecentInstruction = undefined;
        var recent_count: usize = 0;
        var i: usize = 0;
        while (i < bytes.len) {
            const va = section.address + i;
            const step0 = decoder.decode(bytes[i..], va) catch {
                i += 1;
                recent_count = 0;
                continue;
            };
            const instr_len: usize = step0.length;
            if (instr_len == 0 or i + instr_len > bytes.len) {
                i += 1;
                recent_count = 0;
                continue;
            }
            defer {
                if (recent_count < RECENT_HEADER_WINDOW) {
                    recent[recent_count] = .{ .step = step0 };
                    recent_count += 1;
                } else {
                    std.mem.copyForwards(RecentInstruction, recent[0 .. RECENT_HEADER_WINDOW - 1], recent[1..RECENT_HEADER_WINDOW]);
                    recent[RECENT_HEADER_WINDOW - 1] = .{ .step = step0 };
                }
                i += instr_len;
            }

            if (step0.flow != .next or (instr_len != 5 and instr_len != 6) or step0.effects.destination_register == 0) continue;
            const has_rex = instr_len == 6 and bytes[i] == 0x41;
            if (instr_len == 6 and !has_rex) continue;
            const op_idx: usize = if (has_rex) i + 1 else i;
            if (bytes[op_idx] < 0xb8 or bytes[op_idx] > 0xbf) continue;
            const imm_off = op_idx + 1;
            if (bytes[imm_off + 2] != 0 or bytes[imm_off + 3] != 0) continue;
            const b0 = bytes[imm_off];
            const b1 = bytes[imm_off + 1];
            if (!isPrintableAsciiLetterPair(b0, b1)) continue;

            const original = [_]u8{ b0, b1 };
            const dict_entry = dictionary.entries.getEntry(.{ .original_string = &original }) orelse continue;
            const translation = dict_entry.value_ptr.*;
            if (translation.len != 2 or std.mem.indexOfScalar(u8, translation, 0) != null) continue;

            if (isProtectedCode(va, lua_protected, path_protected, xml_protected)) continue;

            if (try matchesTwoByteStore(
                executable,
                bytes[i + instr_len ..],
                va + instr_len,
                step0.effects.destination_register,
                recent[0..recent_count],
                lua_protected,
                path_protected,
                xml_protected,
            )) {
                try edits.append(allocator, .{
                    .file_offset = section.offset + imm_off,
                    .address = va + (imm_off - i),
                    .bytes = translation[0..2].*,
                    .original_key = dict_entry.key_ptr.original_string,
                });
            }
        }
    }
    return edits.toOwnedSlice(allocator);
}

test "pe_immediate_strings: matches direct and jump-merged 2-byte SSO stores and rejects plain arithmetic" {
    const load_csv_dictionary = @import("../../dictionary/load_csv_dictionary.zig");
    const pe_fixture = @import("pe_fixture.zig");
    const allocator = std.testing.allocator;

    var bytes: [1152]u8 = undefined;
    try pe_fixture.buildPairedLengthCall(&bytes, pe.STRING_APPEND_PREFIX);
    const coff = std.coff;
    const optional_offset = 64 + coff.pe_signature.len + @sizeOf(coff.Header);
    const text_offset = optional_offset + @sizeOf(coff.OptionalHeader.@"PE32+") + 6 *
        @sizeOf(coff.ImageDataDirectory) + @sizeOf(coff.SectionHeader);
    var text = try executable_layout.read(coff.SectionHeader, &bytes, text_offset);
    text.virtual_size = @intCast(bytes.len - text.pointer_to_raw_data);
    text.size_of_raw_data = text.virtual_size;
    executable_layout.writeFixture(coff.SectionHeader, &bytes, text_offset, text);

    @memset(bytes[640..], 0x90);
    // 1) Direct store with inline std::string header (cap=15 at +0x18, len=2 at +0x10)
    const direct =
        "\x48\xc7\x45\x00\x0f\x00\x00\x00" ++ // mov QWORD PTR [rbp+0x0], 15
        "\x48\xc7\x45\xf8\x02\x00\x00\x00" ++ // mov QWORD PTR [rbp-0x8], 2
        "\xb8\x68\x65\x00\x00" ++
        "\x66\x89\x45\xe8" ++
        "\xc6\x45\xea\x00" ++
        "\x31\xc0\xc3";
    @memcpy(bytes[640..][0..direct.len], direct);

    // 2) Jump-merged store with inline std::string header (cap=15 at +0x18, len=2 at +0x10)
    const merged =
        "\x48\xc7\x45\xef\x0f\x00\x00\x00" ++ // mov QWORD PTR [rbp-0x11], 15
        "\x48\xc7\x45\xe7\x02\x00\x00\x00" ++ // mov QWORD PTR [rbp-0x19], 2
        "\xb8\x69\x74\x00\x00" ++
        "\xeb\x04" ++
        "\x90\x90\x90\x90" ++
        "\xc6\x45\xd9\x00" ++
        "\x66\x89\x45\xd7" ++
        "\x31\xc0\xc3";
    @memcpy(bytes[672..][0..merged.len], merged);

    // 3) Unrelated constant without matching WORD+NUL stores: mov eax, 0x6568; add eax, 1; ret
    const arithmetic = "\xb8\x68\x65\x00\x00\x83\xc0\x01\xc3";
    @memcpy(bytes[720..][0..arithmetic.len], arithmetic);

    // 4) Independent read of EAX after word store must be rejected: mov eax, 0x6568; mov WORD PTR [rbp-0x18], ax; cmp eax, 0x6568; mov BYTE PTR [rbp-0x16], 0; xor eax, eax; ret
    const cmp_after_word = "\xb8\x68\x65\x00\x00\x66\x89\x45\xe8\x3d\x68\x65\x00\x00\xc6\x45\xea\x00\x31\xc0\xc3";
    @memcpy(bytes[736..][0..cmp_after_word.len], cmp_after_word);

    // 5) REX.B mov r8d, 0x6568 followed by AX store must not retry at interior byte B8
    const rex_mismatch = "\x41\xb8\x68\x65\x00\x00\x66\x89\x45\xe8\xc6\x45\xea\x00\x31\xc0\xc3";
    @memcpy(bytes[760..][0..rex_mismatch.len], rex_mismatch);

    // 6) Comparison after both stores must be rejected: mov eax, 0x6568; mov WORD PTR [rbp-0x18], ax; mov BYTE PTR [rbp-0x16], 0; cmp eax, 0x6568; xor eax, eax; ret
    const cmp_after_both = "\xb8\x68\x65\x00\x00\x66\x89\x45\xe8\xc6\x45\xea\x00\x3d\x68\x65\x00\x00\x31\xc0\xc3";
    @memcpy(bytes[784..][0..cmp_after_both.len], cmp_after_both);

    // 7) Memory comparison between stores must be rejected: mov eax, 0x6568; mov WORD PTR [rbp-0x18], ax; cmp WORD PTR [rbp-0x18], 0x6568; mov BYTE PTR [rbp-0x16], 0; xor eax, eax; ret
    const mem_cmp_between = "\xb8\x68\x65\x00\x00\x66\x89\x45\xe8\x66\x81\x7d\xe8\x68\x65\xc6\x45\xea\x00\x31\xc0\xc3";
    @memcpy(bytes[808..][0..mem_cmp_between.len], mem_cmp_between);

    // 8) Indexed word store [rbp+rcx-0x18] paired with [rbp-0x16] must be rejected
    const indexed_store = "\xb8\x68\x65\x00\x00\x66\x89\x44\x0d\xe8\xc6\x45\xea\x00\x31\xc0\xc3";
    @memcpy(bytes[836..][0..indexed_store.len], indexed_store);

    // 9) Memory comparison after both stores before register overwrite must be rejected
    const mem_cmp_after_both = "\xb8\x68\x65\x00\x00\x66\x89\x45\xe8\xc6\x45\xea\x00\x66\x81\x7d\xe8\x68\x65\x31\xc0\xc3";
    @memcpy(bytes[860..][0..mem_cmp_after_both.len], mem_cmp_after_both);

    // 10) Direct call before register overwrite must be rejected (e.g. __chkstk reading RAX)
    const call_before_overwrite = "\xb8\x68\x65\x00\x00\x66\x89\x45\xe8\xc6\x45\xea\x00\xe8\x00\x00\x00\x00\x31\xc0\xc3";
    @memcpy(bytes[888..][0..call_before_overwrite.len], call_before_overwrite);

    // 11) Reloading stored buffer into EAX (`movzx eax, WORD PTR [rbp-0x18]`) after both stores must be rejected
    const reload_after_both = "\xb8\x68\x65\x00\x00\x66\x89\x45\xe8\xc6\x45\xea\x00\x0f\xb7\x45\xe8\x31\xc0\xc3";
    @memcpy(bytes[916..][0..reload_after_both.len], reload_after_both);

    // 12) Intervening write to destination byte (`mov BYTE PTR [rbp-0x18], 0x62`) between stores must be rejected
    const overwrite_between = "\xb8\x68\x65\x00\x00\x66\x89\x45\xe8\xc6\x45\xe8\x62\xc6\x45\xea\x00\x31\xc0\xc3";
    @memcpy(bytes[940..][0..overwrite_between.len], overwrite_between);

    // 13) Destination buffer comparison after `xor eax, eax` must be rejected
    const cmp_after_xor = "\xb8\x68\x65\x00\x00\x66\x89\x45\xe8\xc6\x45\xea\x00\x31\xc0\x66\x81\x7d\xe8\x68\x65\xc3";
    @memcpy(bytes[964..][0..cmp_after_xor.len], cmp_after_xor);

    // 14) Destination buffer reload into another register (`movzx ecx, WORD PTR [rbp-0x18]`) after `xor eax, eax` must be rejected
    const reload_ecx_after_xor = "\xb8\x68\x65\x00\x00\x66\x89\x45\xe8\xc6\x45\xea\x00\x31\xc0\x0f\xb7\x4d\xe8\xc3";
    @memcpy(bytes[992..][0..reload_ecx_after_xor.len], reload_ecx_after_xor);

    // 15) Post-store overwrite of destination byte (`mov BYTE PTR [rbp-0x18], 0x62`) after `xor eax, eax` must be rejected
    const overwrite_after_xor = "\xb8\x68\x65\x00\x00\x66\x89\x45\xe8\xc6\x45\xea\x00\x31\xc0\xc6\x45\xe8\x62\xc3";
    @memcpy(bytes[1020..][0..overwrite_after_xor.len], overwrite_after_xor);

    // 16) Paired store without inline std::string header (`[rbp-0x38]`) must be rejected
    const missing_header = "\xb8\x68\x65\x00\x00\x66\x89\x45\xc8\xc6\x45\xca\x00\x31\xc0\xc3";
    @memcpy(bytes[1044..][0..missing_header.len], missing_header);

    var dictionary = try load_csv_dictionary.loadFromBytes(allocator, "he,on\nit,to\n", .context_free);
    defer dictionary.deinit();

    const edits = try findEqualLengthEdits(
        allocator,
        &bytes,
        &dictionary,
        null,
        null,
        null,
    );
    defer allocator.free(edits);

    try std.testing.expectEqual(@as(usize, 2), edits.len);
    try std.testing.expectEqual(@as(usize, 657), edits[0].file_offset);
    try std.testing.expectEqualSlices(u8, "on", &edits[0].bytes);
    try std.testing.expectEqual(@as(usize, 689), edits[1].file_offset);
    try std.testing.expectEqualSlices(u8, "to", &edits[1].bytes);
}
