//! Detects log-writing calls (such as `errorlog_string`) and their string arguments so log-only strings are excluded from extraction and patching.

const std = @import("std");
const pe = @import("../pe/pe.zig");
const pe_fixture = @import("../pe/pe_fixture.zig");
const decoder = @import("../x86/x86_decoder.zig");
const registers = @import("../x86/x86_registers.zig");
const branch_index = @import("branch_index.zig");
const code_ranges = @import("code_ranges.zig");
const executable_layout = @import("executable_layout.zig");
const padding_patch = @import("padding_patch.zig");
const Gpr = registers.Gpr;

const LoggerKind = enum {
    cstr,
    std_string,
};

/// Holds detected log-only literal addresses and their originating code references.
pub const Protected = struct {
    addresses: std.AutoHashMapUnmanaged(u64, void) = .empty,
    log_sources: std.AutoHashMapUnmanaged(u64, void) = .empty,
    sorted_addresses: []u64 = &.{},

    /// Releases allocated address sets and sorted address slice.
    pub fn deinit(self: *Protected, allocator: std.mem.Allocator) void {
        if (self.sorted_addresses.len != 0) allocator.free(self.sorted_addresses);
        self.log_sources.deinit(allocator);
        self.addresses.deinit(allocator);
    }

    /// Returns whether `address` is a detected log-only string literal.
    pub fn isProtectedAddress(self: *const Protected, address: ?u64) bool {
        const addr = address orelse return false;
        return self.addresses.contains(addr);
    }

    /// Returns whether any protected log target falls within `[start, start + length)`.
    pub fn hasProtectedAddressInSpan(self: *const Protected, start: u64, length: usize) bool {
        if (length == 0) return false;
        if (self.sorted_addresses.len == 0) return self.isProtectedAddress(start);
        return code_ranges.hasAddressInSortedSpan(self.sorted_addresses, start, length);
    }

    /// Returns whether `source` is an instruction that loads a literal for a log call.
    pub fn isLogCode(self: *const Protected, source: u64) bool {
        return self.log_sources.contains(source);
    }
};

const RefOrigin = struct {
    source: u64,
    target: u64,
};

const OriginSet = struct {
    items: [4]RefOrigin = @splat(.{ .source = 0, .target = 0 }),
    len: u8 = 0,

    fn setSingle(origin: RefOrigin) OriginSet {
        var result: OriginSet = .{};
        result.items[0] = origin;
        result.len = 1;
        return result;
    }

    fn merge(self: *OriginSet, other: OriginSet) void {
        for (other.items[0..other.len]) |origin| {
            var exists = false;
            for (self.items[0..self.len]) |existing| {
                if (existing.source == origin.source and existing.target == origin.target) {
                    exists = true;
                    break;
                }
            }
            if (!exists and self.len < self.items.len) {
                self.items[self.len] = origin;
                self.len += 1;
            }
        }
    }
};

const SlotSet = struct {
    items: [4]decoder.BaseAddress = @splat(.{ .register = 0, .displacement = 0 }),
    len: usize = 0,

    fn setSingle(slot: decoder.BaseAddress) SlotSet {
        var result: SlotSet = .{};
        result.items[0] = slot;
        result.len = 1;
        return result;
    }

    fn merge(self: *SlotSet, other: SlotSet) void {
        for (other.items[0..other.len]) |slot| {
            var exists = false;
            for (self.items[0..self.len]) |existing| {
                if (existing.register == slot.register and existing.displacement == slot.displacement) {
                    exists = true;
                    break;
                }
            }
            if (!exists and self.len < self.items.len) {
                self.items[self.len] = slot;
                self.len += 1;
            }
        }
    }
};

const SlotFragments = struct {
    slot: decoder.BaseAddress = .{ .register = 0, .displacement = 0 },
    items: [16]RefOrigin = @splat(.{ .source = 0, .target = 0 }),
    len: usize = 0,
};

const SlotTable = struct {
    entries: [16]SlotFragments = @splat(.{}),
    count: usize = 0,

    fn find(self: *const SlotTable, slot: decoder.BaseAddress) ?usize {
        for (self.entries[0..self.count], 0..) |entry, idx| {
            if (entry.slot.register == slot.register and entry.slot.displacement == slot.displacement) {
                return idx;
            }
        }
        return null;
    }

    fn findOrCreate(self: *SlotTable, slot: decoder.BaseAddress) ?usize {
        if (self.find(slot)) |idx| return idx;
        for (self.entries[0..self.count], 0..) |entry, idx| {
            if (entry.len == 0) {
                self.entries[idx] = .{ .slot = slot };
                return idx;
            }
        }
        if (self.count >= self.entries.len) return null;
        const idx = self.count;
        self.entries[idx] = .{ .slot = slot };
        self.count += 1;
        return idx;
    }

    fn clearSlot(self: *SlotTable, slot: decoder.BaseAddress) void {
        if (self.find(slot)) |idx| {
            self.entries[idx].len = 0;
        }
    }

    fn invalidateWrittenRegisters(self: *SlotTable, written_mask: u16) void {
        for (self.entries[0..self.count]) |*entry| {
            const reg = entry.slot.register;
            if (reg == 0 or reg == Gpr.rsp.slot() or reg == Gpr.rbp.slot()) continue;
            if ((written_mask & registers.registerBit(@intCast(reg))) != 0) {
                entry.len = 0;
            }
        }
    }

    fn invalidateCallerSaved(self: *SlotTable) void {
        var mask: u16 = 0;
        for (CALLER_SAVED_SLOTS) |slot| {
            mask |= registers.registerBit(@intCast(slot));
        }
        self.invalidateWrittenRegisters(mask);
    }

    fn appendFragment(self: *SlotTable, slot: decoder.BaseAddress, origin: RefOrigin) void {
        const idx = self.findOrCreate(slot) orelse return;
        appendUniqueFragment(&self.entries[idx].items, &self.entries[idx].len, origin);
    }

    fn mergeFrom(self: *SlotTable, other: SlotTable) void {
        for (other.entries[0..other.count]) |entry| {
            for (entry.items[0..entry.len]) |origin| {
                self.appendFragment(entry.slot, origin);
            }
        }
    }
};

const BranchSnapshot = struct {
    target: u64,
    reg_refs: [17]OriginSet,
    slot_table: SlotTable = .{},
    reg_slots: [17]SlotSet = @splat(.{}),
};

const DecodedStep = struct {
    address: u64,
    instruction: decoder.Instruction,
};

const CALLER_SAVED_SLOTS = [_]u8{
    Gpr.rax.slot(),
    Gpr.rcx.slot(),
    Gpr.rdx.slot(),
    Gpr.r8.slot(),
    Gpr.r9.slot(),
    Gpr.r10.slot(),
    Gpr.r11.slot(),
};

/// Reads a NUL-terminated C string at `address` inside `section`, or `null` if out of bounds.
fn readCStringAtAddress(
    executable: []const u8,
    section: executable_layout.Section,
    address: u64,
) ?[]const u8 {
    if (address < section.address) return null;
    const rel = address - section.address;
    if (rel >= section.size) return null;
    const file_start = section.offset + @as(usize, @intCast(rel));
    const section_end = section.offset + section.size;
    if (file_start >= executable.len or section_end > executable.len) return null;
    const slice = executable[file_start..section_end];
    const nul = std.mem.findScalar(u8, slice, 0) orelse return null;
    return slice[0..nul];
}

/// Recognizes Win64 `errorlog_string(const std::string&)` by checking `[reg + 0x10] == 0` guard and `"errorlog.txt"` reference.
fn isRcxStdStringLogger(
    executable: []const u8,
    section: executable_layout.Section,
    address: u64,
    body: []const u8,
) bool {
    var cursor: usize = 0;
    var rcx_aliases: u16 = Gpr.rcx.mask();
    var saw_size_check = false;
    var saw_errorlog = false;

    for (0..32) |_| {
        if (cursor >= body.len) break;
        const step = decoder.decode(body[cursor..], address + cursor) catch break;

        // Track `mov reg, rcx` (or alias) so `cmp qword ptr [rbx + 0x10], 0` is recognized.
        if (step.effects.source_register != 0 and step.effects.destination_register != 0) {
            const src_bit = registers.registerBit(step.effects.source_register);
            const dst_bit = registers.registerBit(step.effects.destination_register);
            if ((rcx_aliases & src_bit) != 0) {
                rcx_aliases |= dst_bit;
            } else {
                rcx_aliases &= ~dst_bit;
            }
        } else if (step.effects.registers_written != 0) {
            rcx_aliases &= ~step.effects.registers_written;
        }

        if (step.effects.memory_read) |mem| {
            if (mem.displacement == 0x10 and mem.width == 8) {
                const base_bit = registers.registerBit(mem.base);
                if ((rcx_aliases & base_bit) != 0) saw_size_check = true;
            }
        }

        if (step.rip_relative_address) |target| {
            if (readCStringAtAddress(executable, section, target)) |text| {
                if (std.mem.eql(u8, text, "errorlog.txt")) saw_errorlog = true;
            }
        }

        if (step.flow == .ret or step.flow == .jump) break;
        cursor += step.length;
    }

    return saw_size_check and saw_errorlog;
}

/// Discovers logger functions in `executable` by inspecting functions that reference `"errorlog.txt"`.
fn findPeLoggerTargets(
    allocator: std.mem.Allocator,
    executable: []const u8,
    section: executable_layout.Section,
    refs: []const padding_patch.Reference,
) !std.AutoHashMapUnmanaged(u64, LoggerKind) {
    var targets: std.AutoHashMapUnmanaged(u64, LoggerKind) = .empty;
    errdefer targets.deinit(allocator);

    for (refs) |ref| {
        if (ref.kind != .rip_relative) continue;
        const text = readCStringAtAddress(executable, section, ref.target) orelse continue;
        if (!std.mem.eql(u8, text, "errorlog.txt")) continue;

        const bounds: code_ranges.CodeRange = if (pe.runtimeFunctionBounds(executable, ref.source) catch null) |rf|
            .{ .begin = rf.begin, .end = rf.end }
        else if (pe.leafFunctionBoundsAt(executable, ref.source) catch null) |lf|
            .{ .begin = lf.begin, .end = lf.end }
        else
            continue;
        const code_section = (try pe.codeSectionAt(executable, bounds.begin)) orelse continue;
        if (bounds.begin < code_section.address or bounds.end > code_section.address + code_section.size) continue;
        const start_off = code_section.offset + @as(usize, @intCast(bounds.begin - code_section.address));
        const len: usize = @intCast(bounds.end - bounds.begin);
        if (start_off + len > executable.len) continue;
        const body = executable[start_off..][0..len];

        if (try pe.isRcxCStringLogger(executable, bounds.begin, body)) {
            try targets.put(allocator, bounds.begin, .cstr);
        } else if (isRcxStdStringLogger(executable, section, bounds.begin, body)) {
            try targets.put(allocator, bounds.begin, .std_string);
        }
    }

    return targets;
}

/// Clears caller-saved register tracking entries after a `call` instruction.
fn clearCallerSaved(reg_refs: *[17]OriginSet) void {
    for (CALLER_SAVED_SLOTS) |slot| {
        reg_refs[slot] = .{};
    }
}

/// Clears register origins for every register bit set in `written_mask`.
fn clearWrittenRegisters(reg_refs: *[17]OriginSet, written_mask: u16) void {
    for (1..17) |slot| {
        if ((written_mask & registers.registerBit(@intCast(slot))) != 0) {
            reg_refs[slot] = .{};
        }
    }
}

const ReadOnlyBranch = struct {
    offset: usize,
    rbp_is_frame: bool,
};

/// Returns whether `target` is a short leaf callee that only reads inputs and writes at most its own stack frame.
fn isReadOnlyCallee(executable: []const u8, target: u64) !bool {
    const body = (try pe.codeAt(executable, target)) orelse return false;
    const limit = @min(body.len, 128);
    var queue: [16]ReadOnlyBranch = undefined;
    queue[0] = .{ .offset = 0, .rbp_is_frame = false };
    var queue_len: usize = 1;
    var decoded_budget: usize = 0;

    while (queue_len > 0) {
        queue_len -= 1;
        var current = queue[queue_len];
        while (current.offset < limit) {
            if (decoded_budget >= 64) return false;
            decoded_budget += 1;
            const inst = decoder.decode(body[current.offset..], target + current.offset) catch return false;
            if (inst.flow == .ret) break;
            if (inst.flow == .call or inst.flow == .stop) return false;
            if (inst.effects.writes_memory and inst.effects.memory_base != Gpr.rsp.slot() and !(current.rbp_is_frame and inst.effects.memory_base == Gpr.rbp.slot())) {
                return false;
            }
            if (inst.effects.destination_register == Gpr.rbp.slot()) {
                current.rbp_is_frame = inst.effects.source_register == Gpr.rsp.slot() or (if (inst.effects.base_address) |base| base.register == Gpr.rsp.slot() else false);
            } else if ((inst.effects.registers_written & Gpr.rbp.mask()) != 0) {
                current.rbp_is_frame = false;
            }
            if (inst.flow == .jump) {
                const branch_target = inst.branch_target orelse return false;
                if (branch_target <= target + current.offset or branch_target >= target + limit) return false;
                if (queue_len >= queue.len) return false;
                queue[queue_len] = .{
                    .offset = @intCast(branch_target - target),
                    .rbp_is_frame = current.rbp_is_frame,
                };
                queue_len += 1;
                break;
            }
            if (inst.flow == .conditional) {
                const branch_target = inst.branch_target orelse return false;
                if (branch_target <= target + current.offset or branch_target >= target + limit) return false;
                if (queue_len >= queue.len) return false;
                queue[queue_len] = .{
                    .offset = @intCast(branch_target - target),
                    .rbp_is_frame = current.rbp_is_frame,
                };
                queue_len += 1;
            }
            current.offset += inst.length;
        }
        if (current.offset >= limit) return false;
    }
    return true;
}

/// Clears caller-saved slot aliases after a `call` instruction.
fn clearCallerSavedSlots(reg_slots: *[17]SlotSet) void {
    for (CALLER_SAVED_SLOTS) |slot| {
        reg_slots[slot] = .{};
    }
}

/// Clears register slot aliases for every register bit set in `written_mask`.
fn clearWrittenSlots(reg_slots: *[17]SlotSet, written_mask: u16) void {
    for (1..17) |slot| {
        if ((written_mask & registers.registerBit(@intCast(slot))) != 0) {
            reg_slots[slot] = .{};
        }
    }
}

/// Merges source register slot aliases into destination register(s) for conditional moves (`cmov*`).
fn mergeConditionalMoveSlots(reg_slots: *[17]SlotSet, effects: decoder.Effects) void {
    for (1..17) |dst| {
        if ((effects.registers_written & registers.registerBit(@intCast(dst))) == 0) continue;
        for (1..17) |src| {
            if (src == dst) continue;
            if ((effects.registers_read & registers.registerBit(@intCast(src))) != 0) {
                reg_slots[dst].merge(reg_slots[src]);
            }
        }
    }
}

/// Merges any conditional or local-join branch snapshots targeting `address` into `reg_refs`, `slot_table`, and `reg_slots`, retiring consumed snapshots.
fn mergeSnapshotsAt(
    address: u64,
    snapshots: []BranchSnapshot,
    snapshot_count: *usize,
    reg_refs: *[17]OriginSet,
    slot_table: ?*SlotTable,
    reg_slots: ?*[17]SlotSet,
) void {
    var i: usize = 0;
    while (i < snapshot_count.*) {
        const snap = snapshots[i];
        if (snap.target <= address) {
            if (snap.target == address) {
                for (1..17) |slot| {
                    reg_refs[slot].merge(snap.reg_refs[slot]);
                }
                if (slot_table) |table| {
                    table.mergeFrom(snap.slot_table);
                }
                if (reg_slots) |slots| {
                    for (1..17) |idx| {
                        slots[idx].merge(snap.reg_slots[idx]);
                    }
                }
            }
            snapshots[i] = snapshots[snapshot_count.* - 1];
            snapshot_count.* -= 1;
            continue;
        }
        i += 1;
    }
}

/// Appends `origin` to `pending` if not already present and space remains.
fn appendUniqueFragment(pending: *[16]RefOrigin, pending_count: *usize, origin: RefOrigin) void {
    for (pending[0..pending_count.*]) |existing| {
        if (existing.source == origin.source and existing.target == origin.target) return;
    }
    if (pending_count.* < pending.len) {
        pending[pending_count.*] = origin;
        pending_count.* += 1;
    }
}

/// Merges source register origins into destination register(s) for conditional moves (`cmov*`).
fn mergeConditionalMove(reg_refs: *[17]OriginSet, effects: decoder.Effects) void {
    for (1..17) |dst| {
        if ((effects.registers_written & registers.registerBit(@intCast(dst))) == 0) continue;
        for (1..17) |src| {
            if (src == dst) continue;
            if ((effects.registers_read & registers.registerBit(@intCast(src))) != 0) {
                reg_refs[dst].merge(reg_refs[src]);
            }
        }
    }
}

/// Records literal loads that flow into a single `errorlog_string` call at `call_addr`.
fn traceLoggerCallSite(
    allocator: std.mem.Allocator,
    executable: []const u8,
    section: executable_layout.Section,
    code_section: executable_layout.Section,
    call_addr: u64,
    kind: LoggerKind,
    result: *Protected,
) !void {
    const fn_begin = if (pe.runtimeFunctionBounds(executable, call_addr) catch null) |bounds|
        bounds.begin
    else
        code_section.address;
    const window_start = @max(fn_begin, call_addr -| 192);
    if (window_start < code_section.address or call_addr > code_section.address + code_section.size) return;

    const start_off = code_section.offset + @as(usize, @intCast(window_start - code_section.address));
    const end_off = code_section.offset + @as(usize, @intCast(call_addr - code_section.address));
    if (end_off > executable.len or start_off >= end_off) return;

    var steps_buf: [192]DecodedStep = undefined;
    var step_count: usize = 0;
    var cursor: usize = start_off;
    var addr: u64 = window_start;
    while (cursor < end_off and step_count < steps_buf.len) {
        const inst = decoder.decode(executable[cursor..end_off], addr) catch {
            cursor += 1;
            addr += 1;
            continue;
        };
        if (inst.flow == .jump and (inst.branch_target == null or inst.branch_target.? <= addr or inst.branch_target.? > call_addr)) {
            step_count = 0;
        } else {
            steps_buf[step_count] = .{ .address = addr, .instruction = inst };
            step_count += 1;
        }
        cursor += inst.length;
        addr += inst.length;
    }
    if (cursor < end_off) return;
    const steps = steps_buf[0..step_count];
    if (steps.len == 0) return;

    if (kind == .cstr) {
        var reg_refs: [17]OriginSet = @splat(.{});
        var snapshots: [8]BranchSnapshot = undefined;
        var snapshot_count: usize = 0;
        for (steps) |s| {
            mergeSnapshotsAt(
                s.address,
                &snapshots,
                &snapshot_count,
                &reg_refs,
                null,
                null,
            );
            const inst = s.instruction;
            if (inst.flow == .call) {
                clearCallerSaved(&reg_refs);
                continue;
            }
            if (inst.flow == .jump) {
                if (inst.branch_target) |target| {
                    if (target > s.address and target <= call_addr and snapshot_count < snapshots.len) {
                        snapshots[snapshot_count] = .{ .target = target, .reg_refs = reg_refs };
                        snapshot_count += 1;
                    }
                }
                reg_refs = @splat(.{});
                continue;
            }
            if (inst.flow == .ret or inst.flow == .stop) {
                reg_refs = @splat(.{});
                continue;
            }
            if (inst.flow == .conditional) {
                if (inst.branch_target) |target| {
                    if (target > s.address and target <= call_addr and snapshot_count < snapshots.len) {
                        snapshots[snapshot_count] = .{ .target = target, .reg_refs = reg_refs };
                        snapshot_count += 1;
                    }
                }
                continue;
            }
            if (inst.rip_relative_address) |target| {
                if (target >= section.address and target - section.address < section.size) {
                    if (inst.effects.destination_register != 0 and inst.effects.destination_register < 17) {
                        reg_refs[inst.effects.destination_register] = OriginSet.setSingle(.{ .source = s.address, .target = target });
                    }
                    continue;
                }
            }
            if (inst.effects.source_register != 0 and inst.effects.destination_register != 0 and inst.effects.source_register < 17 and inst.effects.destination_register < 17) {
                reg_refs[inst.effects.destination_register] = reg_refs[inst.effects.source_register];
            } else if (inst.effects.registers_written != 0 and inst.effects.registers_fully_written == 0) {
                mergeConditionalMove(&reg_refs, inst.effects);
            } else if (inst.effects.registers_written != 0) {
                clearWrittenRegisters(&reg_refs, inst.effects.registers_written);
            }
        }
        mergeSnapshotsAt(
            call_addr,
            &snapshots,
            &snapshot_count,
            &reg_refs,
            null,
            null,
        );
        const rcx_origins = reg_refs[Gpr.rcx.slot()];
        for (rcx_origins.items[0..rcx_origins.len]) |origin| {
            try result.addresses.put(allocator, origin.target, {});
            try result.log_sources.put(allocator, origin.source, {});
        }
        return;
    }

    var reg_refs: [17]OriginSet = @splat(.{});
    var reg_slots: [17]SlotSet = @splat(.{});
    var snapshots: [8]BranchSnapshot = undefined;
    var snapshot_count: usize = 0;
    var slot_table: SlotTable = .{};

    for (steps) |s| {
        mergeSnapshotsAt(
            s.address,
            &snapshots,
            &snapshot_count,
            &reg_refs,
            &slot_table,
            &reg_slots,
        );
        const inst = s.instruction;
        if (inst.flow == .call) {
            const rcx_slots = reg_slots[Gpr.rcx.slot()];
            const r8_slots = reg_slots[Gpr.r8.slot()];
            const builder_kind: pe.RdxBuilderKind = if (inst.branch_target) |target| blk: {
                const body = (try pe.codeAt(executable, target)) orelse break :blk .none;
                break :blk try pe.classifyRdxBuilderCallee(executable, target, body);
            } else .none;
            if (builder_kind != .none) {
                const rdx_origins = reg_refs[Gpr.rdx.slot()];
                for (rcx_slots.items[0..rcx_slots.len]) |dst_slot| {
                    if ((builder_kind == .assign or builder_kind == .concat) and rcx_slots.len == 1) {
                        slot_table.clearSlot(dst_slot);
                    }
                    for (rdx_origins.items[0..rdx_origins.len]) |origin| {
                        slot_table.appendFragment(dst_slot, origin);
                    }
                    if (builder_kind == .concat) {
                        for (r8_slots.items[0..r8_slots.len]) |src_slot| {
                            if (slot_table.find(src_slot)) |src_idx| {
                                const src_entry = slot_table.entries[src_idx];
                                for (src_entry.items[0..src_entry.len]) |origin| {
                                    slot_table.appendFragment(dst_slot, origin);
                                }
                            }
                        }
                    }
                }
            } else {
                const read_only = if (inst.branch_target) |target| try isReadOnlyCallee(executable, target) else false;
                if (!read_only) {
                    const arg_regs = [_]u8{ Gpr.rcx.slot(), Gpr.rdx.slot(), Gpr.r8.slot(), Gpr.r9.slot() };
                    for (arg_regs) |arg_reg| {
                        const arg_slots = reg_slots[arg_reg];
                        for (arg_slots.items[0..arg_slots.len]) |arg_slot| {
                            slot_table.clearSlot(arg_slot);
                        }
                    }
                }
            }
            clearCallerSaved(&reg_refs);
            clearCallerSavedSlots(&reg_slots);
            slot_table.invalidateCallerSaved();
            if (builder_kind != .none) {
                reg_slots[Gpr.rax.slot()] = rcx_slots;
            }
            continue;
        }
        if (inst.flow == .jump) {
            if (inst.branch_target) |target| {
                if (target > s.address and target <= call_addr and snapshot_count < snapshots.len) {
                    snapshots[snapshot_count] = .{
                        .target = target,
                        .reg_refs = reg_refs,
                        .slot_table = slot_table,
                        .reg_slots = reg_slots,
                    };
                    snapshot_count += 1;
                }
            }
            reg_refs = @splat(.{});
            reg_slots = @splat(.{});
            slot_table = .{};
            continue;
        }
        if (inst.flow == .ret or inst.flow == .stop) {
            reg_refs = @splat(.{});
            reg_slots = @splat(.{});
            slot_table = .{};
            continue;
        }
        if (inst.flow == .conditional) {
            if (inst.branch_target) |target| {
                if (target > s.address and target <= call_addr and snapshot_count < snapshots.len) {
                    snapshots[snapshot_count] = .{
                        .target = target,
                        .reg_refs = reg_refs,
                        .slot_table = slot_table,
                        .reg_slots = reg_slots,
                    };
                    snapshot_count += 1;
                }
            }
            continue;
        }

        if (inst.effects.writes_memory and (inst.effects.immediate_source or inst.effects.zero_source) and inst.effects.memory_base != 0) {
            const base_slots = reg_slots[inst.effects.memory_base];
            if (base_slots.len == 1) {
                const resolved = base_slots.items[0];
                const write_disp = resolved.displacement + inst.effects.displacement;
                for (slot_table.entries[0..slot_table.count]) |*entry| {
                    if (entry.slot.register == resolved.register and (write_disp == entry.slot.displacement or write_disp == entry.slot.displacement + 0x10)) {
                        entry.len = 0;
                    }
                }
            } else if (base_slots.len == 0) {
                for (slot_table.entries[0..slot_table.count]) |*entry| {
                    if (entry.slot.register == inst.effects.memory_base and (inst.effects.displacement == entry.slot.displacement or inst.effects.displacement == entry.slot.displacement + 0x10)) {
                        entry.len = 0;
                    }
                }
            }
        }

        if (inst.effects.registers_written != 0) {
            slot_table.invalidateWrittenRegisters(inst.effects.registers_written);
        }

        if (inst.effects.registers_written != 0 and inst.effects.registers_fully_written == 0) {
            mergeConditionalMoveSlots(&reg_slots, inst.effects);
        } else if (inst.effects.destination_register != 0 and inst.effects.destination_register < 17) {
            if (inst.effects.base_address) |base| {
                if (base.displacement == 0 and base.register != 0 and reg_slots[base.register].len != 0) {
                    reg_slots[inst.effects.destination_register] = reg_slots[base.register];
                } else {
                    reg_slots[inst.effects.destination_register] = SlotSet.setSingle(base);
                }
            } else if (inst.effects.source_register != 0 and inst.effects.source_register < 17) {
                reg_slots[inst.effects.destination_register] = reg_slots[inst.effects.source_register];
            } else {
                reg_slots[inst.effects.destination_register] = .{};
            }
        } else if (inst.effects.registers_written != 0) {
            clearWrittenSlots(&reg_slots, inst.effects.registers_written);
        }

        if (inst.rip_relative_address) |target| {
            if (target >= section.address and target - section.address < section.size) {
                if (inst.effects.destination_register != 0 and inst.effects.destination_register < 17) {
                    reg_refs[inst.effects.destination_register] = OriginSet.setSingle(.{ .source = s.address, .target = target });
                }
                continue;
            }
        }
        if (inst.effects.source_register != 0 and inst.effects.destination_register != 0 and inst.effects.source_register < 17 and inst.effects.destination_register < 17) {
            reg_refs[inst.effects.destination_register] = reg_refs[inst.effects.source_register];
        } else if (inst.effects.registers_written != 0 and inst.effects.registers_fully_written == 0) {
            mergeConditionalMove(&reg_refs, inst.effects);
        } else if (inst.effects.registers_written != 0) {
            clearWrittenRegisters(&reg_refs, inst.effects.registers_written);
        }
    }

    mergeSnapshotsAt(
        call_addr,
        &snapshots,
        &snapshot_count,
        &reg_refs,
        &slot_table,
        &reg_slots,
    );
    const target_slots = reg_slots[Gpr.rcx.slot()];
    for (target_slots.items[0..target_slots.len]) |slot| {
        if (slot_table.find(slot)) |idx| {
            const entry = slot_table.entries[idx];
            for (entry.items[0..entry.len]) |origin| {
                try result.addresses.put(allocator, origin.target, {});
                try result.log_sources.put(allocator, origin.source, {});
            }
        }
    }
}

/// Scans `direct_branches` for calls to `errorlog_string` and marks literals flowing into them as log-protected.
pub fn findProtected(
    allocator: std.mem.Allocator,
    executable: []const u8,
    section: executable_layout.Section,
    is_elf: bool,
    refs: []const padding_patch.Reference,
    direct_branches: []const branch_index.DirectBranch,
) !Protected {
    var result = Protected{};
    errdefer result.deinit(allocator);
    if (is_elf or direct_branches.len == 0) return result;

    var logger_targets = try findPeLoggerTargets(allocator, executable, section, refs);
    defer logger_targets.deinit(allocator);
    if (logger_targets.count() == 0) return result;

    for (direct_branches) |branch| {
        const kind = logger_targets.get(branch.target) orelse continue;
        const code_section = (try pe.codeSectionAt(executable, branch.source)) orelse continue;
        try traceLoggerCallSite(
            allocator,
            executable,
            section,
            code_section,
            branch.source,
            kind,
            &result,
        );
    }

    const count = result.addresses.count();
    if (count != 0) {
        const sorted = try allocator.alloc(u64, count);
        var index: usize = 0;
        var it = result.addresses.keyIterator();
        while (it.next()) |addr| {
            sorted[index] = addr.*;
            index += 1;
        }
        std.mem.sort(u64, sorted, {}, std.sort.asc(u64));
        result.sorted_addresses = sorted;
    }

    return result;
}

test "log_protection: detects std::string arguments to errorlog_string and preserves UI strings" {
    const allocator = std.testing.allocator;
    const coff = std.coff;
    const OptionalHeader = coff.OptionalHeader.@"PE32+";
    const pe_offset: usize = 64;
    const coff_offset: usize = pe_offset + coff.pe_signature.len;
    const optional_offset: usize = coff_offset + @sizeOf(coff.Header);
    const directory_offset: usize = optional_offset + @sizeOf(OptionalHeader);
    const section_table_offset: usize = directory_offset + 6 * @sizeOf(coff.ImageDataDirectory);
    const rdata_offset: u32 = 512;
    const text_offset: u32 = 768;
    const pdata_offset: u32 = 1152;
    const text_rva: u32 = 0x1000;
    const rdata_rva: u32 = 0x2000;
    const pdata_rva: u32 = 0x3000;

    var rdata_bytes = std.mem.zeroes([0x60]u8);
    @memcpy(rdata_bytes[0x00 .. 0x00 + "errorlog.txt".len], "errorlog.txt");
    @memcpy(rdata_bytes[0x10 .. 0x10 + "Unrecognized Token: ".len], "Unrecognized Token: ");
    @memcpy(rdata_bytes[0x30 .. 0x30 + "Shared Alert".len], "Shared Alert");
    @memcpy(rdata_bytes[0x40 .. 0x40 + "Normal UI".len], "Normal UI");

    var bytes: [1536]u8 = @splat(0);
    pe_fixture.build(&bytes, rdata_offset, &rdata_bytes);

    var header = try executable_layout.read(coff.Header, &bytes, coff_offset);
    header.number_of_sections = 3;
    header.size_of_optional_header = @sizeOf(OptionalHeader) + 6 * @sizeOf(coff.ImageDataDirectory);
    executable_layout.writeFixture(coff.Header, &bytes, coff_offset, header);

    var optional = try executable_layout.read(OptionalHeader, &bytes, optional_offset);
    optional.size_of_headers = rdata_offset;
    optional.number_of_rva_and_sizes = 6;
    executable_layout.writeFixture(OptionalHeader, &bytes, optional_offset, optional);

    executable_layout.writeFixture(
        coff.ImageDataDirectory,
        &bytes,
        directory_offset + 3 * @sizeOf(coff.ImageDataDirectory),
        .{ .virtual_address = pdata_rva, .size = 48 },
    );

    var rdata_header = try executable_layout.read(
        coff.SectionHeader,
        &bytes,
        optional_offset + @sizeOf(OptionalHeader),
    );
    rdata_header.virtual_address = rdata_rva;
    executable_layout.writeFixture(coff.SectionHeader, &bytes, section_table_offset, rdata_header);

    var text_bytes: [0x120]u8 = undefined;
    @memset(&text_bytes, 0xCC);

    // Function 1 [0x1000, 0x1020): errorlog_string(const std::string&) using R15 (slot 16)
    text_bytes[0x00..0x03].* = .{ 0x49, 0x89, 0xCF };
    text_bytes[0x03..0x08].* = .{ 0x49, 0x83, 0x7F, 0x10, 0x00 };
    text_bytes[0x08..0x0A].* = .{ 0x74, 0x0A };
    text_bytes[0x0A..0x0D].* = .{ 0x48, 0x8D, 0x3D };
    const err_disp = @as(i32, @intCast(rdata_rva + 0x00)) - @as(i32, @intCast(text_rva + 0x0A + 7));
    std.mem.writeInt(i32, text_bytes[0x0D..0x11], err_disp, .little);
    text_bytes[0x11] = 0xC3;

    // Function 2 [0x1020, 0x1040): verified C-string length wrapper jumping to std::string::append stub [0x10B0, 0x10E0)
    @memcpy(text_bytes[0x20..][0..pe.C_STRING_LENGTH_LOOP.len], pe.C_STRING_LENGTH_LOOP);
    const jmp_disp = @as(i32, @intCast(text_rva + 0xB0)) - @as(i32, @intCast(text_rva + 0x20 + pe.C_STRING_LENGTH_LOOP.len + 4));
    std.mem.writeInt(i32, text_bytes[0x20 + pe.C_STRING_LENGTH_LOOP.len ..][0..4], jmp_disp, .little);

    // Function 3 [0x1048, 0x10B0): unrelated drawCaption(message, "Normal UI") then std::string builder + errorlog_string
    text_bytes[0x48..0x4B].* = .{ 0x48, 0x8D, 0x15 };
    std.mem.writeInt(i32, text_bytes[0x4B..0x4F], @as(i32, @intCast(rdata_rva + 0x40)) - @as(i32, @intCast(text_rva + 0x48 + 7)), .little);
    text_bytes[0x4F..0x53].* = .{ 0x48, 0x8D, 0x4D, 0xE0 };
    text_bytes[0x53] = 0xE8;
    std.mem.writeInt(i32, text_bytes[0x54..0x58], @as(i32, @intCast(text_rva + 0x100)) - @as(i32, @intCast(text_rva + 0x53 + 5)), .little);

    text_bytes[0x58..0x5B].* = .{ 0x48, 0x8D, 0x15 };
    std.mem.writeInt(i32, text_bytes[0x5B..0x5F], @as(i32, @intCast(rdata_rva + 0x10)) - @as(i32, @intCast(text_rva + 0x58 + 7)), .little);
    text_bytes[0x5F..0x63].* = .{ 0x48, 0x8D, 0x4D, 0xE0 };
    text_bytes[0x63] = 0xE8;
    std.mem.writeInt(i32, text_bytes[0x64..0x68], @as(i32, @intCast(text_rva + 0x20)) - @as(i32, @intCast(text_rva + 0x63 + 5)), .little);

    text_bytes[0x68..0x6B].* = .{ 0x48, 0x8D, 0x15 };
    std.mem.writeInt(i32, text_bytes[0x6B..0x6F], @as(i32, @intCast(rdata_rva + 0x30)) - @as(i32, @intCast(text_rva + 0x68 + 7)), .little);
    text_bytes[0x6F..0x73].* = .{ 0x48, 0x8D, 0x4D, 0xE0 };
    text_bytes[0x73] = 0xE8;
    std.mem.writeInt(i32, text_bytes[0x74..0x78], @as(i32, @intCast(text_rva + 0x20)) - @as(i32, @intCast(text_rva + 0x73 + 5)), .little);

    // Read-only use of the built string after construction must preserve its pending fragments.
    text_bytes[0x78..0x7C].* = .{ 0x48, 0x8D, 0x4D, 0xE0 };
    text_bytes[0x7C] = 0xE8;
    std.mem.writeInt(i32, text_bytes[0x7D..0x81], @as(i32, @intCast(text_rva + 0x100)) - @as(i32, @intCast(text_rva + 0x7C + 5)), .little);

    text_bytes[0x81..0x85].* = .{ 0x48, 0x8D, 0x4D, 0xE0 };
    text_bytes[0x85] = 0xE8;
    std.mem.writeInt(i32, text_bytes[0x86..0x8A], @as(i32, @intCast(text_rva + 0x00)) - @as(i32, @intCast(text_rva + 0x85 + 5)), .little);
    text_bytes[0x8A] = 0xC3;

    // Function 4 [0x10B0, 0x1100): std::string::append stub
    @memcpy(text_bytes[0xB0..][0..pe.STRING_APPEND_PREFIX.len], pe.STRING_APPEND_PREFIX);
    text_bytes[0xB0 + pe.STRING_APPEND_PREFIX.len] = 0xC3;

    // Function 5 [0x1100, 0x1110): unrelated drawCaption stub
    text_bytes[0x100] = 0xC3;

    var text_header = std.mem.zeroes(coff.SectionHeader);
    text_header.name = ".text\x00\x00\x00".*;
    text_header.virtual_size = text_bytes.len;
    text_header.virtual_address = text_rva;
    text_header.size_of_raw_data = text_bytes.len;
    text_header.pointer_to_raw_data = text_offset;
    text_header.flags.CNT_CODE = true;
    text_header.flags.MEM_EXECUTE = true;
    text_header.flags.MEM_READ = true;
    executable_layout.writeFixture(
        coff.SectionHeader,
        &bytes,
        section_table_offset + @sizeOf(coff.SectionHeader),
        text_header,
    );
    @memcpy(bytes[text_offset..][0..text_bytes.len], &text_bytes);

    var pdata_bytes = std.mem.zeroes([48]u8);
    std.mem.writeInt(u32, pdata_bytes[0..4], text_rva + 0x00, .little);
    std.mem.writeInt(u32, pdata_bytes[4..8], text_rva + 0x20, .little);
    std.mem.writeInt(u32, pdata_bytes[12..16], text_rva + 0x20, .little);
    std.mem.writeInt(u32, pdata_bytes[16..20], text_rva + 0x48, .little);
    std.mem.writeInt(u32, pdata_bytes[24..28], text_rva + 0x48, .little);
    std.mem.writeInt(u32, pdata_bytes[28..32], text_rva + 0xB0, .little);
    std.mem.writeInt(u32, pdata_bytes[36..40], text_rva + 0xB0, .little);
    std.mem.writeInt(u32, pdata_bytes[40..44], text_rva + 0x100, .little);

    var pdata_header = std.mem.zeroes(coff.SectionHeader);
    pdata_header.name = ".pdata\x00\x00".*;
    pdata_header.virtual_size = pdata_bytes.len;
    pdata_header.virtual_address = pdata_rva;
    pdata_header.size_of_raw_data = pdata_bytes.len;
    pdata_header.pointer_to_raw_data = pdata_offset;
    pdata_header.flags.CNT_INITIALIZED_DATA = true;
    pdata_header.flags.MEM_READ = true;
    executable_layout.writeFixture(
        coff.SectionHeader,
        &bytes,
        section_table_offset + 2 * @sizeOf(coff.SectionHeader),
        pdata_header,
    );
    @memcpy(bytes[pdata_offset..][0..pdata_bytes.len], &pdata_bytes);

    const section = try pe.stringSection(&bytes);
    var direct_branches: std.ArrayList(branch_index.DirectBranch) = .empty;
    defer direct_branches.deinit(allocator);
    const refs = try padding_patch.collectReferencesAndBranches(
        allocator,
        &bytes,
        section,
        false,
        &direct_branches,
    );
    defer allocator.free(refs);

    var protected = try findProtected(
        allocator,
        &bytes,
        section,
        false,
        refs,
        direct_branches.items,
    );
    defer protected.deinit(allocator);

    try std.testing.expectEqual(true, protected.isProtectedAddress(rdata_rva + 0x10)); // Unrecognized Token:
    try std.testing.expectEqual(true, protected.isProtectedAddress(rdata_rva + 0x30)); // Shared Alert
    try std.testing.expectEqual(false, protected.isProtectedAddress(rdata_rva + 0x40)); // Normal UI
    try std.testing.expectEqual(true, protected.isLogCode(text_rva + 0x58));
    try std.testing.expectEqual(true, protected.isLogCode(text_rva + 0x68));
    try std.testing.expectEqual(false, protected.isLogCode(text_rva + 0x48));
}

test "log_protection: handles more than 96 instructions in window without truncating final RCX load" {
    const allocator = std.testing.allocator;
    const coff = std.coff;
    const OptionalHeader = coff.OptionalHeader.@"PE32+";
    const pe_offset: usize = 64;
    const coff_offset: usize = pe_offset + coff.pe_signature.len;
    const optional_offset: usize = coff_offset + @sizeOf(coff.Header);
    const directory_offset: usize = optional_offset + @sizeOf(OptionalHeader);
    const section_table_offset: usize = directory_offset + 6 * @sizeOf(coff.ImageDataDirectory);
    const rdata_offset: u32 = 512;
    const text_offset: u32 = 768;
    const pdata_offset: u32 = 1152;
    const text_rva: u32 = 0x1000;
    const rdata_rva: u32 = 0x2000;
    const pdata_rva: u32 = 0x3000;

    var rdata_bytes = std.mem.zeroes([0x40]u8);
    @memcpy(rdata_bytes[0x00 .. 0x00 + "errorlog.txt".len], "errorlog.txt");
    @memcpy(rdata_bytes[0x10 .. 0x10 + "Earlier UI".len], "Earlier UI");
    @memcpy(rdata_bytes[0x20 .. 0x20 + "Logged Msg".len], "Logged Msg");

    var bytes: [1536]u8 = @splat(0);
    pe_fixture.build(&bytes, rdata_offset, &rdata_bytes);

    var header = try executable_layout.read(coff.Header, &bytes, coff_offset);
    header.number_of_sections = 3;
    header.size_of_optional_header = @sizeOf(OptionalHeader) + 6 * @sizeOf(coff.ImageDataDirectory);
    executable_layout.writeFixture(coff.Header, &bytes, coff_offset, header);

    var optional = try executable_layout.read(OptionalHeader, &bytes, optional_offset);
    optional.size_of_headers = rdata_offset;
    optional.number_of_rva_and_sizes = 6;
    executable_layout.writeFixture(OptionalHeader, &bytes, optional_offset, optional);

    executable_layout.writeFixture(
        coff.ImageDataDirectory,
        &bytes,
        directory_offset + 3 * @sizeOf(coff.ImageDataDirectory),
        .{ .virtual_address = pdata_rva, .size = 24 },
    );

    var rdata_header = try executable_layout.read(
        coff.SectionHeader,
        &bytes,
        optional_offset + @sizeOf(OptionalHeader),
    );
    rdata_header.virtual_address = rdata_rva;
    executable_layout.writeFixture(coff.SectionHeader, &bytes, section_table_offset, rdata_header);

    var text_bytes: [0x100]u8 = undefined;
    @memset(&text_bytes, 0xCC);

    // Function 1 [0x1000, 0x1020): errorlog_string(const char*)
    //   0x1000: test rcx, rcx (48 85 c9); je +10 (0f 84 0a 00 00 00)
    //   0x1009: mov rdi, rcx (48 8b f9)
    //   0x100c: lea rcx, [rip + disp] -> "errorlog.txt" (0x2000)
    //   0x1013: ret (c3)
    text_bytes[0x00..0x09].* = .{ 0x48, 0x85, 0xC9, 0x0F, 0x84, 0x0A, 0x00, 0x00, 0x00 };
    text_bytes[0x09..0x0C].* = .{ 0x48, 0x8B, 0xF9 };
    text_bytes[0x0C..0x0F].* = .{ 0x48, 0x8D, 0x0D };
    std.mem.writeInt(i32, text_bytes[0x0F..0x13], @as(i32, @intCast(rdata_rva + 0x00)) - @as(i32, @intCast(text_rva + 0x0C + 7)), .little);
    text_bytes[0x13] = 0xC3;

    // Function 2 [0x1020, 0x10A0): lea rcx, "Earlier UI"; 100 x 1-byte NOP; lea rcx, "Logged Msg"; call 0x1000; ret
    text_bytes[0x20..0x23].* = .{ 0x48, 0x8D, 0x0D };
    std.mem.writeInt(i32, text_bytes[0x23..0x27], @as(i32, @intCast(rdata_rva + 0x10)) - @as(i32, @intCast(text_rva + 0x20 + 7)), .little);
    @memset(text_bytes[0x27 .. 0x27 + 100], 0x90);
    const load_b = 0x27 + 100;
    text_bytes[load_b .. load_b + 3].* = .{ 0x48, 0x8D, 0x0D };
    std.mem.writeInt(i32, text_bytes[load_b + 3 .. load_b + 7], @as(i32, @intCast(rdata_rva + 0x20)) - @as(i32, @intCast(text_rva + load_b + 7)), .little);
    const call_off = load_b + 7;
    text_bytes[call_off] = 0xE8;
    std.mem.writeInt(i32, text_bytes[call_off + 1 .. call_off + 5], @as(i32, @intCast(text_rva + 0x00)) - @as(i32, @intCast(text_rva + call_off + 5)), .little);
    text_bytes[call_off + 5] = 0xC3;

    var text_header = std.mem.zeroes(coff.SectionHeader);
    text_header.name = ".text\x00\x00\x00".*;
    text_header.virtual_size = text_bytes.len;
    text_header.virtual_address = text_rva;
    text_header.size_of_raw_data = text_bytes.len;
    text_header.pointer_to_raw_data = text_offset;
    text_header.flags.CNT_CODE = true;
    text_header.flags.MEM_EXECUTE = true;
    text_header.flags.MEM_READ = true;
    executable_layout.writeFixture(
        coff.SectionHeader,
        &bytes,
        section_table_offset + @sizeOf(coff.SectionHeader),
        text_header,
    );
    @memcpy(bytes[text_offset..][0..text_bytes.len], &text_bytes);

    var pdata_bytes = std.mem.zeroes([24]u8);
    std.mem.writeInt(u32, pdata_bytes[0..4], text_rva + 0x00, .little);
    std.mem.writeInt(u32, pdata_bytes[4..8], text_rva + 0x20, .little);
    std.mem.writeInt(u32, pdata_bytes[12..16], text_rva + 0x20, .little);
    std.mem.writeInt(u32, pdata_bytes[16..20], text_rva + 0xA0, .little);

    var pdata_header = std.mem.zeroes(coff.SectionHeader);
    pdata_header.name = ".pdata\x00\x00".*;
    pdata_header.virtual_size = pdata_bytes.len;
    pdata_header.virtual_address = pdata_rva;
    pdata_header.size_of_raw_data = pdata_bytes.len;
    pdata_header.pointer_to_raw_data = pdata_offset;
    pdata_header.flags.CNT_INITIALIZED_DATA = true;
    pdata_header.flags.MEM_READ = true;
    executable_layout.writeFixture(
        coff.SectionHeader,
        &bytes,
        section_table_offset + 2 * @sizeOf(coff.SectionHeader),
        pdata_header,
    );
    @memcpy(bytes[pdata_offset..][0..pdata_bytes.len], &pdata_bytes);

    const section = try pe.stringSection(&bytes);
    var direct_branches: std.ArrayList(branch_index.DirectBranch) = .empty;
    defer direct_branches.deinit(allocator);
    const refs = try padding_patch.collectReferencesAndBranches(
        allocator,
        &bytes,
        section,
        false,
        &direct_branches,
    );
    defer allocator.free(refs);

    var protected = try findProtected(
        allocator,
        &bytes,
        section,
        false,
        refs,
        direct_branches.items,
    );
    defer protected.deinit(allocator);

    try std.testing.expectEqual(false, protected.isProtectedAddress(rdata_rva + 0x10)); // Earlier UI
    try std.testing.expectEqual(true, protected.isProtectedAddress(rdata_rva + 0x20)); // Logged Msg
}
