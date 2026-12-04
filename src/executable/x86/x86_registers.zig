//! x86-64 register encodings and slots shared by the patcher.

/// General-purpose registers in x86 encoding order.
pub const Gpr = enum(u8) {
    rax,
    rcx,
    rdx,
    rbx,
    rsp,
    rbp,
    rsi,
    rdi,
    r8,
    r9,
    r10,
    r11,
    r12,
    r13,
    r14,
    r15,

    /// Returns the zero-based encoding, including the REX extension bit.
    pub fn encoding(self: Gpr) u8 {
        return @backingInt(self);
    }

    /// Returns the one-based slot used by the decoder. Zero represents no register.
    pub fn slot(self: Gpr) u8 {
        return self.encoding() + 1;
    }

    /// Returns the bit for this register in a decoder effects mask.
    pub fn mask(self: Gpr) u16 {
        return registerBit(self.slot());
    }

    /// Returns the combined decoder effects mask for the given registers.
    pub fn maskOf(registers: []const Gpr) u16 {
        var result: u16 = 0;
        for (registers) |register| result |= register.mask();
        return result;
    }
};

/// One-based slots for the XMM registers used by the copy recognizers.
pub const Xmm = enum(u8) {
    xmm0 = 1,
    xmm1 = 2,

    /// Returns the vector slot used by the decoder.
    pub fn slot(self: Xmm) u8 {
        return @backingInt(self);
    }

    /// Returns the bit for this register in a vector effects mask.
    pub fn mask(self: Xmm) u32 {
        return @as(u32, 1) << @intCast(self.slot() - 1);
    }
};

/// Returns the mask bit for a one-based general-purpose register slot.
pub fn registerBit(slot: u8) u16 {
    return if (slot == 0) 0 else @as(u16, 1) << @intCast(slot - 1);
}
