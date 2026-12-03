//! Shared encodings for x86-64 instruction matching and emission.

pub const LEA_RSI_RIP_PREFIX = "\x48\x8d\x35";
pub const LEA_RDX_RIP_PREFIX = "\x48\x8d\x15";
pub const LEA_RCX_RIP_PREFIX = "\x48\x8d\x0d";
pub const LEA_RDI_RIP_PREFIX = "\x48\x8d\x3d";
pub const MOV_EAX_IMM32_OPCODE: u8 = 0xb8;
pub const MOV_EDX_IMM32_OPCODE: u8 = 0xba;
pub const MOV_R8D_IMM32_PREFIX = "\x41\xb8";
pub const ENDBR64 = "\xf3\x0f\x1e\xfa";
pub const JA_REL32_PREFIX = "\x0f\x87";
pub const JMP_INDIRECT_RIP_PREFIX = "\xff\x25";
pub const MOV_RAX_IMM64_PREFIX = "\x48\xb8";
pub const MOV_BYTE_AT_RAX_DISP8_IMM8_PREFIX = "\xc6\x40";
pub const LEA_R8_RIP_PREFIX = "\x4c\x8d\x05";
