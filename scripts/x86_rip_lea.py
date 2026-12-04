"""Shared decoding for the x86-64 RIP-relative LEAs used by the binary surveys."""

import struct


RIP_LEA_SIZE = 7
_REGISTERS = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
              "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")


def decode_rip_lea(code):
    """Return the destination register and signed displacement of a complete RIP-relative LEA."""
    if len(code) != RIP_LEA_SIZE or code[0] & 0xF8 != 0x48 or code[1] != 0x8D or code[2] & 0xC7 != 5:
        return None
    register = ((code[2] >> 3) & 7) + (8 if code[0] & 4 else 0)
    return _REGISTERS[register], struct.unpack_from("<i", code, 3)[0]
