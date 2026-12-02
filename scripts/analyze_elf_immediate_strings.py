#!/usr/bin/env python3
"""Survey x86-64 ELF strings assembled by scalar immediate stores."""

import argparse
import collections
import json
import re
import subprocess


INSTRUCTION = re.compile(r"^\s*([0-9a-f]+):\s+(?:[0-9a-f]{2} )+\s*([a-z][a-z0-9]*)\s*(.*)$")
MEMORY = re.compile(r"(BYTE|WORD|DWORD|QWORD) PTR \[([a-z0-9]+)(?:([+-])(0x[0-9a-f]+))?\]")
INTEGER = re.compile(r"-?(?:0x[0-9a-f]+|[0-9]+)$")
WIDTHS = {"BYTE": 1, "WORD": 2, "DWORD": 4, "QWORD": 8}
REGISTERS = {}
for family in (
    ("rax", "eax", "ax", "al"), ("rbx", "ebx", "bx", "bl"),
    ("rcx", "ecx", "cx", "cl"), ("rdx", "edx", "dx", "dl"),
    ("rsi", "esi", "si", "sil"), ("rdi", "edi", "di", "dil"),
    ("rsp", "esp", "sp", "spl"), ("rbp", "ebp", "bp", "bpl"),
):
    for name, width in zip(family, (8, 4, 2, 1)):
        REGISTERS[name] = family[0], width
for number in range(8, 16):
    for suffix, width in (("", 8), ("d", 4), ("w", 2), ("b", 1)):
        REGISTERS[f"r{number}{suffix}"] = f"r{number}", width


def survey(disassembly, minimum, include_unterminated):
    """Track constant bytes within straight-line instruction runs."""
    registers = {}
    buffers = {}
    overlaps = {}
    forms = collections.Counter()
    examples = collections.defaultdict(list)
    observed = set()

    def collect(base):
        """Record printable runs assembled by at least two writes."""
        cells = buffers.pop(base, {})
        overwritten = overlaps.pop(base, set())
        for start in sorted(cells):
            if start - 1 in cells and 32 <= cells[start - 1][0] <= 126:
                continue
            end = start
            while end in cells and 32 <= cells[end][0] <= 126:
                end += 1
            if end - start < minimum:
                continue
            terminated = end in cells and cells[end][0] == 0
            if not terminated and not include_unterminated:
                continue
            payload = [cells[offset] for offset in range(start, end)]
            stores = list(dict.fromkeys(cell[1] for cell in payload))
            if len(stores) < 2:
                continue
            text = bytes(cell[0] for cell in payload).decode("ascii")
            identity = (base, start, text, tuple(stores))
            if identity in observed:
                continue
            observed.add(identity)
            form = "+".join(f"{origin}{width}" for _, origin, width, _ in stores)
            form += " / NUL" if terminated else " / no proven NUL"
            if any(offset in overwritten for offset in range(start, end)):
                form += " / overlapping stores"
            forms[form] += 1
            if len(examples[form]) < 4:
                examples[form].append({
                    "text": text,
                    "base": base,
                    "displacement": start,
                    "stores": [hex(address) for address, _, _, _ in stores],
                    "immediates": [hex(origin) for _, _, _, origin in stores],
                })

    def flush():
        """End the run at a control-flow boundary or unsupported instruction."""
        for base in list(buffers):
            collect(base)
        registers.clear()

    for line in disassembly:
        match = INSTRUCTION.match(line)
        if not match:
            if line.strip().endswith(">:") or "(bad)" in line or ".byte" in line:
                flush()
            continue
        address = int(match[1], 16)
        mnemonic = match[2]
        operands = match[3].split("#", 1)[0].strip().split(",")
        destination = operands[0].strip()
        source = operands[1].strip() if len(operands) == 2 else ""
        if mnemonic.startswith(("j", "call", "ret", "loop", "iret", "sys", "cmov")) or mnemonic in {
            "int", "int3", "ud2", "push", "pop", "leave", "enter",
        }:
            flush()
            continue
        # Restrict tracked effects to instructions with a modeled destination.
        if mnemonic not in {"mov", "movabs", "lea", "xor", "nop", "endbr64"}:
            flush()
            continue
        memory = MEMORY.fullmatch(destination)
        if memory and memory[2] in REGISTERS:
            width, base, sign, displacement = memory.groups()
            width = WIDTHS[width]
            displacement = int(displacement or "0", 16) * (-1 if sign == "-" else 1)
            cells = buffers.setdefault(base, {})
            source_register = REGISTERS.get(source)
            constant = registers.get(source_register[0]) if source_register else None
            if mnemonic in {"mov", "movabs"} and INTEGER.fullmatch(source):
                value, origin, immediate = int(source, 0), "imm", address
            elif mnemonic in {"mov", "movabs"} and constant and width <= min(constant[1], source_register[1]):
                value, _, origin, immediate = constant
            else:
                for offset in range(displacement, displacement + width):
                    cells.pop(offset, None)
                continue
            store = address, origin, width, immediate
            for index in range(width):
                offset = displacement + index
                byte = (value >> (8 * index)) & 255
                if offset in cells and cells[offset][0] != byte:
                    overlaps.setdefault(base, set()).add(offset)
                cells[offset] = byte, store
            continue
        if "[" in destination and mnemonic != "nop":
            flush()
            continue
        if destination in REGISTERS:
            register, width = REGISTERS[destination]
            if register in buffers:
                collect(register)
            if mnemonic in {"mov", "movabs"} and INTEGER.fullmatch(source):
                registers[register] = int(source, 0), 8 if width == 4 else width, "reg", address
            elif mnemonic == "xor" and destination == source:
                registers[register] = 0, 8 if width == 4 else width, "zero", address
            else:
                registers.pop(register, None)
        elif destination in {"ah", "bh", "ch", "dh"}:
            flush()
    flush()
    return [
        {"form": form, "count": count, "examples": examples[form]}
        for form, count in forms.most_common()
    ]


def main():
    """Disassemble an ELF file and print candidate forms as JSON."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", help="Path to the x86-64 ELF executable")
    parser.add_argument("--min-length", type=int, default=4)
    parser.add_argument("--include-unterminated", action="store_true")
    args = parser.parse_args()
    if args.min_length < 1:
        parser.error("--min-length must be positive")
    header = subprocess.check_output(["objdump", "-f", "--", args.elf], text=True)
    if "file format elf64-x86-64" not in header:
        parser.error("expected an x86-64 ELF file")
    with subprocess.Popen(
        ["objdump", "-d", "-w", "-Mintel", "--", args.elf],
        stdout=subprocess.PIPE,
        text=True,
    ) as objdump:
        forms = survey(objdump.stdout, args.min_length, args.include_unterminated)
        if objdump.wait():
            parser.error("objdump failed")
    print(json.dumps({"count": sum(item["count"] for item in forms), "forms": forms}, indent=2))


if __name__ == "__main__":
    main()
