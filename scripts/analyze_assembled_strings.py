#!/usr/bin/env python3
"""Survey x86-64 ELF and PE strings assembled by scalar or vector stores."""

import argparse
import collections
import csv
import json
import re
import subprocess
from pathlib import Path


INSTRUCTION = re.compile(r"^\s*([0-9a-f]+):\s+(?:[0-9a-f]{2} )+\s*([a-z][a-z0-9]*)\s*(.*)$")
MEMORY = re.compile(r"(BYTE|WORD|DWORD|QWORD|XMMWORD) PTR \[([a-z0-9]+)(?:([+-])(0x[0-9a-f]+))?\]")
INTEGER = re.compile(r"-?(?:0x[0-9a-f]+|[0-9]+)$")
WIDTHS = {"BYTE": 1, "WORD": 2, "DWORD": 4, "QWORD": 8, "XMMWORD": 16}
RIP_ADDRESS = re.compile(r"#\s*(?:0x)?([0-9a-f]+)\b")
SECTION = re.compile(r"^\s*\d+\s+(\S+)\s+([0-9a-f]+)\s+([0-9a-f]+)\s+[0-9a-f]+\s+([0-9a-f]+)", re.M)
MOVES = {"mov", "movabs", "movups", "movaps", "movdqu", "movdqa", "movd", "movq"}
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


def read_scanned_data(path):
    """Maps read-only section addresses to their backing bytes."""
    image = path.read_bytes()
    headers = subprocess.check_output(["objdump", "-h", "--", path], text=True)
    sections = [
        (int(address, 16), int(offset, 16), int(size, 16))
        for name, size, address, offset in SECTION.findall(headers)
        if name in {".rodata", ".rdata"}
    ]

    def read(address, width):
        for base, offset, size in sections:
            relative = address - base
            if 0 <= relative <= size - width and offset + relative + width <= len(image):
                start = offset + relative
                return image[start:start + width]
        return None

    return read


def survey(disassembly, minimum, include_unterminated, dictionary, read_data,
           include_terminator_store, include_single_store=False):
    """Track constant bytes within straight-line instruction runs."""
    registers = {}
    buffers = {}
    overlaps = {}
    forms = collections.Counter()
    examples = collections.defaultdict(list)
    observed = set()
    dictionary_matches = []
    next_call = None
    moves = MOVES if read_data is not None else {"mov", "movabs"}

    def collect(base):
        """Record printable runs assembled by the requested number of writes."""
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
            if include_terminator_store and terminated and cells[end][1] not in stores:
                stores.append(cells[end][1])
            if len(stores) < 2 and not include_single_store:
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
            record = {
                "text": text,
                "base": base,
                "displacement": start,
                "stores": [hex(address) for address, _, _, _ in stores],
                "sources": [hex(origin) for _, _, _, origin in stores],
                "immediates": [hex(origin) for _, kind, _, origin in stores if kind != "data"],
                "terminated": terminated,
                "next_call": next_call,
            }
            if len(examples[form]) < 4:
                examples[form].append(record)
            if text in dictionary:
                dictionary_matches.append({
                    **record,
                    "form": form,
                    "translation_bytes": len(dictionary[text]),
                    "original_bytes": len(text),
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
            next_call = destination if mnemonic.startswith("call") else None
            flush()
            next_call = None
            continue
        # Restrict tracked effects to instructions with a modeled destination.
        if mnemonic not in moves | {"lea", "xor", "nop", "endbr64"}:
            flush()
            continue
        memory = MEMORY.fullmatch(destination)
        if memory and memory[2] in REGISTERS:
            width, base, sign, displacement = memory.groups()
            width = WIDTHS[width]
            displacement = int(displacement or "0", 16) * (-1 if sign == "-" else 1)
            cells = buffers.setdefault(base, {})
            source_register = (source, 16) if source.startswith("xmm") else REGISTERS.get(source)
            constant = registers.get(source_register[0]) if source_register else None
            if mnemonic in MOVES and INTEGER.fullmatch(source):
                value, origin, immediate = int(source, 0), "imm", address
            elif mnemonic in MOVES and constant and width <= min(constant[1], source_register[1]):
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
        if read_data is not None and destination.startswith("xmm"):
            width = {"movd": 4, "movq": 8}.get(mnemonic, 16)
            address_match = RIP_ADDRESS.search(line) if "[rip" in source else None
            origin = int(address_match[1], 16) if address_match else None
            data = read_data(origin, width) if origin is not None else None
            if data is None:
                registers.pop(destination, None)
            else:
                registers[destination] = int.from_bytes(data, "little"), width, "data", origin
            continue
        if destination in REGISTERS:
            register, width = REGISTERS[destination]
            if register in buffers:
                collect(register)
            if mnemonic in MOVES and INTEGER.fullmatch(source):
                registers[register] = int(source, 0), 8 if width == 4 else width, "reg", address
            elif mnemonic == "xor" and destination == source:
                registers[register] = 0, 8 if width == 4 else width, "zero", address
            else:
                registers.pop(register, None)
        elif destination in {"ah", "bh", "ch", "dh"}:
            flush()
    flush()
    return ([{"form": form, "count": count, "examples": examples[form]}
             for form, count in forms.most_common()], dictionary_matches)


def main():
    """Disassemble an executable and print candidate forms as JSON."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path, help="Path to the x86-64 ELF or PE executable")
    parser.add_argument("--min-length", type=int, default=4)
    parser.add_argument("--include-unterminated", action="store_true")
    parser.add_argument("--dictionary", type=Path)
    parser.add_argument("--include-data-loads", action="store_true")
    parser.add_argument("--include-terminator-store", action="store_true")
    parser.add_argument("--include-single-store", action="store_true",
                        help="Include runs written by a single instruction")
    args = parser.parse_args()
    if args.min_length < 1:
        parser.error("--min-length must be positive")
    header = subprocess.check_output(["objdump", "-f", "--", args.executable], text=True)
    if not any(f"file format {name}" in header for name in ("elf64-x86-64", "pei-x86-64")):
        parser.error("expected an x86-64 ELF or PE file")
    dictionary = {}
    if args.dictionary:
        with args.dictionary.open(encoding="latin1", newline="") as stream:
            dictionary = {row[0]: row[1] for row in csv.reader(stream) if len(row) == 2}
    read_data = read_scanned_data(args.executable) if args.include_data_loads else None
    with subprocess.Popen(
        ["objdump", "-d", "-w", "-Mintel", "--", args.executable],
        stdout=subprocess.PIPE,
        text=True,
    ) as objdump:
        forms, matches = survey(objdump.stdout, args.min_length, args.include_unterminated,
                                dictionary, read_data, args.include_terminator_store,
                                args.include_single_store)
        if objdump.wait():
            parser.error("objdump failed")
    print(json.dumps({
        "count": sum(item["count"] for item in forms), "forms": forms,
        "dictionary_match_sites": len(matches),
        "dictionary_match_strings": len({item["text"] for item in matches}),
        "dictionary_matches": matches,
    }, indent=2))


if __name__ == "__main__":
    main()
