#!/usr/bin/env python3
"""Prototype an inline menu-string copy on the verified Steam ELF build."""

import argparse
import csv
import hashlib
from pathlib import Path
import re
import shutil
import struct
import subprocess


ORIGINAL_SHA256 = "ad07aacd951442603090d6d74a718ab2c451b7a5e42f5e5441920a26dc69bb9f"
ELF_HEADER = struct.Struct("<16sHHIQQQIHHHHHH")
PROGRAM_HEADER = struct.Struct("<IIQQQQQQ")
SECTION_HEADER = struct.Struct("<IIQQQQIIQQ")
# The stores surround a coordinate calculation whose flags and result are retained.
QUIT_STORE = bytes.fromhex("c7 06 51 75 69 74 83 e8 01 c6 46 04 00")
QUIT_CONTEXT = bytes.fromhex(
    "48 8b b5 e8 fc ff ff 8b 85 f0 fc ff ff 4c 8b b5 00 fd ff ff 66 0f 6e bd 08 fd ff ff"
)
AFTER_STORE = bytes.fromhex("66 0f 6e c0 4c 89 f7 66 0f 62 c7")
COPIED_BYTES = 8
DIRECT_EDGE = re.compile(
    rb"^\s*[0-9a-f]+:\s+(?:bnd\s+)?(?:j\w+|loop\w*|call\w*)\s+([0-9a-f]+)(?:\s|$)"
)


def elf_layout(image):
    """Read the section and program tables of a conventional little-endian ELF64."""
    header = list(ELF_HEADER.unpack_from(image))
    if header[0][:6] != b"\x7fELF\x02\x01" or header[2] != 62:
        raise ValueError("expected an AMD64 little-endian ELF64 image")
    phoff, shoff = header[5:7]
    phsize, phnum, shsize, shnum, names_index = header[9:14]
    if phsize != PROGRAM_HEADER.size or shsize != SECTION_HEADER.size:
        raise ValueError("unexpected header table layout")
    programs = [list(PROGRAM_HEADER.unpack_from(image, phoff + i * phsize)) for i in range(phnum)]
    sections = [list(SECTION_HEADER.unpack_from(image, shoff + i * shsize)) for i in range(shnum)]
    names = sections[names_index]
    strings = image[names[4]:names[4] + names[5]]
    named = {strings[row[0]:strings.index(0, row[0])]: row for row in sections}
    return header, programs, sections, named


def locate_quit(image, text):
    """Find the unique verified store sequence within the executable section."""
    _, _, _, address, offset, size, *_ = text
    pattern = QUIT_CONTEXT + QUIT_STORE + AFTER_STORE
    match = image.find(pattern, offset, offset + size)
    if match == -1 or image.find(pattern, match + 1, offset + size) != -1:
        raise ValueError("expected one matching menu block")
    site = match + len(QUIT_CONTEXT)
    return site, address + site - offset


def check_incoming_edges(original, address):
    """Reject direct branches in the original that enter the replacement interior."""
    args = ["objdump", "-d", "-j", ".text", "--no-show-raw-insn", "--", original]
    targets = set()
    with subprocess.Popen(args, stdout=subprocess.PIPE) as process:
        for line in process.stdout:
            if (
                (match := DIRECT_EDGE.match(line))
                and address < (target := int(match[1], 16)) < address + len(QUIT_STORE)
            ):
                targets.add(target)
        if process.wait() != 0:
            raise subprocess.CalledProcessError(process.returncode, args)
    if targets:
        raise ValueError(f"direct entries into replaced instructions: {sorted(map(hex, targets))}")


def append_translation(image, layout, payload):
    """Extend the existing read-only translation segment and shift ELF metadata."""
    header, programs, sections, named = layout
    translation = named.get(b".dftr")
    if translation is None:
        raise ValueError("missing translation section")
    address, offset, length = translation[3:6]
    insertion = offset + length
    if translation[2] != 2 or header[6] < insertion or header[5] >= insertion:
        raise ValueError("unexpected translation section layout")
    loads = [row for row in programs if row[0] == 1 and row[2] <= offset < row[2] + row[5]]
    if len(loads) != 1:
        raise ValueError("expected exactly one translation segment")
    load = loads[0]
    if (load[1] != 4 or load[5] != load[6] or load[2] + load[5] != insertion or
            load[3] + load[6] != address + length):
        raise ValueError("expected a read-only translation segment ending at the insertion point")
    if any(row is not load and row[5] and row[2] + row[5] > insertion for row in programs):
        raise ValueError("another program segment would be shifted")
    if any(row is not translation and row[2] & 2 and row[4] + row[5] > insertion
           for row in sections if row[1] != 8):
        raise ValueError("an allocated section would be shifted")

    result = bytearray(image[:insertion] + payload + image[insertion:])
    translation[5] += len(payload)
    load[5] += len(payload)
    load[6] += len(payload)
    header[6] += len(payload)
    for row in sections:
        if row[4] >= insertion:
            row[4] += len(payload)
    ELF_HEADER.pack_into(result, 0, *header)
    for index, row in enumerate(programs):
        PROGRAM_HEADER.pack_into(result, header[5] + index * PROGRAM_HEADER.size, *row)
    for index, row in enumerate(sections):
        SECTION_HEADER.pack_into(result, header[6] + index * SECTION_HEADER.size, *row)
    return result, address + length


def main():
    """Write a new executable with an inline eight-byte copy in the Quit branch."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path)
    parser.add_argument("patched", type=Path, help="Matching ELF already patched with a translation section")
    parser.add_argument("dictionary", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    original = args.original.read_bytes()
    if hashlib.sha256(original).hexdigest() != ORIGINAL_SHA256:
        parser.error("this prototype requires the original Steam ELF used to verify the menu buffer")

    image = args.patched.read_bytes()
    layout = elf_layout(image)
    site, address = locate_quit(image, layout[3][b".text"])
    if (site, address) != locate_quit(original, elf_layout(original)[3][b".text"]):
        parser.error("the patched image has a different menu code layout")

    with args.dictionary.open(encoding="latin1", newline="") as stream:
        translations = [row[1].encode("latin1") for row in csv.reader(stream) if len(row) == 2 and row[0] == "Quit"]
    if len(translations) != 1 or not 0 < len(translations[0]) < COPIED_BYTES or b"\0" in translations[0]:
        parser.error("expected one nonempty Quit translation fitting in seven bytes")
    payload = translations[0].ljust(COPIED_BYTES, b"\0")

    check_incoming_edges(args.original, address)
    result, target = append_translation(image, layout, payload)
    # mov rdx,[rip+disp32]; mov [rsi],rdx; sub eax,1
    replacement = b"\x48\x8b\x15" + struct.pack("<i", target - (address + 7)) + b"\x48\x89\x16\x83\xe8\x01"
    assert len(replacement) == len(QUIT_STORE)
    result[site:site + len(replacement)] = replacement
    with args.output.open("xb") as stream:
        stream.write(result)
    shutil.copymode(args.patched, args.output)
    print(f"Quit copy at {address:#x}, eight-byte payload at {target:#x}")


if __name__ == "__main__":
    main()
