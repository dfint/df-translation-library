"""Check the PE and ELF main-menu patch paths on original Dwarf Fortress 53.17 Steam binaries.

Run python3 scripts/test_main_menu.py CLI WINDOWS_EXE LINUX_ELF with GNU objdump on PATH.
Only temporary copies are patched. The binaries are supplied by the caller.
"""

import argparse
import csv
from dataclasses import dataclass
from pathlib import Path
import re
import struct
import subprocess
from tempfile import TemporaryDirectory


@dataclass(frozen=True)
class Button:
    """Independent render-site addresses in the Windows and Linux 53.17 Steam fixtures."""

    original: str
    translation: str
    pe_load: int
    elf_center: int
    elf_call: int


BUTTONS = (
    Button("Continue active game", "Resume", 0x140263A1D, 0x15C1EB1, 0x15C1ED0),
    Button("Start new game in existing world", "Existing world", 0x140263AA4, 0x15C1F17, 0x15C1F33),
    Button("Create new world", "New map", 0x140263B33, 0x15C1E57, 0x15C1E72),
    Button("Object testing arena", "Test arena", 0x140263BB3, 0x15C1DFC, 0x15C1E1B),
    Button("Mods", "Add-ons", 0x140263C3A, 0x15C1DA1, 0x15C1DBD),
    Button("Settings", "Preferences", 0x140263CB6, 0x15C1D56, 0x15C1D6B),
    Button("About DF", "Credits", 0x140263D36, 0x15C1CB6, 0x15C1CCB),
    Button("Quit", "Leave", 0x140263DB3, 0x15C1F71, 0x15C1F8B),
)


class Image:
    """Read file-backed addresses and relative instruction operands from an objdump image."""

    def __init__(self, path):
        self.data = path.read_bytes()
        self.sections = {}
        headers = subprocess.check_output(["objdump", "-h", "--", path], text=True)
        for name, size, address, offset in re.findall(
            r"^\s*\d+\s+(\S+)\s+([\da-f]+)\s+([\da-f]+)\s+[\da-f]+\s+([\da-f]+)\s+2\*\*",
            headers, re.MULTILINE,
        ):
            self.sections[name] = (int(address, 16), int(offset, 16), int(size, 16))

    def offset(self, section, address, length):
        """Map an address range, requiring it to fit in the expected section."""
        base, offset, size = self.sections[section]
        assert 0 <= address - base <= size - length, (section, hex(address), length)
        return offset + address - base

    def read(self, section, address, length):
        """Read bytes at the specified virtual address."""
        start = self.offset(section, address, length)
        return self.data[start:start + length]

    def target(self, section, address, opcode):
        """Resolve a RIP-relative load, call or jump after checking its opcode."""
        instruction = self.read(section, address, len(opcode) + 4)
        assert instruction.startswith(opcode), (hex(address), instruction.hex())
        return address + len(instruction) + struct.unpack_from("<i", instruction, len(opcode))[0]


def patch(cli, source, dictionary, output):
    """Run the public patch command, requiring a fresh output file."""
    subprocess.run(
        [cli, "patch_executable", "--source", source, "--dictionary", dictionary, "--output", output],
        check=True,
    )
    return Image(output)


def test_windows(cli, source, dictionary, work):
    """Check the entire menu dispatch and reject a draw using a different frame slot."""
    original = Image(source)
    load = bytes.fromhex("0f 10 05")  # movups xmm0, [rip+disp32]
    store = bytes.fromhex("0f 11 03")  # movups [rbx], xmm0
    result = patch(cli, source, dictionary, work / "menu.exe")
    for button in BUTTONS:
        # The original first load copies 4, 8 or 16 bytes depending on the label length.
        original_load = load
        if len(button.original) == 4:
            original_load = bytes.fromhex("8b 05")  # mov eax, [rip+disp32]
        elif len(button.original) == 8:
            original_load = bytes.fromhex("f2 0f 10 05")  # movsd xmm0, [rip+disp32]
        target = original.target(".text", button.pe_load, original_load)
        label = button.original.encode() + b"\0"
        assert original.read(".rdata", target, len(label)) == label, button.original
        payload = result.target(".text", button.pe_load, load)
        expected = button.translation.encode() + b"\0"
        assert result.read(".dftr", payload, len(expected)) == expected, button.original
        assert result.read(".text", button.pe_load + len(load) + 4, len(store)) == store, button.original

    # Changing only the draw's RBP displacement must invalidate the menu family.
    draw = bytes.fromhex("48 8d 95")  # lea rdx, [rbp+disp32]
    site = next(button.pe_load for button in BUTTONS if button.original == "Create new world")
    arm = original.read(".text", site, 128)
    assert arm.count(draw) == 1
    modified = bytearray(original.data)
    modified[original.offset(".text", site + arm.index(draw) + len(draw), 4)] ^= 1
    mismatch = work / "different-frame.exe"
    mismatch.write_bytes(modified)
    result = patch(cli, mismatch, dictionary, work / "rejected.exe")
    for button in BUTTONS:
        assert result.read(".text", button.pe_load, 10) == original.read(".text", button.pe_load, 10), button.original


def test_linux(cli, source, dictionary, work):
    """Follow each button's draw path and verify its translated text and centering."""
    original = Image(source)
    result = patch(cli, source, dictionary, work / "dwarfort")
    subtract = bytes.fromhex("83 e8")  # sub eax, imm8
    for button in BUTTONS:
        for image, text in ((original, button.original), (result, button.translation)):
            center = subtract + bytes([(len(text) - 1) // 2])
            assert image.read(".text", button.elf_center, len(center)) == center, button.original
        constructor = original.target(".text", button.elf_call, b"\xe8")
        stub = result.target(".text", button.elf_call, b"\xe8")
        payload = result.target(".dfcp", stub, bytes.fromhex("48 8d 35"))  # lea rsi, [rip+disp32]
        expected = button.translation.encode() + b"\0"
        assert result.read(".dftr", payload, len(expected)) == expected, button.original
        assert result.target(".dfcp", stub + 7, b"\xe9") == constructor, button.original


if __name__ == "__main__":
    if not __debug__:
        raise SystemExit("Run without -O to enable the regression assertions.")
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("cli", "windows_exe", "linux_elf"):
        parser.add_argument(argument, type=Path)
    args = parser.parse_args()
    with TemporaryDirectory() as directory:
        work = Path(directory)
        dictionary = work / "menu.csv"
        with dictionary.open("w", encoding="ascii", newline="") as output:
            writer = csv.writer(output)
            for button in BUTTONS:
                writer.writerow((button.original, f"  {button.translation}   "))
        test_windows(args.cli.resolve(), args.windows_exe, dictionary, work)
        test_linux(args.cli.resolve(), args.linux_elf, dictionary, work)
