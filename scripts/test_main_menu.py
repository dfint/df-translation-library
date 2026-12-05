"""Check the PE and ELF main-menu patch paths on original Dwarf Fortress 53.17 Steam binaries.

Run python3 scripts/test_main_menu.py CLI WINDOWS_EXE LINUX_ELF with GNU objdump on PATH.
Only temporary copies are patched. The binaries are supplied by the caller.
"""

import argparse
from pathlib import Path
import re
import struct
import subprocess
from tempfile import TemporaryDirectory

from prototype_elf_quit_copy import elf_layout, locate_quit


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

    def sites(self, pattern):
        """Yield matching instruction addresses inside the original text section."""
        base, offset, size = self.sections[".text"]
        for match in re.compile(pattern, re.DOTALL).finditer(self.data, offset, offset + size):
            yield base + match.start() - offset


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
    label = b"Create new world\0"
    sites = []
    data_base, _, data_size = original.sections[".rdata"]
    for address in original.sites(re.escape(load) + b".{4}" + re.escape(store)):
        target = original.target(".text", address, load)
        if (data_base <= target <= data_base + data_size - len(label)
                and original.read(".rdata", target, len(label)) == label):
            sites.append(address)
    (site,) = sites
    result = patch(cli, source, dictionary, work / "menu.exe")
    payload = result.target(".text", site, load)
    assert result.read(".dftr", payload, 8) == b"New map\0"

    # Changing only the draw's RBP displacement must invalidate the menu family.
    draw = bytes.fromhex("48 8d 95")  # lea rdx, [rbp+disp32]
    arm = original.read(".text", site, 128)
    assert arm.count(draw) == 1
    modified = bytearray(original.data)
    modified[original.offset(".text", site + arm.index(draw) + len(draw), 4)] ^= 1
    mismatch = work / "different-frame.exe"
    mismatch.write_bytes(modified)
    result = patch(cli, mismatch, dictionary, work / "rejected.exe")
    assert result.read(".text", site, 10) == original.read(".text", site, 10)


def test_linux(cli, source, dictionary, work):
    """Check Quit's visible width and follow the constructor call to its translated label."""
    original = Image(source)
    _, site = locate_quit(original.data, elf_layout(original.data)[3][b".text"])
    # In this build the coordinate calculation ends with a RIP-relative store before the call.
    coordinates = bytes.fromhex("66 0f d6 05")  # movq [rip+disp32], xmm0
    arm = original.read(".text", site, 48)
    assert arm.count(coordinates) == 1
    call = site + arm.index(coordinates) + len(coordinates) + 4
    constructor = original.target(".text", call, b"\xe8")
    result = patch(cli, source, dictionary, work / "dwarfort")
    assert result.read(".text", site + 6, 3) == bytes.fromhex("83 e8 03")  # sub eax, 3
    stub = result.target(".text", call, b"\xe8")
    payload = result.target(".dfcp", stub, bytes.fromhex("48 8d 35"))  # lea rsi, [rip+disp32]
    assert result.read(".dftr", payload, 8) == b"New map\0"
    assert result.target(".dfcp", stub + 7, b"\xe9") == constructor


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
        dictionary.write_bytes(b'"Create new world","  New map   "\n"Quit","  New map   "\n')
        test_windows(args.cli.resolve(), args.windows_exe, dictionary, work)
        test_linux(args.cli.resolve(), args.linux_elf, dictionary, work)
