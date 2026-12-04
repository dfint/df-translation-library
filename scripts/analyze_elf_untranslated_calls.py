#!/usr/bin/env python3
"""Group remaining long ELF translations by reference shape and trace endpoint."""

import argparse
import collections
import json
import re
import struct
import subprocess
from pathlib import Path

from x86_rip_lea import RIP_LEA_SIZE, decode_rip_lea


SECTION = re.compile(r"^\s*\d+\s+(\S+)\s+(\w+)\s+(\w+)\s+\w+\s+(\w+)", re.M)
SYMBOL = re.compile(r"^([0-9a-f]+)\s+\w\s+(.+)$", re.M)
PLT_LABEL = re.compile(r"^([0-9a-f]+) <([^>]+)>:$", re.M)


def tool_output(*command):
    """Returns the text printed by an ELF inspection utility."""
    return subprocess.check_output(command, text=True)


def sections(binary):
    """Returns section extents as size, virtual address and file offset."""
    return {
        match[1]: tuple(int(match[i], 16) for i in (2, 3, 4))
        for match in SECTION.finditer(tool_output("objdump", "-h", "--", binary))
    }


def symbol_names(binary, layout):
    """Maps exported symbol and PLT entry addresses to their names."""
    names = {
        int(match[1], 16): match[2].split("@@", 1)[0]
        for match in SYMBOL.finditer(tool_output("nm", "-D", "-C", "--defined-only", "--", binary))
    }
    plt = [name for name in (".plt", ".plt.sec", ".plt.got") if name in layout]
    if plt:
        flags = [flag for name in plt for flag in ("-j", name)]
        for match in PLT_LABEL.finditer(tool_output("objdump", "-d", *flags, "--", binary)):
            names[int(match[1], 16)] = match[2]
    return names


def load_report(report):
    """Keeps full literals longer than their sources, their references and traces."""
    literals = {}
    references = collections.defaultdict(list)
    traces = collections.defaultdict(list)
    with report.open() as stream:
        for line in stream:
            if not line.startswith(('{"kind":"literal"', '{"kind":"reference"', '{"kind":"trace"')):
                continue
            row = json.loads(line)
            if row["kind"] == "literal":
                length = row["translation_bytes"]
                if length is not None and length > row["original_bytes"]:
                    literals[row["address"]] = row
            elif row["string_address"] in literals:
                if row["kind"] == "reference":
                    references[row["string_address"]].append(row)
                else:
                    key = row["string_address"], row["source_address"]
                    traces[key].append(row)
    return literals, references, traces


def lea_target(image, reference):
    """Returns the destination of a seven-byte RIP-relative LEA, if present."""
    offset = reference["source_file_offset"]
    if reference["instruction_length"] != RIP_LEA_SIZE:
        return None
    decoded = decode_rip_lea(image[offset:offset + RIP_LEA_SIZE])
    if decoded is None:
        return None
    _, displacement = decoded
    return reference["source_address"] + RIP_LEA_SIZE + displacement


def reference_shape(original, reference):
    """Describes how the referring instruction loads or addresses the literal."""
    source = reference["source_file_offset"]
    code = original[source:source + reference["instruction_length"]]
    decoded = decode_rip_lea(code)
    if decoded is not None:
        return "lea " + decoded[0]
    return "bytes " + code.hex(" ")


def call_destination(original, code_section, endpoint):
    """Decodes the direct rel32 call at a trace endpoint when it lies in .text."""
    size, address, offset = code_section
    relative = endpoint - address
    if not 0 <= relative <= size - 5:
        return None
    index = offset + relative
    if original[index] != 0xE8:
        return None
    return endpoint + 5 + struct.unpack_from("<i", original, index + 1)[0]


def mapped_bytes(image, section, address, count):
    """Read bytes only when the full range belongs to this ELF section."""
    size, base, offset = section
    start = address - base
    if not 0 <= start <= size - count:
        return b""
    return image[offset + start:offset + start + count]


def paragraph_stub_patched(original, installed, patched_layout, ref, literal):
    """Check an inline paragraph promoted to heap storage by a generated copy block."""
    if ".dfcp" not in patched_layout:
        return False
    source = ref["source_address"]
    p = ref["source_file_offset"]
    setup_size = 17
    start = p - setup_size
    if (start < 0 or original[start:start + 5] != b"\x48\x89\x1c\x24\xb9"
            or original[p + 7:p + 9] != b"\xf3\xa4" or installed[start] != 0xE9):
        return False
    length = literal["translation_bytes"]
    if length < 16 or struct.unpack_from("<I", installed, p + 24)[0] != length:
        return False

    address = source - setup_size + 5 + struct.unpack_from("<i", installed, start + 1)[0]
    copy_start = 28
    chunk_size = 15
    chunks = length // 16 + 1
    jump = copy_start + chunks * chunk_size
    stub = mapped_bytes(installed, patched_layout[".dfcp"], address, jump + 5)
    if (not stub or stub[0] != 0xBF or stub[5] != 0xE8
            or stub[10:19] != b"\x48\x89\x04\x24\x48\xc7\x44\x24\x10"
            or stub[23] != 0xBA or stub[jump] != 0xE9
            or struct.unpack_from("<I", stub, 1)[0] != length + 1
            or struct.unpack_from("<I", stub, 19)[0] != length
            or address + jump + 5 + struct.unpack_from("<i", stub, jump + 1)[0] != source + 9):
        return False
    first = None
    for index in range(chunks):
        step = copy_start + index * chunk_size
        if stub[step:step + 4] != b"\xf3\x0f\x6f\x05" or stub[step + 8:step + 11] != b"\x0f\x11\x80":
            return False
        target = address + step + 8 + struct.unpack_from("<i", stub, step + 4)[0]
        displacement = min(16 * index, length + 1 - 16)
        if first is None:
            first = target
        if target != first + displacement or struct.unpack_from("<I", stub, step + 11)[0] != displacement:
            return False
    payload = mapped_bytes(installed, patched_layout[".dftr"], first, length + 1)
    return payload.endswith(b"\0") and b"\0" not in payload[:-1]


def reference_relocated(original, installed, patched_layout, ref, literal):
    """Check whether this reference now uses the translation section."""
    if ref["offset_in_string"] != 0 or ".dftr" not in patched_layout:
        return False
    size, address, _ = patched_layout[".dftr"]
    target = lea_target(installed, ref)
    return ((target is not None and address <= target < address + size)
            or paragraph_stub_patched(original, installed, patched_layout, ref, literal))


def classify(original, installed, patched_layout, literal, refs):
    """Determines whether the full literal was replaced and why it may remain."""
    offset = literal["file_offset"]
    encoded = literal["text"]
    text = encoded.encode() if isinstance(encoded, str) else bytes(encoded)
    end = offset + literal["original_bytes"] + 1
    if original[offset:end] != text + b"\0":
        raise ValueError(f"report does not match original ELF at offset {offset:#x}")

    relocated = [ref for ref in refs if reference_relocated(original, installed, patched_layout, ref, literal)]
    if relocated:
        return "relocated" if len(relocated) == len(refs) else "partially_relocated"

    if installed[offset:end] != original[offset:end]:
        return "padding"
    if literal["shared_code"]:
        return "shared_code"
    if not refs:
        return "no_reference"
    if any(ref["offset_in_string"] for ref in refs):
        return "interior_reference"
    return "other_reference_shapes"


def summarize(original, installed, original_layout, patched_layout, names, report):
    """Aggregates unresolved reference shapes and call endpoints per literal."""
    literals, references, traces = load_report(report)
    reasons = collections.Counter()
    buckets = collections.defaultdict(set)
    examples = collections.defaultdict(list)
    single_bucket = collections.Counter()
    opcode_counts = collections.defaultdict(set)
    for address, literal in literals.items():
        refs = references[address]
        reason = classify(original, installed, patched_layout, literal, refs)
        reasons[reason] += 1
        if reason == "partially_relocated":
            refs = [ref for ref in refs if not reference_relocated(original, installed, patched_layout, ref, literal)]
        elif reason != "other_reference_shapes":
            continue

        literal_buckets = set()
        for ref in refs:
            shape = reference_shape(original, ref)
            opcode_counts[shape].add(address)
            paths = traces[address, ref["source_address"]]
            for trace in paths or [{"end": "no_trace"}]:
                ending = trace["end"]
                endpoint = trace.get("end_address")
                target = None
                if ending == "call" and endpoint is not None:
                    target = call_destination(original, original_layout[".text"], endpoint)
                elif ending == "outside_code" and endpoint in names:
                    target = endpoint
                key = shape, ending, target
                literal_buckets.add(key)
                if address in buckets[key]:
                    continue
                buckets[key].add(address)
                if len(examples[key]) < 4:
                    examples[key].append({
                        "text": literal["text"],
                        "source": hex(ref["source_address"]),
                        "endpoint": hex(endpoint) if endpoint is not None else None,
                    })
        if len(literal_buckets) == 1:
            single_bucket[next(iter(literal_buckets))] += 1

    groups = []
    for key, addresses in sorted(buckets.items(), key=lambda item: -len(item[1])):
        shape, ending, target = key
        groups.append({
            "reference_shape": shape,
            "trace_end": ending,
            "target": hex(target) if target is not None else None,
            "symbol": names.get(target),
            "strings": len(addresses),
            "strings_only_in_this_group": single_bucket[key],
            "examples": examples[key],
        })
    return {
        "long_literals": len(literals),
        "by_outcome": dict(reasons),
        "reference_shapes": dict(sorted(
            ((shape, len(addresses)) for shape, addresses in opcode_counts.items()),
            key=lambda item: -item[1],
        )),
        "groups": groups,
    }


def main():
    """Prints a JSON survey from an original ELF, an installed copy and a report."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path, help="Original ELF used to generate the report")
    parser.add_argument("patched", type=Path, help="Patched ELF with a .dftr section")
    parser.add_argument("report", type=Path, help="JSON Lines report from analyze_executable")
    args = parser.parse_args()
    original_layout = sections(args.original)
    patched_layout = sections(args.patched)
    translation = patched_layout.get(".dftr")
    if translation is None or original_layout.get(".text") != patched_layout.get(".text"):
        parser.error("expected matching ELF code layouts and a translation section in the patched file")
    original = args.original.read_bytes()
    installed = args.patched.read_bytes()
    result = summarize(original, installed, original_layout, patched_layout,
                       symbol_names(args.original, original_layout), args.report)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
