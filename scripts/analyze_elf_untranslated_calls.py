#!/usr/bin/env python3
"""Group remaining long ELF translations by reference shape and trace endpoint."""

import argparse
import collections
import json
import re
import struct
import subprocess
from pathlib import Path


SECTION = re.compile(r"^\s*\d+\s+(\S+)\s+(\w+)\s+(\w+)\s+\w+\s+(\w+)", re.M)
SYMBOL = re.compile(r"^([0-9a-f]+)\s+\w\s+(.+)$", re.M)
PLT_LABEL = re.compile(r"^([0-9a-f]+) <([^>]+)>:$", re.M)
REGISTERS = ("rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
             "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15")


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
    code = image[offset:offset + 7]
    if reference["instruction_length"] != 7 or len(code) != 7:
        return None
    if code[0] & 0xF8 != 0x48 or code[1] != 0x8D or code[2] & 0xC7 != 5:
        return None
    return reference["source_address"] + 7 + struct.unpack_from("<i", code, 3)[0]


def reference_shape(original, reference):
    """Describes how the referring instruction loads or addresses the literal."""
    source = reference["source_file_offset"]
    code = original[source:source + reference["instruction_length"]]
    if lea_target(original, reference) is not None:
        register = ((code[2] >> 3) & 7) + (8 if code[0] & 4 else 0)
        return "lea " + REGISTERS[register]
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


def classify(original, installed, section, literal, refs):
    """Determines whether the full literal was replaced and why it may remain."""
    offset = literal["file_offset"]
    encoded = literal["text"]
    text = encoded.encode() if isinstance(encoded, str) else bytes(encoded)
    end = offset + literal["original_bytes"] + 1
    if original[offset:end] != text + b"\0":
        raise ValueError(f"report does not match original ELF at offset {offset:#x}")

    size, address, _ = section
    if any(
        ref["offset_in_string"] == 0
        and (target := lea_target(installed, ref)) is not None
        and address <= target < address + size
        for ref in refs
    ):
        return "relocated"

    if installed[offset:end] != original[offset:end]:
        return "padding"
    if literal["shared_code"]:
        return "shared_code"
    if not refs:
        return "no_reference"
    if any(ref["offset_in_string"] for ref in refs):
        return "interior_reference"
    return "other_reference_shapes"


def summarize(original, installed, original_layout, new_section, names, report):
    """Aggregates unresolved reference shapes and call endpoints per literal."""
    literals, references, traces = load_report(report)
    reasons = collections.Counter()
    buckets = collections.defaultdict(set)
    examples = collections.defaultdict(list)
    single_bucket = collections.Counter()
    opcode_counts = collections.defaultdict(set)
    for address, literal in literals.items():
        refs = references[address]
        reason = classify(original, installed, new_section, literal, refs)
        reasons[reason] += 1
        if reason != "other_reference_shapes":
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
    parser.add_argument("patched", type=Path, help="Patched ELF with a .df_translations section")
    parser.add_argument("report", type=Path, help="JSON Lines report from analyze_executable")
    args = parser.parse_args()
    original_layout = sections(args.original)
    patched_layout = sections(args.patched)
    if ".df_translations" not in patched_layout or original_layout.get(".text") != patched_layout.get(".text"):
        parser.error("expected matching ELF code layouts and a .df_translations section in the patched file")
    original = args.original.read_bytes()
    installed = args.patched.read_bytes()
    result = summarize(original, installed, original_layout, patched_layout[".df_translations"],
                       symbol_names(args.original, original_layout), args.report)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
