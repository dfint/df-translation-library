#!/usr/bin/env python3
"""Cross-check missing dictionary keys against ELF bytes and reconstructed stores."""

import argparse
import json
import mmap
import subprocess
from collections import Counter, defaultdict
from pathlib import Path

from analyze_assembled_strings import SECTION


def allocated_sections(executable):
    """Yield the address and file boundaries of allocated sections with contents."""
    headers = subprocess.check_output(["objdump", "-h", "--", executable], text=True)
    if "file format elf64-x86-64" not in headers:
        raise ValueError("expected an x86-64 ELF file")
    for match in SECTION.finditer(headers):
        name, size, address, offset = match.groups()
        flags = headers[match.end():].split("\n", 2)[1]
        if "CONTENTS" in flags and "ALLOC" in flags:
            yield name, int(address, 16), int(offset, 16), int(size, 16)


def find_bytes(image, sections, key):
    """Report exact byte matches, retaining the first address of each boundary pattern."""
    for name, address, offset, size in sections:
        end = offset + size
        position = image.find(key, offset, end)
        boundaries = set()
        while position != -1:
            start_boundary = position == offset or image[position - 1] == 0
            after = position + len(key)
            end_boundary = after < end and image[after] == 0
            boundary = start_boundary, end_boundary
            if boundary not in boundaries:
                boundaries.add(boundary)
                yield {
                    "section": name,
                    "address": hex(address + position - offset),
                    "at_nul_boundary": start_boundary,
                    "nul_terminated": end_boundary,
                }
            position = image.find(key, position + 1, end)


def build_report(executable, analysis, assembly):
    """Join analyzer misses with scanner candidates and byte evidence."""
    missing = {}
    expected = None
    with analysis.open(encoding="utf-8") as stream:
        header = json.loads(stream.readline())
        if header.get("kind") != "header" or header.get("format") != "ELF64":
            raise ValueError("expected an ELF64 analyze_executable report")
        for line in stream:
            record = json.loads(line)
            if record["kind"] == "dictionary_entry" and record["status"] == "not_found":
                text = record["text"]
                key = text.encode("utf-8") if isinstance(text, str) else bytes(text)
                missing[key] = text
            if record["kind"] == "summary":
                expected = record["dictionary_entries_not_found"]
    if len(missing) != expected:
        raise ValueError("analysis summary does not match the list of missing keys")

    sites = defaultdict(list)
    with assembly.open(encoding="utf-8") as stream:
        for match in json.load(stream)["dictionary_matches"]:
            sites[match["text"].encode("latin-1")].append(match)

    results = []
    sections = list(allocated_sections(executable))
    with executable.open("rb") as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as image:
        for key, text in sorted(missing.items()):
            matches = list(find_bytes(image, sections, key)) if key else []
            stores = sites[key]
            if any(len(store["stores"]) > 1 for store in stores):
                category = "assembled_candidate"
            elif stores:
                category = "single_store_candidate"
            elif any(match["section"] == ".rodata" and match["nul_terminated"] for match in matches):
                category = "rodata_nul_terminated"
            elif any(match["section"] == ".rodata" for match in matches):
                category = "rodata_nonterminated"
            elif matches:
                category = "other_section_bytes"
            else:
                category = "unresolved"
            results.append({"text": text, "category": category, "bytes": matches, "stores": stores})

    return {
        "missing": len(missing),
        "counts": dict(Counter(record["category"] for record in results)),
        "entries": results,
    }


def main():
    """Read the outputs of both analyzers and emit a JSON report."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    parser.add_argument("analysis", type=Path, help="JSONL from analyze_executable")
    parser.add_argument("assembly", type=Path, help="JSON from analyze_assembled_strings.py")
    args = parser.parse_args()
    print(json.dumps(build_report(args.executable, args.analysis, args.assembly), indent=2))


if __name__ == "__main__":
    main()
