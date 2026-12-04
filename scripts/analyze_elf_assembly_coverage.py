#!/usr/bin/env python3
"""Compare dictionary matches in assembled strings before and after patching Steam ELF."""

import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
import json
from pathlib import Path
import re
import subprocess

from analyze_assembled_strings import INSTRUCTION
from coverage_keys import load_uncovered_keys


RECORD_PREFIXES = (
    '{"kind":"assembled_string"',
    '{"kind":"summary"',
    '{"kind":"literal"',
    '{"kind":"interior_string"',
    '{"kind":"immediate_string"',
)
DIRECT_CALL = re.compile(r"^(?:0x)?([0-9a-f]+)(?:\s+<([^>]+)>)?$")
LOOKAHEAD_BYTES = 96


def load_matches(path):
    """Index assembled matches by bytes and store location, and retain the dictionary summary."""
    matches = defaultdict(set)
    other_keys = set()
    summary = None
    with path.open(encoding="utf-8") as report:
        for line in report:
            if not line.startswith(RECORD_PREFIXES):
                continue
            row = json.loads(line)
            if row["kind"] == "summary":
                summary = row
                continue
            if row.get("translation_bytes") is None:
                continue
            text = row["text"]
            key = text.encode() if isinstance(text, str) else bytes(text)
            if row["kind"] == "assembled_string":
                matches[key].add((
                    row["first_store"], row["last_store"], row["base_register_slot"], row["displacement"],
                    row["terminated"], row["multiple_text_stores"],
                ))
            else:
                other_keys.add(key)
    if summary is None:
        raise ValueError(f"{path} has no summary record")
    return matches, other_keys, summary


def summarize(original, patched, other_keys):
    """Count surviving original matches and distinguish keys with mixed surviving and lost matches."""
    counts = Counter()
    surviving_shapes = defaultdict(set)
    untouched_assembly_only_shapes = defaultdict(set)
    shape_sites = Counter()
    for key, sites in original.items():
        surviving = sites & patched.get(key, set())
        counts["original_sites"] += len(sites)
        counts["surviving_sites"] += len(surviving)
        counts["assembly_keys"] += 1
        assembly_only = key not in other_keys
        if assembly_only:
            counts["assembly_only_keys"] += 1
        if not surviving:
            counts["keys_without_surviving_sites"] += 1
        elif surviving != sites:
            counts["keys_with_mixed_sites"] += 1
        else:
            counts["keys_with_all_sites_surviving"] += 1
            if assembly_only:
                counts["assembly_only_keys_with_all_sites_surviving"] += 1
        for _, _, _, _, terminated, multiple in surviving:
            shape = ("multiple" if multiple else "single") + ("_terminated" if terminated else "_unterminated")
            shape_sites[shape] += 1
            surviving_shapes[shape].add(key)
            if assembly_only and surviving == sites:
                untouched_assembly_only_shapes[shape].add(key)
    return {
        "coverage": dict(counts),
        "surviving_shapes": {
            shape: {
                "sites": count,
                "keys": len(surviving_shapes[shape]),
                "assembly_only_keys_with_all_sites_surviving": len(untouched_assembly_only_shapes[shape]),
            }
            for shape, count in sorted(shape_sites.items())
        },
    }


def scan_windows(addresses):
    """Merge overlapping lookahead windows for the last stores."""
    windows = []
    for address in sorted(addresses):
        end = address + LOOKAHEAD_BYTES
        if windows and address <= windows[-1][1]:
            windows[-1] = windows[-1][0], end
        else:
            windows.append((address, end))
    return windows


def next_calls(executable, addresses):
    """Find the first straight-line direct call after each store within its lookahead window."""
    calls = {}
    for start, stop in scan_windows(addresses):
        disassembly = subprocess.check_output([
            "objdump", "-d", "-w", "-Mintel", f"--start-address={start}", f"--stop-address={stop}", "--", executable,
        ], text=True)
        instructions = []
        for line in disassembly.splitlines():
            match = INSTRUCTION.match(line)
            if match:
                instructions.append((int(match[1], 16), match[2], match[3].strip()))
            elif "(bad)" in line or ".byte" in line:
                address = line.partition(":")[0].strip()
                if address:
                    instructions.append((int(address, 16), "invalid", ""))
        positions = [instruction[0] for instruction in instructions]
        for address in positions:
            if address not in addresses:
                continue
            cursor = bisect_right(positions, address)
            setup = []
            for following, mnemonic, operands in instructions[cursor:]:
                if following - address >= LOOKAHEAD_BYTES:
                    break
                if mnemonic.startswith("call"):
                    target = DIRECT_CALL.fullmatch(operands)
                    if target:
                        calls[address] = (int(target[1], 16), target[2], following, setup)
                    break
                if mnemonic.startswith(("j", "ret", "loop", "int", "sys", "iret")) or mnemonic in {
                    "bnd", "hlt", "invalid", "notrack", "ud2",
                }:
                    break
                setup.append(f"{mnemonic} {operands}".rstrip())
    return calls


def group_consumers(executable, original, patched, other_keys, uncovered=None):
    """Rank nearby direct calls for surviving, terminated, multi-store assembly-only matches."""
    candidates = {
        (key, site)
        for key, sites in original.items()
        if (uncovered is None or key in uncovered)
        and key not in other_keys and sites <= patched.get(key, set())
        for site in sites
        if site[4] and site[5]
    }
    calls = next_calls(executable, {site[1] for _, site in candidates})
    groups = defaultdict(list)
    unresolved = set()
    for key, site in sorted(candidates):
        call = calls.get(site[1])
        if call is None:
            unresolved.add((key, site))
            continue
        groups[call[0]].append((key, site, call))

    rows = []
    for target, matches in groups.items():
        rows.append({
            "target": hex(target),
            "symbol": matches[0][2][1],
            "distinct_keys": len({key for key, _, _ in matches}),
            "assembly_sites": len(matches),
            "call_sites": len({call[2] for _, _, call in matches}),
            "examples": [
                {
                    "text": key.decode("utf-8", errors="backslashreplace"),
                    "last_store": hex(site[1]),
                    "call": hex(call[2]),
                    "intervening_instructions": call[3],
                }
                for key, site, call in matches[:3]
            ],
        })
    rows.sort(key=lambda row: (-row["distinct_keys"], -row["assembly_sites"], row["target"]))
    return {
        "filtered_to_uncovered_keys": uncovered is not None,
        "candidate_keys": len({key for key, _ in candidates}),
        "candidate_sites": len(candidates),
        "sites_without_nearby_direct_call": len(unresolved),
        "nearby_direct_calls": rows,
    }


def main():
    """Write a JSON comparison from two full analyze_executable reports using the same dictionary."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original_report", type=Path)
    parser.add_argument("patched_report", type=Path)
    parser.add_argument("--original", type=Path, help="Group surviving candidates by nearby direct calls in this ELF")
    parser.add_argument("--coverage", type=Path, help="Keep only keys without an applied replacement")
    args = parser.parse_args()
    if args.coverage and not args.original:
        parser.error("--coverage requires --original")
    original, other_keys, summary = load_matches(args.original_report)
    patched, _, _ = load_matches(args.patched_report)
    report = {"original_summary": summary, **summarize(original, patched, other_keys)}
    if args.original is not None:
        uncovered = load_uncovered_keys(args.coverage) if args.coverage else None
        report["consumer_candidates"] = group_consumers(args.original, original, patched, other_keys, uncovered)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
