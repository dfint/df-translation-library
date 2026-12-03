#!/usr/bin/env python3
"""Compare dictionary matches in assembled strings before and after patching Steam ELF."""

import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path


RECORD_PREFIXES = (
    '{"kind":"assembled_string"',
    '{"kind":"summary"',
    '{"kind":"literal"',
    '{"kind":"interior_string"',
    '{"kind":"immediate_string"',
)


def load_matches(path):
    """Index assembled matches by bytes and store location, and retain the dictionary summary."""
    matches = defaultdict(set)
    other_keys = set()
    summary = None
    with path.open() as report:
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


def main():
    """Write a JSON comparison from two full analyze_executable reports using the same dictionary."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original_report", type=Path)
    parser.add_argument("patched_report", type=Path)
    args = parser.parse_args()
    original, other_keys, summary = load_matches(args.original_report)
    patched, _, _ = load_matches(args.patched_report)
    print(json.dumps({"original_summary": summary, **summarize(original, patched, other_keys)}, indent=2))


if __name__ == "__main__":
    main()
