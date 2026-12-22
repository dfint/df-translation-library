"""Measure dictionary coverage using the executable patcher's reports."""

import argparse
import csv
import json
import subprocess
import sys
from pathlib import Path
from tempfile import TemporaryDirectory


REPO = Path(__file__).resolve().parents[4]
sys.path.insert(0, str(REPO / "scripts"))
from coverage_keys import load_uncovered_keys


def summarize(output, list_uncovered):
    """Count found keys, keys with replacements, and keys with no reported skips."""
    report = output / "coverage.jsonl"
    uncovered = load_uncovered_keys(report)
    with report.open(encoding="utf-8") as stream:
        summary = json.loads(stream.readline())
        if list_uncovered:
            summary["uncovered_originals"] = [
                row["original"]
                for line in stream
                for row in (json.loads(line),)
                if row["kind"] == "uncovered_key"
            ]
    with (output / "skipped.csv").open(encoding="utf-8", errors="surrogateescape", newline="") as stream:
        skipped = {original.encode("utf-8", "surrogateescape") for original, _ in csv.reader(stream)}

    partial = skipped - uncovered
    total = summary["dictionary_keys"]
    covered = summary["covered_keys"]
    found = covered + len(skipped & uncovered)
    full = covered - len(partial)
    return {
        **summary,
        "found_keys": found,
        "found_percent": 100 * found / total if total else None,
        "partially_covered_keys": len(partial),
        "fully_covered_keys": full,
        "full_coverage_percent": 100 * full / total if total else None,
    }


def main():
    """Patch each source to a temporary copy and print its coverage summary."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dictionary", type=Path, required=True)
    parser.add_argument("--source", type=Path, action="append", required=True)
    parser.add_argument("--list-uncovered", action="store_true")
    args = parser.parse_args()
    dictionary = args.dictionary.resolve()

    for source_arg in args.source:
        source = source_arg.absolute()
        with TemporaryDirectory(prefix="executable-coverage-") as directory:
            output = Path(directory)
            subprocess.run(
                [
                    "zig", "build", "run", "-Ddev=true", "-Doptimize=ReleaseFast", "--",
                    "patch_executable", "--source", str(source), "--dictionary", str(dictionary),
                    "--output", str(output / "patched"), "--coverage", str(output / "coverage.jsonl"),
                    "--untranslated", str(output / "skipped.csv"),
                ],
                cwd=REPO / "cli",
                stdout=sys.stderr,
                check=True,
            )
            print(json.dumps({"source": str(source), **summarize(output, args.list_uncovered)}), flush=True)


if __name__ == "__main__":
    main()
