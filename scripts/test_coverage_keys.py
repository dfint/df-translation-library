"""Regression tests for coverage_keys.py."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from coverage_keys import load_uncovered_keys


class LoadUncoveredKeysTests(unittest.TestCase):
    def test_skips_rejection_records_and_loads_uncovered_keys(self):
        rows = [
            {
                "kind": "summary",
                "dictionary_keys": 3,
                "covered_keys": 2,
                "uncovered_keys": 1,
            },
            {
                "kind": "rejection",
                "format": "elf",
                "stage": "mutation_copy",
                "reason": "guard_not_found",
            },
            {
                "kind": "uncovered_key",
                "original": "hello",
            },
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "coverage.jsonl"
            path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
            self.assertEqual(load_uncovered_keys(path), {b"hello"})

    def test_rejects_unknown_record_kind(self):
        rows = [
            {
                "kind": "summary",
                "dictionary_keys": 1,
                "covered_keys": 1,
                "uncovered_keys": 0,
            },
            {
                "kind": "unexpected",
            },
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            path = Path(tmpdir) / "coverage.jsonl"
            path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_uncovered_keys(path)


if __name__ == "__main__":
    unittest.main()
