"""Read the uncovered dictionary originals from a patch_executable coverage report."""

import json


def load_uncovered_keys(path):
    """Return byte-exact originals and verify the report's declared key counts."""
    with path.open(encoding="utf-8") as stream:
        summary = json.loads(next(stream))
        if summary["kind"] != "summary":
            raise ValueError(f"{path}: expected a coverage summary")
        keys = set()
        for line in stream:
            row = json.loads(line)
            if row["kind"] == "rejection":
                continue
            if row["kind"] != "uncovered_key":
                raise ValueError(f"{path}: expected an uncovered key")
            original = row["original"]
            key = original.encode() if isinstance(original, str) else bytes(original)
            if key in keys:
                raise ValueError(f"{path}: repeated uncovered key")
            keys.add(key)
    if (len(keys) != summary["uncovered_keys"] or
        len(keys) + summary["covered_keys"] != summary["dictionary_keys"]):
        raise ValueError(f"{path}: coverage counts do not match its keys")
    return keys
