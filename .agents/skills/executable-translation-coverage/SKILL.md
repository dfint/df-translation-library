---
name: executable-translation-coverage
description: Measure translation dictionary coverage for Dwarf Fortress executables on Linux and Windows, including keys with at least one replacement and keys with no reported skips. Use to compare builds or list uncovered originals.
---

# Executable translation coverage

Take one or more paths to original executables and a path to a CSV dictionary.
Use explicitly supplied paths first and resolve them to absolute paths before changing directories.

For a request to check local builds with omitted paths, locate the `ai-metarepo` root
relative to the library repository root:

- In a checkout under `ai-metarepo/repos/df-translation-library`, use `../..`.
- In a standalone checkout next to `ai-metarepo`, use `../ai-metarepo`.

Check that the files needed for the omitted inputs exist under the selected root.
If a needed file is missing, ask for the corresponding path. Resolve only the omitted inputs:

- Read `game-installations.local.toml` for installation paths. Look for `dwarfort` on Linux
  and `Dwarf Fortress.exe` on Windows. Determine the installed platform and version for Steam.
  Use a pristine executable or a `.bak` verified to contain the original of the same build.
  Report any installation you skip because you cannot verify its original or build.
- Use `repos/autobuild/translation_build/csv/Russian/dfint_dictionary.csv` for the Russian
  hardcoded-text dictionary. Use the same CSV for every executable in a comparison.

## Generate and validate a report

From the library repository root, pass the resolved paths to the
[coverage script](scripts/measure_coverage.py). Repeat `--source` for each executable.

```sh
python3 -B .agents/skills/executable-translation-coverage/scripts/measure_coverage.py \
    --dictionary "$dictionary" --source "$first_source" --source "$second_source"
```

The script runs the developer CLI, validates its reports, and prints one JSON record per executable.
Temporary patched copies and reports are cleaned up automatically.

Report one row per executable with its path, dictionary size, and separate counts and percentages
for keys found in the executable (`found_keys`, `found_percent`), keys with at least one replacement,
and keys with full coverage. Include the number of keys without any replacement and the build version
and platform when known. All percentages use the total number of distinct dictionary originals as
their denominator. Show null as inapplicable.

A key counts as found if the patcher applied a replacement or reported a skipped ordinary literal
for it. Count a key once even when both happened.

For this metric, a fully covered key has at least one applied replacement and no ordinary literal
reported as skipped by `--untranslated`. A key in both reports' lists had zero replacements.
The skipped CSV covers ordinary literals. Instruction-built strings and suffix replacements can
contribute to coverage, and the reports cannot establish whether all such occurrences were replaced.

Pass `--list-uncovered` to include originals with zero replacements in each record.
Originals that are not UTF-8 are represented as byte arrays.
