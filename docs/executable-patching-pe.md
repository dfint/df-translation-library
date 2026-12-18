# PE32+ patching

This page describes the current PE32+ implementation. See the
[general executable patching overview](executable-patching.md) for common patching behavior and CLI usage.

## References, literals, and lengths

The patcher locates four-byte-aligned string literals in `.rdata`, their RIP-relative references to the start
or interior of a literal, and absolute references represented by `DIR64` relocations. Runs of at least three
adjacent aligned `DIR64` slots targeting string data are treated as pointer tables; their targets are
protected from ordinary literal replacement.

String consumers are classified by verified instruction patterns. For NUL-terminated consumers, the patcher
checks the relevant pointer registers and wrapper behavior. For explicit-length consumers, it verifies the
length operand and its connection to the consumer before changing both the address and length.

The implementation recognizes several forms of conditional pointer and length selection, including shared
length loads, paired choices, `cmov`, and `setne` patterns. For longer translations, if only some references to
a literal can be safely redirected, the patcher relocates those verified references to `.dftr` and keeps the
original bytes in `.rdata` for the remaining references (which stay untranslated).

Translations are stored in `.dftr`; out-of-line code is stored in `.dfcp`. Before adding sections, the patcher
checks section-table capacity, alignment, certificate constraints, and relative-branch range while preserving
existing section addresses.

## Recognized assembled strings

The PE implementation includes structural recognizers for:

- Short MSVC strings with inline buffers and longer heap-backed string forms.
- Main-menu text assembled from branches into a shared buffer. The patcher verifies the shared capacity and
  keeps the original centering calculation.
- The `Histories of ` append chain, with writes bounded by the capacity available on each path.
- Selected long UI strings assembled from SIMD and scalar fragments, when buffer writes and the rendering
  consumer can be verified.

These recognizers only patch paths that satisfy their structural checks. Unrecognized or ambiguous code is
left unchanged.

## Analysis

Use the original executable for analysis and write the patched copy to a separate destination:

```sh
cli=cli/zig-out/bin/df_translation_cli
original="path/to/Dwarf Fortress.exe.bak"
work=$(mktemp -d)

"$cli" patch_executable --source "$original" --dictionary dfint_dictionary.csv \
  --output "$work/Dwarf Fortress.exe" --coverage "$work/coverage.jsonl"
"$cli" analyze_executable --source "$original" --dictionary dfint_dictionary.csv \
  > "$work/analysis.jsonl"
```

`analyze_executable` reports recognized references and structural blockers, including pointer-table protection,
interior targets, and length-analysis results. The `analyze_pe_patch_candidates.py`, `analyze_pe_too_long.py`,
and `analyze_assembled_strings.py` scripts can be used to inspect further candidates and group `too_long` skips.

## Tested versions

Measured against the Russian `dictionary.csv` (~25,735 matched executable strings per build):

| Build | Covered keys | Full | Partial | Coverage | Untranslated | Protected |
| --- | --- | --- | --- | --- | --- | --- |
| DF 53.15 win64 | 24,649 / 25,704 | 24,007 (93.40%) | 642 (2.50%) | 95.90% | 903 | 152 |
| DF 53.16 win64 | 24,665 / 25,739 | 24,022 (93.33%) | 643 (2.50%) | 95.83% | 922 | 152 |
| DF 53.17 win64 | 24,651 / 25,735 | 24,005 (93.28%) | 646 (2.51%) | 95.79% | 924 | 160 |
| DF 53.18 win64 | 24,650 / 25,734 | 24,008 (93.29%) | 642 (2.49%) | 95.79% | 925 | 159 |
