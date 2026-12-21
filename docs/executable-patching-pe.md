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

## Remaining gaps and investigation notes (DF 53.18 win64)

Measured on DF 53.18 win64 with `autobuild` Russian `dfint_dictionary.csv` (`25,686` matched strings): after adding backward-jump support to `peLengthOperand` and `exploreCStringPath` (`outside_code` group reduced from `96` to `13`), `24,736` strings are patched (`96.30%`), `808` remain `too_long`, and space-padded shortenings dropped from `1,069` to `882`.

### Approaches tested without coverage gain

- **`shared_pointer_instruction` bypass for `peLengthOperand`**: Allowing `peLengthOperand` in `assessPeTargetCached` (`relocation_patch.zig`) when `touchesOtherOwner` is true (without `touchesDifferentInstruction` or `hasInteriorEntry`) produced `0` additional patches (`24,651 -> 24,651`). Sites like `"held by "` (`0xd229b`) and `"Scale interface to fit grid height/width"` (`0x23b14f`) have a real incoming branch target at `lea rdx` that bypasses `mov r8d, len`, so `guardLengthSetup` in `pe.zig` clears `preceding_r8d_distance`.
- **`[rsp+disp]` decoding alone in `pe_inline_copy.zig`**: Extending `memory()`, `fragmentEnd()`, `verifyConsumer()`, `verifiesHeapCleanup()`, and `writeHeap()` to handle `rsp+disp` (SIB `0x24`) produced `0` new inline copies (`131 -> 131`). Only `9` of the `146` `movsd` (`<16` byte) `too_long` literals use `[rsp+disp8]`; in those cases (e.g. `"Site Government"` at `0xd00d8`, `"Vessel Crew"` at `0xd011a`), `xorps` and `capacity = 0xf` are hoisted before the switch arms, and each arm ends with a `jmp` (`0xd024f`) to a non-`isTextConsumer` UI/string builder.
- **`reachesAppend` with immediate NUL in `pe_heap_copy.zig` (`append_string`)**: Allowing immediate `0` NUL termination before `reachesAppend` produced `0` new out-of-line copies (`132 -> 132`).
- **`pe_cmov_length.zig` (`"Organize Combat Training"` / `"Lead Combat Training"` at `0xa4770`)**: Already matched by `GUARDED_PRELUDE_SIZE` in `pe_cmov_length.zig`; skipped by `.pdata` unwind-frame safety checks (`supportsStubFrameWithOptions`), which must not be relaxed.
- **Note on `too_long` accounting**: Some literals patched in `.text` by `pe_heap_copy` or `pe_inline_copy` (e.g. `"It has no writing."` at `0xb58d0`, `"Thin mist"` at `0xfb85f`) still appear as `too_long` in `patch_stats` and `analyze_executable` because `planPeHeapCopies` and `planPeInlineCopies` do not mark the `.rdata` `Entry` as `.relocated`.

### Remaining `too_long` groups (`808` total)

- `inline_simd_or_mov_copy` (`416`): `movups` (`206`), `movsd` (`146`, mostly `rbp+disp` with hoisted `xorps` or a consumer other than `isTextConsumer`), `movaps` (`18`), and scalar `mov` (`46`). Uncovered `pe_heap_copy` cases include register-sourced NUL terminators (e.g. `mov BYTE PTR [rax+0x10], bl`) and different post-copy consumers (`std::string::append` of another string, or intermediate calls before rendering).
- `std::string::append` (`0x70f50`, `133`) and `std::string::assign` (`0x70e10`, `59`): mostly blocked by incoming branches on `lea rdx` (`shared_pointer_instruction`, `142` refs) or `.pdata` frame limits.
- Non-`rdx`/`r8` pointer loads (`lea_rcx` `63`, `lea_rax` `23`, `lea_r9` `15`, `lea_rsi` `7`, etc.).
- Smaller wrappers: `0x713c0` (`std::string::operator==`, `11` — verify comparison safety before translating), `0x70aa0` (`8`), `0x70ac0` (`8`), `0x4ffce0` (`std::string::insert`, `6`), `0xec4f0` (`operator+`, `3`), and `no_refs` (`4`).
