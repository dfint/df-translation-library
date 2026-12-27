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

## Current coverage and implemented patterns (DF 53.18 win64)

Measured on DF 53.18 win64 with `df_53_17_win/dfint-data/dictionary.csv` (`25,763` matched strings): **`24,959`** patched (**96.88%**, `12,282` relocated, `404` padded, `261` inline copies, `146` out-of-line copies), **`539`** `too_long`:

- **PE merged-branch splitting (`pe_branch_mutation.zig`)**: Splits merged `std::string::assign` / `std::string::append` arms (such as `lea rdx/rcx; ...; jmp merge` with a verified `old_length` load into `r8` before or after `lea`) by redirecting the `lea` to a non-calling `.dfcp` stub (with chained `.pdata` unwind support via `allow_handlers = true` for non-faulting replays) that loads the translated pointer and length, replays non-RIP-relative setup instructions, and jumps to the `call` in `.text`.
- **Inline and heap copies (`pe_inline_copy.zig`, `pe_heap_copy.zig`)**: Supports `MOVSD` vector decoding, `[rsp+disp]`/`reachesWidgetWithCleanup`/hoisted headers/`cmova` joins, packed XMM headers, `mov dword` length stores, `movaps xmm0/xmm1`, full-function `isZeroedRegisterBefore`, `edx`/`r9` `pre_cmov` pairs, inline EH heap growth when `span >= heapSetupSize`, bounded CFG cleanup walks (`calleeReadsPending`), and following an unconditional `jmp` after `isTextConsumer` (`0xaf3270`) to reach shared `~std::string()` cleanup.
- **Length, `cmov`, and `string_view` patterns (`pe.zig`, `pe_cmov_length.zig`, `padding_patch.zig`, `relocation_patch.zig`, `patch_planning.zig`)**: Widened `LENGTH_SETUP_WINDOW` (`96`) and `peLengthOperand` (`24` steps) under `guardLengthSetup` branch-target checks, allows isolated post-LEA `peLengthOperand` matches when `touchesOtherOwner` is true on `lea`, supports `.early_rdx`, `.setcc_lea_r8`, decoupled `recognizePreCmov` registers, stack `(ptr, len)` `std::string_view` pairs (`peStackStringViewOperand`), `isR8StringTreeLabelWrapper`, and `isR8CStringConcatWrapper` (`operator+`).
- **Protected consumers & comparisons** (`pe.zig`): Protected `VCRUNTIME140.dll!memcmp` (`isRdxMemcmpThunk`) and `std::string::operator==` (`isRdxStringEquals`) as `comparison_lookup`, and protected `std::string::insert` (`isR8StringInsert`), `errorlog_string` (`isRcxCStringLogger`), and the zlib error handler (`isRdxZlibErrorHandler`) as `protected_consumer`. See [Protected consumers](executable-patching.md#filtering-of-technical-and-protected-strings) for rationale.
- **`analyze_executable` accounting**: `patch_planning.zig` (`PreparedPlan`) marks `.text`-copied entries with `copied_in_text` so `patch_stats` and `--untranslated` exclude them from `too_long`, and `analyze_executable.zig` (`recordRedirectedSpan`) marks RIP-relative loads inside `pe_heap_copies`, `pe_inline_copies`, and `pe_menu_copies` as `redirected` in analysis reports.

### Approaches tested without coverage gain

- **`shared_pointer_instruction` bypass for `peLengthOperand`**: Allowing `peLengthOperand` in `assessPeTargetCached` (`relocation_patch.zig`) when `touchesOtherOwner` is true (without `touchesDifferentInstruction` or `hasInteriorEntry`) produced `0` additional patches (`24,651 -> 24,651`). Sites like `"held by "` (`0xd229b`) and `"Scale interface to fit grid height/width"` (`0x23b14f`) have a real incoming branch target at `lea rdx` that bypasses `mov r8d, len`, so `guardLengthSetup` in `pe.zig` clears `preceding_r8d_distance`.
- **`[rsp+disp]` decoding alone in `pe_inline_copy.zig`**: Extending `memory()`, `fragmentEnd()`, `verifyConsumer()`, `verifiesHeapCleanup()`, and `writeHeap()` to handle `rsp+disp` (SIB `0x24`) produced `0` new inline copies (`131 -> 131`). Only `9` of the `146` `movsd` (`<16` byte) `too_long` literals use `[rsp+disp8]`; in those cases (e.g. `"Site Government"` at `0xd00d8`, `"Vessel Crew"` at `0xd011a`), `xorps` and `capacity = 0xf` are hoisted before the switch arms, and each arm ends with a `jmp` (`0xd024f`) to a non-`isTextConsumer` UI/string builder.
- **`reachesAppend` with immediate NUL in `pe_heap_copy.zig` (`append_string`)**: Allowing immediate `0` NUL termination before `reachesAppend` produced `0` new out-of-line copies (`132 -> 132`).
- **Wider `PRE_TRANSFER_STEP_LIMIT` (`4 -> 16`), `CONSUMER_STEP_LIMIT` (`12 -> 20`), and `cmovCC rdx, r9` in `pe.zig`**: Produced `0` additional patches (`24,835 -> 24,835`). Multi-way switch blocks with preloaded `r9`/`r10`/`r11` (e.g., `"Do not automate tannery"` at `0x43e6a1`) still fail `combineBranchOutcomes` because sibling switch arms do not use that register, and adjacent `lea` instructions overlap traces (`touchesOtherOwner`).
- **`verifiesHeapCleanup` fallback or `supportsStubFrameWithOptions(..., true)` alone in `pe_inline_copy.zig`**: Each produced `0` additional patches (`24,909 -> 24,909`). Sites like `"Thin mist"` (`0xfb848`) and `"Thick fog"` (`0xfb8fe`) pass `[rbp-0x28]` in `rdx` to `call 0xaf3270` (`isTextConsumer`) *and* reside in EH-handled functions with non-adjacent/hoisted setup or unsupported cleanup.
- **`shared_len_cmov` in `pe_cmov_length.zig`**: Adding a `lea alt; lea dst; ...; cmovCC dst, alt` pattern with shared `mov r8d, len` yielded `+0` on DF 53.18 win64 because `planPeCmovPairs` requires `uniqueReference` on both branches while target sites such as `"Learn "` have multiple references (`0xa3d99` and `0xa3db3`); the prototype was not kept.

### Investigated remaining blockers (DF 53.18 win64)

- **EH-handled functions (`.pdata`)**: `pe_cmov_length.zig` (`setcc_lea_r8`, `GUARDED_PRELUDE_SIZE`) already matches `"Organize Combat Training"`, `"Wait for Combat Training"`, and `"looks"`, but `supportsStubFrame` skips them because `.pdata` EH handlers cannot be detoured without full chained unwind/EH metadata. For `"It has no writing."` and `"It has no pages."` before `0xe5160`, even shrinking inline `pe_heap_copy` to 24 bytes is blocked because `0xe5160` has early-exit `ret` paths that leave `xmm0` unresolved (explicitly rejected by `reachesWidgetWithCleanup` / `calleeReadsPending` in `pe_heap_copy.zig`).
- **Preloaded switch registers & hoisted `xorps`**: `"Do not automate tannery/..."` and `"Workers ignore ..."` preload `r9`/`r10`/`r11`/`r13` more than 1 KB before the `assign` call across a `switch`/loop (`0x43e6a1..0x43ebad`); `"Site Government"` jumps to a non-`isTextConsumer` string builder inside an EH-handled function.
- **Merged branch splitting (`shared_pointer_instruction` for `append`/`assign`)**: Single-arm merged tails with verified `old_length` loads are now handled by `pe_branch_mutation.zig`; remaining multi-way `cmov` and preloaded-register merges still require deeper CFG/dataflow splitting.
- **`outside_code` tail-call and backward-jump sites**: Inspected tail-call/backward-jump sites in DF 53.18 win64 are not simple linear misses — `"Siege Engine"` (`0x5675cf`) shares `mov r8d, 0xc` across `je 0x5675e8`; `"Opal"` (`0x78cd2a`) has `preceding_r8d_distance` cleared before `jmp 0x70f50`; `"lumber limits"` (`0xae1278`) places `lea r9` before `cmp; mov edx; mov r8d; cmove r8d, edx`; and `" and ultimately agreed"` (`0x2a9819`) jumps backward (`jmp 0x2a95d1`) to a shared `call 0x70f50` tail.
