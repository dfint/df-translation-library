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

Measured on DF 53.18 win64 with `df_53_17_win/dfint-data/dictionary.csv` (`25,764` matched strings): after adding `MOVSD` vector decoding in `zydis_bridge.c`, generalizing `pe_inline_copy.zig` (`[rsp+disp]`, `reachesWidgetWithCleanup`, hoisted headers, `jmp` joins to `cmova` assign, out-of-line heap stubs, `rex xorps`, packed XMM headers, and 32-bit `mov dword` length stores), expanding `pe_heap_copy.zig` (hoisted `mov ecx, 0x20`, full-function `isZeroedRegisterBefore`, `isTextConsumer` volatile XMM check, `mov dword` size fields, and `movaps xmm0/xmm1`), adding `.early_rdx` and `.setcc_lea_r8` to `pe_cmov_length.zig`, and adding `isR8CStringConcatWrapper` (`operator+`) in `pe.zig`, **`24,915`** strings are patched (**96.70%**, `256` inline copies, `145` out-of-line copies), **`697`** remain `too_long`, and space-padded shortenings are **`882`**.

### Approaches tested without coverage gain

- **`shared_pointer_instruction` bypass for `peLengthOperand`**: Allowing `peLengthOperand` in `assessPeTargetCached` (`relocation_patch.zig`) when `touchesOtherOwner` is true (without `touchesDifferentInstruction` or `hasInteriorEntry`) produced `0` additional patches (`24,651 -> 24,651`). Sites like `"held by "` (`0xd229b`) and `"Scale interface to fit grid height/width"` (`0x23b14f`) have a real incoming branch target at `lea rdx` that bypasses `mov r8d, len`, so `guardLengthSetup` in `pe.zig` clears `preceding_r8d_distance`.
- **`[rsp+disp]` decoding alone in `pe_inline_copy.zig`**: Extending `memory()`, `fragmentEnd()`, `verifyConsumer()`, `verifiesHeapCleanup()`, and `writeHeap()` to handle `rsp+disp` (SIB `0x24`) produced `0` new inline copies (`131 -> 131`). Only `9` of the `146` `movsd` (`<16` byte) `too_long` literals use `[rsp+disp8]`; in those cases (e.g. `"Site Government"` at `0xd00d8`, `"Vessel Crew"` at `0xd011a`), `xorps` and `capacity = 0xf` are hoisted before the switch arms, and each arm ends with a `jmp` (`0xd024f`) to a non-`isTextConsumer` UI/string builder.
- **`reachesAppend` with immediate NUL in `pe_heap_copy.zig` (`append_string`)**: Allowing immediate `0` NUL termination before `reachesAppend` produced `0` new out-of-line copies (`132 -> 132`).
- **`pe_cmov_length.zig` (`"Organize Combat Training"` / `"Lead Combat Training"` at `0xa4770`)**: Already matched by `GUARDED_PRELUDE_SIZE` in `pe_cmov_length.zig`; skipped by `.pdata` unwind-frame safety checks (`supportsStubFrameWithOptions`), which must not be relaxed.
- **Wider `PRE_TRANSFER_STEP_LIMIT` (`4 -> 16`), `CONSUMER_STEP_LIMIT` (`12 -> 20`), and `cmovCC rdx, r9` in `pe.zig`**: Produced `0` additional patches (`24,835 -> 24,835`). Multi-way switch blocks with preloaded `r9`/`r10`/`r11` (e.g., `"Do not automate tannery"` at `0x43e6a1`) still fail `combineBranchOutcomes` because sibling switch arms do not use that register, and adjacent `lea` instructions overlap traces (`touchesOtherOwner`).
- **`verifiesHeapCleanup` fallback or `supportsStubFrameWithOptions(..., true)` alone in `pe_inline_copy.zig`**: Each produced `0` additional patches (`24,909 -> 24,909`). Sites like `"Thin mist"` (`0xfb848`) and `"Thick fog"` (`0xfb8fe`) pass `[rbp-0x28]` in `rdx` to `call 0xaf3270` (`isTextConsumer`) *and* reside in EH-handled functions with non-adjacent/hoisted setup or unsupported cleanup.
- **Note on `analyze_executable` accounting**: `patch_planning.zig` (`PreparedPlan`) marks `.text`-copied entries with `copied_in_text` so `patch_stats` and `--untranslated` exclude them from `too_long`, and `analyze_executable.zig` (`recordRedirectedSpan`) now marks RIP-relative loads inside `pe_heap_copies`, `pe_inline_copies`, and `pe_menu_copies` as `redirected` in analysis reports.

### Remaining `too_long` groups (`697` total)

- `inline_simd_or_mov_copy`: `MOVSD` vector decoding (`+122` inline copies), `[rsp+disp]`/hoisted/`cmova` join support, packed XMM headers, `mov dword` size stores, `movaps xmm0/xmm1`, and full-function `isZeroedRegisterBefore` covered a large portion of the inline/heap sites. Remaining sites are mostly `movsd`/`movups` with non-`isTextConsumer` widgets inside EH-handled functions (`.pdata` blocks growth) or `>= 16`-byte translations without verified inline `~std::string()` cleanup (`can_grow = false`).
- `std::string::append` (`0x70f50`) and `std::string::assign` (`0x70e10`): mostly blocked by incoming branches on `lea rdx` (`shared_pointer_instruction`, `~142` refs) or `.pdata` frame limits.
- Non-`rdx`/`r8` pointer loads (`lea_rcx`, `lea_rax`, `lea_r9`, `lea_rsi`): `.early_rdx` (`"Made"` at `0x2c31ab`) and `.setcc_lea_r8` (`"look"`/`"looks"` at `0x1488e8`) are now supported in `pe_cmov_length.zig`; remaining sites include `lea rcx` before shared `mov r8d; mov rdx, rcx` join points (`"Learn "` at `0xa3db3`).
- Smaller wrappers: `0x70aa0` (`std::string::append(const char*)`), `0x70ac0` (`std::string::assign(const char*)`), and `0xec4f0` (`operator+(std::string&, const char*)` via `isR8CStringConcatWrapper`) are supported; `0x713c0` is `std::string::operator==` (comparison — must not be translated blindly); the remaining unhandled wrapper is `0x4ffce0` (`std::string::insert`, explicit `R9` length with `R8` string pointer).

### Next steps for larger coverage gains

- **`shared_pointer_instruction` on `std::string::append` / `std::string::assign` branch merges (`~110`–`160` rejections):** Remaining multi-way `cmov` / preloaded-register merges still need out-of-line branch splitting beyond the single-arm `pe_branch_mutation.zig` pattern.
- **`.pdata` EH/unwind metadata for `.dfcp` stubs (`pe_inline_copy`, `pe_cmov_length`):** Generate valid chained `.pdata` unwind/EH metadata for `.dfcp` stubs so heap-string growth (when `span < heapSetupSize`) and conditional selection stubs can run inside EH-handled functions without relaxing unwind safety.

### Recent additions (`feat/pe-coverage-improvements`, DF 53.18 win64)

Measured on DF 53.18 win64 with `df_53_17_win/dfint-data/dictionary.csv` (`25,763` matched strings): **`24,926`** patched (`12,252` relocated, `257` inline copies, `145` out-of-line copies), **`572`** `too_long`, **`122`** `protected_comparison`, **`62`** `protected_consumer`:

- **Exclusive adjacent `mov r8d, imm32` + `lea rdx` & wider length window** (`relocation_patch.zig`, `patch_planning.zig`, `pe.zig`, `padding_patch.zig`): When another owner's trace merely passes through an adjacent `mov r8d, imm32; lea rdx` pair without instruction-boundary collisions or interior branch entries, the length operand is still updated safely; `LENGTH_SETUP_WINDOW` was widened from `32` to `48` bytes (and `peLengthOperand` from `12` to `16` steps) under `guardLengthSetup` branch-target checks.
- **`pe_cmov_length.zig` & `pe_inline_copy.zig` / `pe_heap_copy.zig`**: Added `edx`/`r9` `pre_cmov` pairs and optional `rcx` overwrite in `reachesConsumer`; allowed inline EH heap growth in `pe_inline_copy.zig` when `span >= heapSetupSize`; and expanded `calleeReadsPending` in `pe_heap_copy.zig` to a bounded CFG walk. Note: shrinking inline `pe_heap_copy` to 24 bytes (omitting `mov rcx, rax` for widget consumers) yielded `+0` on DF 53.18 win64 because callers such as `0xe5160` (`"It has no writing."`, `"It has no pages."`) have early-exit `ret` paths that leave `xmm0` unresolved.
- **Additional recognized forms**: Added stack `(ptr, len)` `std::string_view` pairs (`peStackStringViewOperand` in `padding_patch.zig`) and `isR8StringTreeLabelWrapper` in `pe.zig` (`std::map` UI label lookups).
- **Protected consumers & comparisons** (`pe.zig`): Protected `VCRUNTIME140.dll!memcmp` (`isRdxMemcmpThunk`) and `std::string::operator==` (`isRdxStringEquals`) as `comparison_lookup`, and protected `std::string::insert` (`isR8StringInsert`), `errorlog_string` (`isRcxCStringLogger`), and the zlib error handler (`isRdxZlibErrorHandler`) as `protected_consumer`. See [Protected consumers](executable-patching.md#filtering-of-technical-and-protected-strings) for rationale.

### PE branch mutation and targeted patterns (`feat/pe-branch-pdata-patterns`, DF 53.18 win64)

Measured on DF 53.18 win64 with `df_53_17_win/dfint-data/dictionary.csv` (`25,763` matched strings): **`24,959`** patched (**96.88%**, `12,282` relocated, `404` padded, `261` inline copies, `146` out-of-line copies), **`539`** `too_long` (down from `575` on `main` `7cf8d5f`):

- **PE merged-branch splitting (`pe_branch_mutation.zig`)**: Splits merged `std::string::assign` / `std::string::append` arms (such as `lea rdx/rcx; ...; jmp merge` with a verified `old_length` load into `r8` before or after `lea`) by redirecting the `lea` to a non-calling `.dfcp` stub (with chained `.pdata` unwind support via `allow_handlers = true` for non-faulting replays) that loads the translated pointer and length, replays non-RIP-relative setup instructions, and jumps to the `call` in `.text`.
- **Cleanup jump following (`pe_inline_copy.zig`)**: `0xaf3270` is already recognized as `isTextConsumer`, so `verifiesHeapCleanup` was updated to follow an unconditional `jmp` after the text-consumer `call` to reach shared `~std::string()` cleanup (unlocking sites such as `"Plural Noun"`, `"Singular Noun"`, and `"Past Participle"`, `+5` patched strings, `261` inline copies, `146` out-of-line copies).
- **Tested without coverage gain (`shared_len_cmov` in `pe_cmov_length.zig`)**: Adding a `lea alt; lea dst; ...; cmovCC dst, alt` pattern with shared `mov r8d, len` yielded `+0` on DF 53.18 win64 because `planPeCmovPairs` requires `uniqueReference` on both branches while target sites such as `"Learn "` have multiple references (`0xa3d99` and `0xa3db3`); the prototype was not kept.
- **Targeted length/cmov patterns**: Widened `LENGTH_SETUP_WINDOW` (`48 -> 96`) and `peLengthOperand` (`16 -> 24` steps), decoupled length/pointer registers in `pe_cmov_length.zig` (`recognizePreCmov`) with liveness checks on the length register, and allowed isolated post-LEA `peLengthOperand` matches when `touchesOtherOwner` is true on `lea` (`relocation_patch.zig`).

### Investigated remaining blockers (DF 53.18 win64)

- **EH-handled functions (`.pdata`)**: `pe_cmov_length.zig` (`setcc_lea_r8`, `GUARDED_PRELUDE_SIZE`) already matches `"Organize Combat Training"`, `"Wait for Combat Training"`, and `"looks"`, but `supportsStubFrame` skips them because `.pdata` EH handlers cannot be detoured without full chained unwind/EH metadata. For `"It has no writing."` and `"It has no pages."` before `0xe5160`, even shrinking inline `pe_heap_copy` to 24 bytes is blocked because `0xe5160` has early-exit `ret` paths that leave `xmm0` unresolved (explicitly rejected by `pe_heap_copy.zig:2076`).
- **Preloaded switch registers & hoisted `xorps`**: `"Do not automate tannery/..."` and `"Workers ignore ..."` preload `r9`/`r10`/`r11`/`r13` more than 1 KB before the `assign` call across a `switch`/loop (`0x43e6a1..0x43ebad`); `"Site Government"` jumps to a non-`isTextConsumer` string builder inside an EH-handled function.
- **Merged branch splitting (`shared_pointer_instruction` for `append`/`assign`)**: Single-arm merged tails with verified `old_length` loads are now handled by `pe_branch_mutation.zig`; remaining multi-way `cmov` and preloaded-register merges still require deeper CFG/dataflow splitting.
- **`outside_code` tail-call and backward-jump sites**: Inspected tail-call/backward-jump sites in DF 53.18 win64 are not simple linear misses — `"Siege Engine"` (`0x5675cf`) shares `mov r8d, 0xc` across `je 0x5675e8`; `"Opal"` (`0x78cd2a`) has `preceding_r8d_distance` cleared before `jmp 0x70f50`; `"lumber limits"` (`0xae1278`) places `lea r9` before `cmp; mov edx; mov r8d; cmove r8d, edx`; and `" and ultimately agreed"` (`0x2a9819`) jumps backward (`jmp 0x2a95d1`) to a shared `call 0x70f50` tail.
