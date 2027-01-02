# PE32+ patching progress and investigation notes

This page tracks current DF 53.18 win64 coverage measurements, approaches tested without gain, and investigated
blockers. See [PE32+ patching](executable-patching-pe.md) for the stable architecture and CLI analysis commands.

## Current coverage (DF 53.18 win64)

- Measured on DF 53.18 win64 with `df_53_17_win/dfint-data/dictionary.csv` (`25,763` matched strings): **`24,400`**
  patched (**94.71%**, `12,022` relocated, `404` padded, `261` inline copies, `146` out-of-line copies), **`539`**
  `too_long` (with XML/comparison/consumer protection filters: `561` `xml`, `122` `comparison`, `62` `consumer`, `66` `lua`).
- Measured on DF 53.18 win64 with `df_53_18_win/dfint-data/hardcoded.csv` (`24,981` matched strings): **`24,423`**
  patched (**97.77%**, `12,041` relocated, `403` padded, `278` inline copies, `147` out-of-line copies), **`541`**
  `too_long` (**+4** literals over `24,419` from equal-length `.length_consumer` / 3-byte `mov`+`movzx` relocation, plus additional references patched on partially relocated literals such as `ring`, `slab`, `remains`, and `she`).
- Additional equal-length fixes on DF 53.18 win64 (`pe_immediate_strings.zig`, `relocation_patch.zig`, `xml_protection.zig`): patched 2-byte immediate initializers (`he` and `it`, `15` sites), `his` 3-byte scalar copies jumping before the third-byte store (`0xe3aa7b`), and excluded `<pro_pos>` / `<pro_obj>` / `<pro_sub>` from XML tag protection.

## Approaches tested without coverage gain

- **`shared_pointer_instruction` bypass for `peLengthOperand`**: Allowing `peLengthOperand` in
  `assessPeTargetCached` (`relocation_patch.zig`) when `touchesOtherOwner` is true (without
  `touchesDifferentInstruction` or `hasInteriorEntry`) produced `0` additional patches (`24,651 -> 24,651`).
  Sites like `"held by "` (`0xd229b`) and `"Scale interface to fit grid height/width"` (`0x23b14f`) have a real
  incoming branch target at `lea rdx` that bypasses `mov r8d, len`, so `guardLengthSetup` in `pe.zig` clears
  `preceding_r8d_distance`.
- **`[rsp+disp]` decoding alone in `pe_inline_copy.zig`**: Extending `memory()`, `fragmentEnd()`,
  `verifyConsumer()`, `verifiesHeapCleanup()`, and `writeHeap()` to handle `rsp+disp` (SIB `0x24`) produced
  `0` new inline copies (`131 -> 131`). Only `9` of the `146` `movsd` (`<16` byte) `too_long` literals use
  `[rsp+disp8]`; in those cases (e.g. `"Site Government"` at `0xd00d8`, `"Vessel Crew"` at `0xd011a`), `xorps`
  and `capacity = 0xf` are hoisted before the switch arms, and each arm ends with a `jmp` (`0xd024f`) to a
  non-`isTextConsumer` UI/string builder.
- **`reachesAppend` with immediate NUL in `pe_heap_copy.zig` (`append_string`)**: Allowing immediate `0` NUL
  termination before `reachesAppend` produced `0` new out-of-line copies (`132 -> 132`).
- **Wider `PRE_TRANSFER_STEP_LIMIT` (`4 -> 16`), `CONSUMER_STEP_LIMIT` (`12 -> 20`), and `cmovCC rdx, r9` in
  `pe.zig`**: Produced `0` additional patches (`24,835 -> 24,835`). Multi-way switch blocks with preloaded
  `r9`/`r10`/`r11` (e.g., `"Do not automate tannery"` at `0x43e6a1`) still fail `combineBranchOutcomes`
  because sibling switch arms do not use that register, and adjacent `lea` instructions overlap traces
  (`touchesOtherOwner`).
- **`verifiesHeapCleanup` fallback or `supportsStubFrameWithOptions(..., true)` alone in `pe_inline_copy.zig`**:
  Each produced `0` additional patches (`24,909 -> 24,909`). Sites like `"Thin mist"` (`0xfb848`) and
  `"Thick fog"` (`0xfb8fe`) pass `[rbp-0x28]` in `rdx` to `call 0xaf3270` (`isTextConsumer`) *and* reside in
  EH-handled functions with non-adjacent/hoisted setup or unsupported cleanup.
- **`shared_len_cmov` in `pe_cmov_length.zig`**: Adding a `lea alt; lea dst; ...; cmovCC dst, alt` pattern with
  shared `mov r8d, len` yielded `+0` on DF 53.18 win64 because `planPeCmovPairs` requires `uniqueReference` on
  both branches while target sites such as `"Learn "` have multiple references (`0xa3d99` and `0xa3db3`); the
  prototype was not kept.

## Investigated remaining blockers (DF 53.18 win64)

- **EH-handled functions (`.pdata`)**: `pe_cmov_length.zig` (`setcc_lea_r8`, `GUARDED_PRELUDE_SIZE`) already
  matches `"Organize Combat Training"`, `"Wait for Combat Training"`, and `"looks"`, but `supportsStubFrame`
  skips them because `.pdata` EH handlers cannot be detoured without full chained unwind/EH metadata. For
  `"It has no writing."` and `"It has no pages."` before `0xe5160`, even shrinking inline `pe_heap_copy` to 24
  bytes is blocked because `0xe5160` has early-exit `ret` paths that leave `xmm0` unresolved (explicitly
  rejected by `reachesWidgetWithCleanup` / `calleeReadsPending` in `pe_heap_copy.zig`).
- **Preloaded switch registers & hoisted `xorps`**: `"Do not automate tannery/..."` and
  `"Workers ignore ..."` preload `r9`/`r10`/`r11`/`r13` more than 1 KB before the `assign` call across a
  `switch`/loop (`0x43e6a1..0x43ebad`); `"Site Government"` jumps to a non-`isTextConsumer` string builder
  inside an EH-handled function.
- **Merged branch splitting (`shared_pointer_instruction` for `append`/`assign`)**: Single-arm merged tails
  with verified `old_length` loads are now handled by `pe_branch_mutation.zig`; remaining multi-way `cmov`
  and preloaded-register merges still require deeper CFG/dataflow splitting.
- **`outside_code` tail-call and backward-jump sites**: Inspected tail-call/backward-jump sites in DF 53.18
  win64 are not simple linear misses — `"Siege Engine"` (`0x5675cf`) shares `mov r8d, 0xc` across
  `je 0x5675e8`; `"Opal"` (`0x78cd2a`) has `preceding_r8d_distance` cleared before `jmp 0x70f50`;
  `"lumber limits"` (`0xae1278`) places `lea r9` before `cmp; mov edx; mov r8d; cmove r8d, edx`; and
  `" and ultimately agreed"` (`0x2a9819`) jumps backward (`jmp 0x2a95d1`) to a shared `call 0x70f50` tail.
