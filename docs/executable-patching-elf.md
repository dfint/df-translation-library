# ELF64 patching

This page describes the current ELF64 implementation. See the
[general executable patching overview](executable-patching.md) for common patching behavior and CLI usage.

## References, literals, and sections

The patcher finds RIP-relative references to literal starts and interior addresses without requiring literal
alignment. It checks recognized consumers before changing their strings or length operands. An interior
reference can protect bytes in a parent literal; independent references may still be redirected while protected
bytes stay unchanged.

ELF-specific relocation checks cover recognized C++ string operations, including constructors, assignment,
`_M_replace` (including switch-tail jumps and post-LEA `mov r8d`), append (`countedLengthOperand` with
linear `mov edx, imm32` lookback and up to two `jmp` hops), `strlen`-based wrappers (tracking pointer
copies across registers and verifying callee-saved aliases die after the call), and stream output. Comparison
lookups (`strcmp`, `memcmp`, and `std::string::compare(const char*)` via `isStringCompareWrapper`) are
classified as `protected_comparison`, and `_Z15errorlog_stringPKc` (`isProtectedConsumer`) is classified as
`protected_consumer` so error-log diagnostics remain untranslated while separate UI references still relocate
out-of-line. Data pointer tables in `.data`/`.rodata` are also detected to avoid false relocations. The patcher can distinguish
consumers that use a NUL terminator from those that rely on an explicit length. A shorter replacement may use
an earlier NUL only when all relevant consumers have been verified.

Relocated strings are stored in `.dftr`, mapped read-only. When patch code is needed, `.dfcp` is added in a
separate executable segment. Existing segment addresses are preserved.

## Linux kernel compatibility

Linux must include the [kernel fix for `AT_PHDR` in unusual ELF files][at-phdr-fix]
to run patched executables with relocated program headers. This requirement is met by upstream Linux 5.18
and later, and by the following stable backports and later releases in the same series:

- [Linux 5.10.110](https://cdn.kernel.org/pub/linux/kernel/v5.x/ChangeLog-5.10.110)
- [Linux 5.15.33](https://cdn.kernel.org/pub/linux/kernel/v5.x/ChangeLog-5.15.33)
- [Linux 5.17.2](https://cdn.kernel.org/pub/linux/kernel/v5.x/ChangeLog-5.17.2)

Other kernel builds can also run the patched executable if they include the fix. For distribution kernels,
check the distribution's kernel changelog for the backport.

[at-phdr-fix]:
  https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=0da1d5002745cdc721bc018b582a8a9704d56c42

## Recognized assembled strings

The implementation recognizes several families of strings assembled in code:

- Main-menu labels assembled from branch-selected fragments, including RIP-relative SIMD loads. It verifies
  the shared buffer and consumer before patching; an out-of-line copy is used when the in-place region is too
  small.
- Stack and heap strings passed to `graphicst::addst` and `curses_text_boxst::add_paragraph`. Heap-backed
  growth requires verification of the object fields, allocation size, and deallocation where applicable.
- Notification, dialogue, and general stack/heap `std::string` constructions (`general_sso` with `r11`-only
  copies up to 15 bytes — including non-`r11` indirect call consumers — or `_Znwm` heap promotion above
  15 bytes when no live inline-buffer aliases survive, and `collectGeneralHeap` for arbitrary `rbp`/`rsp`
  consumers) with verified `_ZdlPvm` cleanup paths. The generated copy preserves relevant length, capacity,
  and NUL-termination invariants.
- Checked append chains and recognized `_M_mutate` paths (including generalized `findGeneralMutation`,
  register-preserving `rep movsb` stubs when scratch registers are live, and private stub copies for shared
  position-independent `rejoin` blocks). The patcher preserves fragment selection and checks the capacity and
  finalization paths before redirecting the copy.
- Immediate stack SSO strings up to 15 bytes reconstructed by `elf_immediate_strings.zig` (`matchSsoTail`).

These are structural recognizers, not general-purpose instruction emulation. Code that does not match a
verified pattern is left unchanged.

### Unmatched `_M_mutate` patterns

Analysis of DF 53.17 Linux (`dwarfort.bak`) against `hardcoded.csv` (25,427 keys) found 1,119 `_M_mutate`
calls on `too_long` literals and 276 uncovered `assembled_string` sites followed by `_M_mutate`. The
fixed byte templates in [`elf_branch_mutation.zig`](../src/executable/elf/elf_branch_mutation.zig) miss
most of them for four structural reasons:

- **Register allocation variance**: slow paths and fast-path guards use varied combinations of
  callee-saved registers (`rbx`, `rbp`, `r12`–`r15`), `rsi`/`rdi`, or stack slots (`[rsp+disp]`,
  `[rbp-disp]`) rather than fixed `rbp`/`rbx`/`r12`.
- **Instruction scheduling around `lea rcx, [rip+disp32]`**: while 792 of the 1,119 `too_long` sites
  place `call _M_mutate` immediately after `lea rcx` (`delta = 7`), others schedule `xor edx, edx` or
  `mov rdi, <reg>` between `lea rcx` and `call` (e.g., 104 sites with `delta = 12` such as `0x7439ce`,
  and 83 sites with `delta = 10` such as `0x764ae5`).
- **Hoisted limit checks and branch hints**: some fast-path guards omit the `movabs rax, 0x7fffffffffffffff`
  length-limit prefix before `cmp rax, imm8; jbe` (e.g., `0x7515aa` for `"wooden"`), emit a `0x3e` (`ds`)
  branch-hint prefix before `jbe rel32` (e.g., `0x1034fb7`), or select capacity with `cmovne` instead of
  branching to an SSO block (e.g., `0x1e6dd13`).
- **Shared `rejoin` finalizers and multi-reference literals**: equal-length appends in the same function
  frequently jump to a shared `rejoin` finalization block (e.g., `0x150f9c1` shared by `"sweet"` and
  `"sharp"`, `0x102e078` shared by `"... such hope!"` and `"I must not succumb to fear!"`). Modifying
  `rejoin` in-place is unsafe for sibling paths; a private finalization stub (as in `writeIndexedPayload`
  and `findGeneralMutation` via `private_rejoin_len`) is required whenever `rejoin` is shared. In addition,
  literals with `reference_count > 1` remain blocked if any other reference is unverified.

Closing these gaps requires decoding the slow and fast paths structurally to recover the object, length,
and destination registers rather than adding more fixed byte templates. A probe of the 1,119 `too_long`
`_M_mutate` sites showed 710 have a `ja rel32` fast-path guard jumping to the slow call with at least 5 bytes
of fast-copy room before `rejoin`.

### Generalized `_M_mutate` recognition and DF 53.18 findings

To cover these variations without hardcoded byte prefixes:

- **`elf.isMutatePrologue`** tracks SysV ABI arguments (`rdi = this`, `rsi = pos`, `rdx = len1`, `r8 = len2`)
  through the entry basic block and verifies `[this+0x8]`, `[this+0x10]`, `pos + len1`, and
  `old_len + len2 - len1` independently of `endbr64`, register choice, or instruction order.
- **`findGeneralMutation`** in [`elf_branch_mutation.zig`](../src/executable/elf/elf_branch_mutation.zig)
  acts as a structural fallback after the fixed templates, supporting arbitrary register allocation,
  `[rbp-disp]` / `[rsp+disp]` stack objects, `[obj+offset]` member fields, delayed `add <dst>, <old_size>`
  in `fast_copy`, `cmovne` SSO capacity checks, and spilled `new_len` across guard and `rejoin`.
- **`stackMutation`** in [`elf_relocation_patch.zig`](../src/executable/elf/elf_relocation_patch.zig) also
  accepts straight-line stack `_M_mutate` initializations without a trailing `xor rXXd, rXXd`.

On DF 53.18 Linux (`dwarfort` with `Russian/dfint_dictionary.csv`, 25,427 keys), after hardening liveness
checks (including discarded fast-copy registers and `xmm0` across all continuations) and structural
verification (`memory_scale == 1`, `cmp` operand order and width, indexed fast-copy text verification, and
`sso_block` entry checks), this yields `Out-of-line string copies` = 571 (up from 539), 22,635 patched
executable strings (up from 22,607), and dictionary key coverage of `22,384 / 25,427` (88.03%, up from
`22,357 / 25,427` / 87.93%, +27 keys).

#### Remaining blockers and dead ends

- **Post-LEA `r8d`/`rdx` scheduling and wider `ja` offset**: relaxing `parseGeneralSlowPath` to accept
  `mov r8d, old_len` or `xor edx, edx` after `lea rcx, [rip+...]` and widening `ref.source - target` from 32
  to 64 bytes yielded +0 matches on DF 53.18 Linux; the remaining `ja_not_found` sites are mostly
  intermediate jumps before `slow` or non-branching calls rather than post-LEA scheduling.
- **Non-`jmp` post-call `_M_mutate` sites (~62 callers)**: inspection (e.g., `0xb694b4`, `0xb7e924`,
  `0xda6f53`) showed these are straight-line stack initializations/assignments without `jmp rejoin`, not
  branch-append mutations.
- **Remaining `elf_branch_mutation` rejections on DF 53.18 Linux** (reported via `patch_executable --coverage`
  `"rejection"` records): 337 `live_scratch_register` (main blocker after requiring full fast-copy and `xmm0`
  liveness), 268 `ja_not_found`, 90 `guard_not_found`, 67 `touches_other_owner` (earlier string traces in the
  same function overlapping `guard`/`slow`), 52 `interior_entry` (shared `rejoin` or external entry), 30
  `rejoin_mismatch` (deferred length/`NUL` stores past `rejoin`, e.g., `0x759335`, `0x7645a0`), 23
  `fast_copy_invalid`, 9 `fast_copy_not_linear`, 9 `capacity_check_not_found`, and 1 `fast_copy_no_address`.

### Other `too_long` and `protected_interior` literal blockers

In the same DF 53.17 Linux analysis (`hardcoded.csv`), 2,072 literals were skipped as `too_long` and 728 as
`protected_interior`:

- **`too_long` trace endpoints**: 2,422 traces end at `call` (1,119 `_M_mutate`, 279 `memcpy@plt`, 134
  `_M_replace`, 113 `curses_text_boxst::add_paragraph`, 112 `std::string::append(const char*)`) and 935 end
  at `outside_code`. Even when individual `append(const char*)` calls are verified, literals with
  `reference_count > 1` remain blocked if any sibling reference (such as `_M_mutate` or `memcpy`) is not
  relocatable.
- **`protected_interior`**: GCC string tail-merging in `.rodata` creates interior references to shorter
  suffixes. These literals have 1,705 `redirected` references alongside 1,824 `no_verified_relocation`
  references, preventing both in-place patching and full relocation.

### DF 53.18 Linux coverage experiments and remaining limits

On DF 53.18 Linux (`dwarfort` with `dfint_dictionary.csv`, 25,427 keys), dry-run coverage reaches
**22,574 / 25,427 (88.78%)** (`22,942` patched executable strings, `830` out-of-line copies, `176` inline copies,
`1,348` skipped: `1,041` `too_long`, `272` `protected_interior`, `30` `protected_lua`, `5` `protected_comparison`).

Several generalizations were implemented and measured:

- **Register-preserving `_M_mutate` stubs and `DEAD_GPRS_AT_CALL`** (`src/executable/elf/elf_branch_mutation.zig`):
  saving `rax`/`rcx`/`rsi`/`rdi` via `push`/`pop` + `rep movsb` and treating `r10`/`r11` as dead at `call`
  unlocks sites where only caller-saved scratch registers remain live. However, many remaining `_M_mutate`
  cold-path sites still fail `pathDoesNotRead` because the replaced `fast_copy` wrote `rcx` or `xmm0` and
  `rejoin` reaches a `call` or `ret` before overwriting them; without interprocedural liveness, `rcx`/`xmm0`
  cannot be proved unused by the callee or caller.
- **Shared `rejoin` privatization and `countedLengthOperand` window** (`elf_branch_mutation.zig`,
  `src/executable/elf/elf_relocation_patch.zig`): copying shared position-independent `rejoin` blocks into
  the stub (and redirecting `slow_exit`) handles `interior_entry` on `rejoin`, and `preceding_edx_distance`
  allows up to 32 bytes between `mov edx, imm32` and `lea rsi` when no clobber or interior branch intervenes.
- **General `_Znwm` heap `std::string` (`collectGeneralHeap`) and `general_sso` `> 15` bytes**
  (`src/executable/elf/elf_allocated_copy.zig`, `src/executable/common/relocation_patch.zig`): `collectGeneralHeap`
  intercepts `mov edi, imm32` + `call _Znwm@plt`, tracks both `mov` and `lea`-offset aliases when collecting
  original `[rax + ...]` stores to NOP (rejecting indexed writes), patches length (`+8`) and capacity (`+16`)
  in place, and copies the translation in the out-of-line stub via `rep movsb` (for all translation lengths,
  including `< 16` bytes). On DF 53.18 this added only **+2** covered keys
  despite `1,961` uncovered `assembled_string` records because:
  1. `findHeapStdStringDelete` scans at most 256 linear bytes after the consumer `call` and stops at `ret` or
     stack-frame writes; in many functions, `std::string::~basic_string()` (`_ZdlPvm`) is emitted farther away
     in a shared cleanup epilogue, across conditional branches, or after subsequent `append` calls.
  2. `splitSsoDeleteTarget` only matches the direct `mov rdi, [base+obj]; lea reg, [base+obj+16]; cmp rdi, reg; je ...; mov rax, [base+obj+16]; lea rsi, [rax+1]; call _ZdlPvm` sequence.
  3. Many `assembled_string` records are `_M_mutate` fast-path copies rather than `_Znwm` constructions.
- **Shared pointers, indirect-call `general_sso`, and immediate strings** (`src/executable/common/relocation_patch.zig`,
  `elf_allocated_copy.zig`, `elf_immediate_strings.zig`): `sharedElfPointerLengths` now also checks `ostreamLengthOperand` and
  `countedAppendLengthOperand` (the remaining `shared_pointer_instruction` sites on DF 53.18 are mostly
  inline `std::string::assign` / `.elf_assign`). Accepting non-`r11` indirect calls (`call rdx`, `call r13`)
  in `collectSplitSso` and gating heap promotion with `noLiveInlineBufferAliases` (which rejects reads, writes,
  or `lea` derivations through inline-buffer aliases before overwrite) added **+4** covered keys. `matchSsoTail`
  also rejects tails inside preceding instructions, indexed writes to the buffer base, overlapping fragment
  stores, and stack-base modifications.
- **Known limitation (`.eh_frame` FDEs for allocator stubs):** Generated ELF out-of-line stubs that call
  `_Znwm` or `_M_create` (`dialogue_heap`, `general_sso`, `general_heap`, `sso_allocator`) do not emit DWARF
  `.eh_frame` FDE records; if an allocation throws `std::bad_alloc` under out-of-memory conditions, stack
  unwinding cannot locate a handler and terminates the process.
- **Known limitation (pre-window `general_sso` inline-buffer aliases):** `recoverSplitSso` scans a 96-byte
  lookback window and `noLiveInlineBufferAliases` starts with an empty alias mask at `match.block`. An
  inline-buffer alias formed *before* that window (e.g., `lea r12, [rbp+buffer]` before the window, then
  `mov rdx, r12` in the tail) is not tracked without full-function dataflow analysis; rejecting all live-in
  callee-saved registers would break valid `general_sso` promotions that forward non-alias arguments.
  Direct `[base+disp]` reads overlapping the inline buffer inside the window are rejected, and
  `writeGeneralHeap` leaves the original `mov edi, imm32` untouched so setup reads of `edi` keep the
  original size.
- **Function CFG and shared-`rejoin` branch discovery** (`src/executable/elf/elf_function_cfg.zig`,
  `src/executable/elf/elf_branch_mutation.zig`): `elf_function_cfg.build` constructs an intraprocedural
  basic-block CFG with block-level read-before-write and full-write summaries (falling back to the subgraph
  reachable from `address` for functions larger than 256 KiB) and provides backward liveness via
  `FunctionCfg.areDeadFrom` when the bounded path tracer hits its path/instruction limit or fails to prove
  register death. In `findGeneralMutationDiagnosed`, `findGeneralBranchViaBranches` searches the sorted
  `DirectBranch` index for `ja` edges targeting `slow_start` whose fallthrough reaches `rejoin` via a direct
  `jmp rejoin` outside the `[rejoin - 128, rejoin)` window, `GeneralMutation.fast_copy_len` records the
  fast-path span independently of `rejoin - guard`, and `private_rejoin_len` no longer rejects sites with
  `sso_block != 0`. On DF 53.18 Linux (`dwarfort`), this reduced `ja_not_found` rejections from `266` to `159`
  and `interior_entry` from `38` to `1`, increasing patched executable strings from `23,198` to `23,261`
  (`+63`, out-of-line copies `829 -> 896`, `too_long` `1,043 -> 982`).
- **Bounded interprocedural callee & PLT liveness** (`src/executable/elf/elf_function_cfg.zig`,
  `src/executable/elf/elf_branch_mutation.zig`, `src/executable/elf/elf_allocated_copy.zig`):
  `FunctionCfg.areDeadFrom` inspects direct intra-`.text` callees up to depth `3` (`MAX_CALLEE_DEPTH`)
  when caller-saved registers reach a `call`, and `CfgCache` caches built `FunctionCfg`s (building an
  address-seeded fallback when a `switch`/indirect jump leaves a `rejoin` unreachable from `bounds.begin`)
  alongside `.rela.plt` dead-register masks (`pltDeadMasks`) for known 0–3-argument runtime helpers
  (`__stack_chk_fail`, `_ZSt20__throw_length_errorPKc`, `_ZSt19__throw_logic_errorPKc`,
  `_ZSt20__throw_out_of_rangePKc`, `_ZSt17__throw_bad_allocv`, `_ZSt28__throw_bad_array_new_lengthv`,
  `abort`, `strlen`, `_Znwm`, `_Znam`, `malloc`, `free`, `_ZdlPv`, `_ZdaPv`, `_ZdlPvm`, `_ZdaPvm`, `strcmp`,
  `strcpy`, `calloc`, `memcpy`, `memmove`, `memset`, `memcmp`, `strncmp`, `strncpy`) that do not read
  `rcx` or `xmm` registers. Liveness in `elf_branch_mutation.zig` (`generalStubWritesAreDead`,
  `fastCopyWritesNotRead`, `fastCopyWritesAreDead`) is unified on `FunctionCfg.areDeadFrom`,
  `guard_pos`/`limit_pos` scanning aligns to CFG block boundaries and widens up to 192 bytes across linear
  CFG predecessors, `parseGeneralRejoin` supports interleaved stack loads and single-jump rejoin blocks, and
  `elf_allocated_copy.zig` uses CFG traversal for both `_ZdlPvm` cleanup (`findHeapStdStringDeleteViaCfg`)
  and pre-window inline-buffer alias tracking (`preWindowInlineAliasMask`). With `MAX_BLOCKS = 16384`, DF
  53.18 Linux (`dwarfort`) reaches `23,327` patched executable strings (`+129` over the `23,198` baseline;
  `972` out-of-line copies, `923` `too_long`). Note: the remaining `cmp qword ptr [cap], len - 1; jbe slow` guards
  (e.g., `0x104e057`, `0x164f045`) belong to `std::string::assign` (`xor esi, esi`, constant length store in
  `rejoin`, and overlap checks) rather than `append`.

## Analysis

Use the original executable for analysis and either `--dry_run` or a separate `--output` path:

```sh
cli=cli/zig-out/bin/df_translation_cli
original="path/to/dwarfort.bak"
work=$(mktemp -d)

"$cli" patch_executable --dry_run --source "$original" --dictionary dfint_dictionary.csv \
  --coverage "$work/coverage.jsonl" --analysis "$work/analysis.jsonl"
```

In dev builds (`-Ddev=true`), `coverage.jsonl` also emits `{"kind":"rejection",...}` records for uncovered
references rejected by `elf_branch_mutation`, making it possible to inspect rejection counts and source
addresses without adding ad-hoc debug prints.

The scripts in `scripts/` can compare analysis reports and inspect assembled-string patterns. Some analysis
scripts require GNU `objdump` and `nm`.

The repository also includes a stack-unwinding fixture for code reached through `.dfcp`:
`scripts/test_elf_dfcp_unwind/test_elf_dfcp_unwind.sh`. Generated code does not currently add an FDE for its
new range, so stack traces may stop at the detour unless suitable unwind information is provided.
