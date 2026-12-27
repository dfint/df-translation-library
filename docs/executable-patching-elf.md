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

### Generalized `_M_mutate`, CFG analysis, and out-of-line copies

To cover compiler codegen variations without hardcoded byte prefixes:

- **`elf.isMutatePrologue`** tracks SysV ABI arguments (`rdi = this`, `rsi = pos`, `rdx = len1`, `r8 = len2`)
  through the entry basic block and verifies `[this+0x8]`, `[this+0x10]`, `pos + len1`, and
  `old_len + len2 - len1` independently of `endbr64`, register choice, or instruction order.
- **`findGeneralMutationDiagnosed`** in [`elf_branch_mutation.zig`](../src/executable/elf/elf_branch_mutation.zig)
  acts as a structural fallback after the fixed templates, supporting arbitrary register allocation,
  `[rbp-disp]` / `[rsp+disp]` stack objects, `[obj+offset]` member fields, delayed `add <dst>, <old_size>`
  in `fast_copy`, `cmovne` SSO capacity checks, spilled `new_len` across guard and `rejoin`, and
  register-preserving stubs (saving `rax`/`rcx`/`rsi`/`rdi` via `push`/`pop` + `rep movsb`).
- **`stackMutation`** in [`elf_relocation_patch.zig`](../src/executable/elf/elf_relocation_patch.zig) also
  accepts straight-line stack `_M_mutate` initializations without a trailing `xor rXXd, rXXd`, and
  `preceding_edx_distance` allows up to 32 bytes between `mov edx, imm32` and `lea rsi` when no clobber or
  interior branch intervenes.
- **Shared `rejoin` privatization and branch discovery** (`elf_branch_mutation.zig`):
  `findGeneralBranchViaBranches` searches the sorted `DirectBranch` index for `ja` edges targeting
  `slow_start` whose fallthrough reaches `rejoin` via a direct `jmp rejoin` outside `[rejoin - 128, rejoin)`.
  `GeneralMutation.fast_copy_len` records the fast-path span independently of `rejoin - guard`, and
  `private_rejoin_len` copies shared position-independent `rejoin` blocks into the stub (redirecting
  `slow_exit`) even when `sso_block != 0`.
- **Function CFG and bounded interprocedural liveness** (`src/executable/elf/elf_function_cfg.zig`,
  `elf_branch_mutation.zig`, `elf_allocated_copy.zig`): `elf_function_cfg.build` constructs an
  intraprocedural basic-block CFG with block-level read-before-write and full-write summaries (falling back
  to the subgraph reachable from `address` for functions larger than `256 KiB`, `MAX_BLOCKS = 16384`).
  `FunctionCfg.areDeadFrom` (invoked through `areDeadAtRejoin`) inspects direct intra-`.text` callees up to
  depth `3` (`MAX_CALLEE_DEPTH`) when caller-saved registers reach a `call`, and `CfgCache` caches built
  `FunctionCfg`s (shared across `planBranchMutations` and `elf_allocated_copy.findWithCfgCache`) alongside
  `.rela.plt` dead-register masks (`pltDeadMasks`) for known 0–3-argument runtime helpers
  (`__stack_chk_fail`, `_ZSt20__throw_length_errorPKc`, `_ZSt19__throw_logic_errorPKc`,
  `_ZSt20__throw_out_of_rangePKc`, `_ZSt17__throw_bad_allocv`, `_ZSt28__throw_bad_array_new_lengthv`,
  `abort`, `strlen`, `_Znwm`, `_Znam`, `malloc`, `free`, `_ZdlPv`, `_ZdaPv`, `_ZdlPvm`, `_ZdaPvm`, `strcmp`,
  `strcpy`, `calloc`, `memcpy`, `memmove`, `memset`, `memcmp`, `strncmp`, `strncpy`) that do not read
  `rcx` or `xmm` registers. Liveness in `elf_branch_mutation.zig` (`generalStubWritesAreDead`,
  `fastCopyWritesNotRead`, `fastCopyWritesAreDead`) is unified on `FunctionCfg.areDeadFrom`,
  `guard_pos`/`limit_pos` scanning aligns to CFG block boundaries and widens up to 192 bytes across linear
  CFG predecessors, and `parseGeneralRejoin` supports interleaved stack loads and single-jump rejoin blocks.
- **General `_Znwm` heap `std::string` (`collectGeneralHeap`) and `general_sso` `> 15` bytes**
  (`src/executable/elf/elf_allocated_copy.zig`, `src/executable/common/relocation_patch.zig`):
  `collectGeneralHeap` intercepts `mov edi, imm32` + `call _Znwm@plt`, filters for dictionary matches via
  `assembled.scanCode`, verifies cleanup via `findHeapStdStringDelete` and CFG-backed
  `findHeapStdStringDeleteViaCfg`, tracks `mov` and `lea`-offset aliases when collecting `[rax + ...]` stores
  to NOP (rejecting indexed writes), patches length (`+8`) and capacity (`+16`) in place, and copies the
  translation out-of-line via `rep movsb`. `collectSplitSso` accepts non-`r11` indirect calls (`call rdx`,
  `call r13`) and gates heap promotion with `preWindowInlineAliasMask` + `noLiveInlineBufferAliases`
  (rejecting reads, writes, or `lea` derivations through inline-buffer aliases before overwrite).
  `sharedElfPointerLengths` also checks `ostreamLengthOperand` and `countedAppendLengthOperand`, and
  `matchSsoTail` rejects tails inside preceding instructions, indexed writes to the buffer base, overlapping
  fragment stores, and stack-base modifications.

### Remaining blockers and known limitations (DF 53.18 Linux)

- **Known limitation (`.eh_frame` FDEs for allocator stubs):** Generated ELF out-of-line stubs that call
  `_Znwm` or `_M_create` (`dialogue_heap`, `general_sso`, `general_heap`, `sso_allocator`) do not emit DWARF
  `.eh_frame` FDE records; if an allocation throws `std::bad_alloc` under out-of-memory conditions, stack
  unwinding cannot locate a handler and terminates the process.
- **`protected_interior`**: GCC string tail-merging in `.rodata` creates interior references to shorter
  suffixes alongside unverified references, preventing both in-place patching and full relocation.
- **Non-`append` / non-branch `_M_mutate` sites**: Remaining `cmp qword ptr [cap], len - 1; jbe slow` guards
  (e.g., `0x104e057`, `0x164f045`) belong to `std::string::assign` (`xor esi, esi`, constant length store in
  `rejoin`, and overlap checks) rather than `append`, and non-`jmp` post-call `_M_mutate` sites are
  straight-line initializations rather than branch-append mutations.
- **Dead-end probes**: Relaxing `parseGeneralSlowPath` to accept `mov r8d, old_len` or `xor edx, edx` after
  `lea rcx, [rip+...]` and widening `ref.source - target` from 32 to 64 bytes yielded `+0` matches on DF
  53.18 Linux; remaining `ja_not_found` sites are mostly intermediate jumps or non-branching calls.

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
