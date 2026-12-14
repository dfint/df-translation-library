# ELF64 patching

This page describes the current ELF64 implementation. See the
[general executable patching overview](executable-patching.md) for common patching behavior and CLI usage.

## References, literals, and sections

The patcher finds RIP-relative references to literal starts and interior addresses without requiring literal
alignment. It checks recognized consumers before changing their strings or length operands. An interior
reference can protect bytes in a parent literal; independent references may still be redirected while protected
bytes stay unchanged.

ELF-specific relocation checks cover recognized C++ string operations, including constructors, assignment,
append, `strlen`-based wrappers, and stream output. The patcher can distinguish consumers that use a NUL
terminator from those that rely on an explicit length. A shorter replacement may use an earlier NUL only when
all relevant consumers have been verified.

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
- Notification and dialogue strings with recognized object arguments and cleanup paths. The generated copy
  preserves relevant length, capacity, and NUL-termination invariants.
- Checked append chains and recognized `_M_mutate` paths. The patcher preserves fragment selection and checks
  the capacity and finalization paths before redirecting the copy.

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
  `rejoin` in-place is unsafe for sibling paths; a private finalization stub (as in `writeIndexedPayload`)
  is required whenever `rejoin` is shared. In addition, literals with `reference_count > 1` remain
  blocked if any other reference is unverified.

Closing these gaps requires decoding the slow and fast paths structurally to recover the object, length,
and destination registers rather than adding more fixed byte templates. A probe of the 1,119 `too_long`
`_M_mutate` sites showed 710 have a `ja rel32` fast-path guard jumping to the slow call with at least 5 bytes
of fast-copy room before `rejoin`.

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

## Analysis

Use the original executable for analysis and a separate output path for the patched copy:

```sh
cli=cli/zig-out/bin/df_translation_cli
original="path/to/dwarfort.bak"
work=$(mktemp -d)

"$cli" patch_executable --source "$original" --dictionary dfint_dictionary.csv \
  --output "$work/dwarfort" --coverage "$work/coverage.jsonl"
"$cli" analyze_executable --source "$original" --dictionary dfint_dictionary.csv \
  > "$work/analysis.jsonl"
```

The scripts in `scripts/` can compare analysis reports and inspect assembled-string patterns. Some analysis
scripts require GNU `objdump` and `nm`.

The repository also includes a stack-unwinding fixture for code reached through `.dfcp`:
`scripts/test_elf_dfcp_unwind/test_elf_dfcp_unwind.sh`. Generated code does not currently add an FDE for its
new range, so stack traces may stop at the detour unless suitable unwind information is provided.
