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
