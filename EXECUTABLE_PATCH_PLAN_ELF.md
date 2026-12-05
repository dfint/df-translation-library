# ELF64 patching on Linux

[General plan and coverage metrics](EXECUTABLE_PATCH_PLAN.md)

## Tested build

Steam `dwarfort` from `$HOME/.local/share/Steam/steamapps/common/Dwarf Fortress`.
The SHA-256 of the original `dwarfort.bak` is
`ad07aacd951442603090d6d74a718ab2c451b7a5e42f5e5441920a26dc69bb9f`.
The SHA-256 of the patched test copy is
`83c73bcfff7029124c62b484bd3aadd0b74dfac8439ab1664750377715099352`.
Verification of this copy used static analysis.

Linux must include the [kernel fix for `AT_PHDR` in unusual ELF files](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=0da1d5002745cdc721bc018b582a8a9704d56c42)
to run patched executables with relocated program headers. Stable and distribution kernels may backport this fix.

## Literals and references

- [elf.zig](src/executable/elf/elf.zig) finds RIP-relative references to the start and interior bytes of literals,
  regardless of alignment. [padding_patch.zig](src/executable/common/padding_patch.zig) checks known patterns
  that pass explicit lengths, including a dedicated `_M_replace` pattern.
- [elf_relocation_patch.zig](src/executable/elf/elf_relocation_patch.zig) recognizes constructors, `append`,
  `assign`, wrappers that call `strlen`, and stream output. An earlier NUL is allowed after all references
  are verified. During partial relocation, unverified references continue to read the original bytes.
  Verified references to complete literals and suffixes can be handled separately.
- A direct entry point between the length load and the consumer blocks the edit. For `Fortress` and
  `Legends`, the verified `_M_replace` pattern allows the suffixes of `Underground Fortress` and
  `Age of Legends` to be relocated independently, even when the lengths match.
- [elf_translation_section.zig](src/executable/elf/elf_translation_section.zig) adds `.dftr` and a separate
  read-only `PT_LOAD`. When needed, it also adds `.dfcp` with an RX segment. Original segment addresses are
  preserved.

## Strings assembled in code

- [elf_inline_copy.zig](src/executable/elf/elf_inline_copy.zig) reconstructs text from main-menu branches using
  immediate operands and RIP-relative SIMD loads. The patcher checks the shared buffer, the consumer, and
  direct entry points. If the write does not fit in place, the copy moves to `.dfcp`.
- [elf_allocated_copy.zig](src/executable/elf/elf_allocated_copy.zig) verifies string assembly before
  `graphicst::addst` and `curses_text_boxst::add_paragraph`, including scalar stores, SIMD, `rep movs`, and
  certain inline-buffer forms. Growing a heap-backed object requires verifying the allocation size, string
  fields, and deallocation. In the conditional form, the new size is passed only on the assembly path,
  as in ` Clear find results `.
- The main menu retains the formula `center - (length - 1) / 2`. The mode selection heading and back button
  use `center - length / 2`. Before calculating the position, the patcher removes leading spaces added for
  alignment in the legacy localization. The Russian label `Моды` occupies four cells, just like the original,
  and uses the standard main-menu adjustment.
- [elf_checked_append.zig](src/executable/elf/elf_checked_append.zig) recognizes the prefix `Histories of ` and
  the chain of appends through `__strcat_chk`. It preserves fragment selection and bounds each write by
  the capacity of its stage, including the NUL terminator and the separator.

For notification strings, the patcher verifies the allocator import, contiguous assembly, and passage of the
same object through `RSI`, including through a saved register. The consumer is identified by checks of the event
and string arguments. The first supported form retained the original capacity. On Steam ELF, it added
25 replacements and 24 unique keys, including `A snow storm has come.` and `An ambush!  Drive them out!`.

Notification buffers can grow when the patcher verifies deallocation of the same object after display. It checks
the address of the inline buffer in a saved register and the `capacity + 1` argument to sized delete, including
through a direct jump to shared cleanup code. This added three more keys on Steam ELF. For `Dawn is breaking.`,
verification confirmed a 20-byte allocation, a length and capacity of 19 bytes, and the preserved jump to cleanup.

For short strings passed to `graphicst::addst`, the patcher also recognizes separated writes to a stack object
with an explicit length and NUL. The out-of-line block checks that `RSI` points to that object and that the object's
data pointer points to its inline buffer. If the check fails, the block performs the original length and NUL stores.
This added 28 replacements and 13 keys on Steam ELF, including ` Sleep` and ` Until dawn`.

## Dialogue lines

The patcher supports inline buffers and a separate heap-backed form. Both verify the consumer that receives
the temporary object through `RCX`. For the heap buffer, the patcher verifies the object's fields and the
deallocation call that receives `capacity + 1`. On Steam ELF this added 27 keys, including `Calm yourself!` and
`Come see me in my store sometime.`. For the second line, verification confirmed a 39-byte allocation for
38 bytes of translation plus the NUL terminator.

## Append through _M_mutate

[elf_branch_mutation.zig](src/executable/elf/elf_branch_mutation.zig) supports several forms with a direct call
or a choice between fast and slow paths. For branched forms, it verifies capacity, the original bytes on the
fast path, the corresponding `_M_mutate` call, and the shared block that stores the length and NUL. The fast
path copies the translation through `.dfcp`. The slow path receives the same text and length. The patcher
rules out unrelated direct entries into the edited blocks.

## Analysis commands

Use the original binary, its JSONL analysis, and the corresponding patched copy. The
[shared commands](EXECUTABLE_PATCH_PLAN.md#build-and-reproduction) set up the variables and files.
The scripts require GNU objdump and GNU nm.

```sh
"$cli" analyze_executable --source "$work/dwarfort" \
  --dictionary dfint_dictionary.csv --skip_untranslated > "$work/patched-analysis.jsonl"

python3 scripts/analyze_elf_assembly_coverage.py "$work/analysis.jsonl" \
  "$work/patched-analysis.jsonl" --original "$original" --coverage "$work/coverage.jsonl" \
  > "$work/assembled-remaining.json"

python3 scripts/analyze_elf_untranslated_calls.py "$original" \
  "$work/dwarfort" "$work/analysis.jsonl" > "$work/remaining-calls.json"

python3 scripts/analyze_elf_mutate.py "$original" \
  "$work/dwarfort" "$work/analysis.jsonl" > "$work/mutate.json"
```

To find additional store patterns, use [analyze_assembled_strings.py](scripts/analyze_assembled_strings.py)
with `--include-data-loads` and `--include-terminator-store`. The scanner is limited to straight-line code.
When the bytes match and a call is nearby, verify which object actually reaches the call.

## Stack unwinding through copied code

The Steam 53.17 patch contains no FDE covering the new `.dfcp` range. To reproduce the effect on stack
traces with a Linux x86-64 compiler and libgcc, run
`sh scripts/test_elf_dfcp_unwind/test_elf_dfcp_unwind.sh`. The fixture jumps from a function
that has already adjusted its stack into a separate executable section. It uses `_Unwind_Backtrace`
to check whether the caller is visible. Without stub CFI the trace stops early.
Describing the inherited CFA in the stub restores the caller.

For game binaries, an FDE needs to describe the original frame at each detour and any stack changes made
inside the stub. The fixture checks a constant stack adjustment and does not cover C++ exception handlers.

## Remaining work and priorities

- Among keys found only through assembly with multiple writes and a NUL terminator, the nearest direct call
  leads to `graphicst::addst` for **257** uncovered keys (**280 locations**) and to `add_paragraph` for
  **25**. Group locations by buffer type, store sequence, and how the object is passed. These figures describe
  the analysis sample. The actual gain depends on the patterns supported.
- In the long-literal report, the `lea rcx` group before `_M_mutate` contains **853 literal locations**.
  For **658** of them, this is the only observed group. Verify capacity, both copy paths, and finalization.
  Identifying a patch pattern requires checking the paths that lead to the shared tail.
