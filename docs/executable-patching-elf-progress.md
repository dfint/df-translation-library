# ELF64 patching progress and investigation notes

This page tracks current DF 53.18 Linux coverage measurements, investigated blockers, and dead-end probes. See
[ELF64 patching](executable-patching-elf.md) for the stable architecture and CLI analysis commands.

## Current coverage (DF 53.18 Linux)

Measured on DF 53.18 Linux (`dwarfort` with `Russian/dfint_dictionary.csv`, `25,427` keys):

- **Covered keys**: `22,616 / 25,427` (**88.94%**, `2,811` uncovered)
- **Executable strings**: `22,984` patched out of `24,289` (`13,811` relocated, `176` inline copies, `929`
  out-of-line copies)
- **Skipped**: `1,305` (`959` `too_long`, `265` `interior_reference`, `30` `lua`, `6` `comparison`, `45`
  `consumer`)

## Remaining blockers (DF 53.18 Linux)

- **`protected_interior`**: GCC string tail-merging in `.rodata` creates interior references to shorter
  suffixes alongside unverified references, preventing both in-place patching and full relocation.
- **Non-`append` / non-branch `_M_mutate` sites**: Remaining `cmp qword ptr [cap], len - 1; jbe slow` guards
  (e.g., `0x104e057`, `0x164f045`) belong to `std::string::assign` (`xor esi, esi`, constant length store in
  `rejoin`, and overlap checks) rather than `append`, and non-`jmp` post-call `_M_mutate` sites are
  straight-line initializations rather than branch-append mutations.

## Approaches tested without coverage gain

- **Post-LEA `r8d`/`rdx` scheduling and wider `ja` offset**: Relaxing `parseGeneralSlowPath` to accept
  `mov r8d, old_len` or `xor edx, edx` after `lea rcx, [rip+...]` and widening `ref.source - target` from
  `32` to `64` bytes yielded `+0` matches on DF 53.18 Linux; remaining `ja_not_found` sites are mostly
  intermediate jumps before `slow` or non-branching calls.
