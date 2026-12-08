# Executable patching

The library patches strings in x86-64 ELF64 and PE32+ Dwarf Fortress executables. It uses a CSV dictionary
to find candidate strings and applies changes only when the relevant references, lengths, and code paths
match recognized structures.

## Patching behavior

For each dictionary entry, the patcher locates matching literals and their references, then selects a supported
strategy:

- Replace a literal in place when the replacement and its terminator fit safely.
- Extend a literal into verified zero padding when the patcher can also update the length used by its consumers.
- Place a replacement in a new data section and redirect verified references. If only some references can be
  redirected safely, the original bytes remain available to other consumers.
- Rewrite recognized code that assembles a string from fragments, while preserving the original control flow
  and required object state.

The patcher skips ambiguous literals and references it cannot verify. A dictionary match does not guarantee
that every occurrence can be patched.

Both formats use `.dftr` for translated data and may use `.dfcp` for out-of-line patch code. The patcher derives
file offsets, virtual addresses, and branch displacements from the input executable.

## Implementation

- [patch_executable.zig](../src/executable/patch_executable.zig) coordinates executable detection, planning,
  patching, and coverage reporting.
- [patch_planning.zig](../src/executable/patch_planning.zig) shares patch decisions and statistics with the
  analyzer.
- [padding_patch.zig](../src/executable/common/padding_patch.zig) checks length-aware in-place edits.
- [relocation_patch.zig](../src/executable/common/relocation_patch.zig) plans verified reference redirections.
- [x86/](../src/executable/x86) contains shared instruction constants, decoding, tracing, and encoding.
- [ELF64 details](executable-patching-elf.md) and [PE32+ details](executable-patching-pe.md) describe
  format-specific behavior.

## CLI and analysis

See the [CLI documentation](../cli/README.md#patch_executable) for in-place patching, backups, restore behavior,
and report options. Use `--output` to patch a separate copy without replacing the source.

In developer builds, `analyze_executable` emits JSON Lines describing literals, references, traces, and patch
decisions. It uses the same planning logic and counters as the patcher, and opens the executable read-only.
Use the original executable or its backup as input when comparing against the source dictionary:

```sh
cd cli && zig build run -Ddev=true -- analyze_executable \
  --source "path/to/Dwarf Fortress.exe.bak" \
  --dictionary ../path/to/dictionary.csv > executable-analysis.jsonl
```

In developer builds, `patch_executable --coverage` reports dictionary-key coverage, while `--timings` reports
the time spent in analysis and planning. The detailed report fields and interpretation are documented in the
CLI guide.
