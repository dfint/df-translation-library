# Project structure

This repository contains a Zig library for Dwarf Fortress translation data and its CLI executable.

## Source layout

`src/` contains the library and CLI implementation, organized by responsibility:

- `common/` holds shared infrastructure such as backup management and utilities. See the
  [backups and recovery documentation](backup-and-restore.md).
- `dictionary/` handles translation dictionaries and their CSV representation.
- `external_files/` parses and translates RAW, TEXT_SET, and Lua files, including single-file and batch operations.
- `executable/` analyzes and patches game executables with shared code and format-specific implementations
  for ELF and PE. See the [executable patching documentation](executable-patching.md).
- `cli/` contains the command-line entry point and CLI-only helpers (`df_translation_cli`), isolated to the
  library's public API via module import. See the [CLI documentation](cli.md).
- `testing/` contains helpers shared by library tests.
- `root.zig` exposes the library's public API.

## Supporting files

- `test_data/` contains fixtures used by tests.
- `scripts/` contains development, analysis, and probing scripts.
- `build.zig`, `build.zig.zon`, and `test_runner.zig` configure the library and CLI build and tests.
- `.github/workflows/` contains CI workflows; `zlint.json` configures Zig linting.
