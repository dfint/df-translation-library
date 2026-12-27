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
- `cli/` contains a thin CLI wrapper (`df_translation_cli`) over the library's public API (argument parsing,
  standard I/O wiring, and command dispatch), isolated via module import. It must not contain business logic;
  core domain and file-processing logic belongs in the library modules under `src/`. See the
  [CLI documentation](cli.md).
- `testing/` contains helpers shared by library tests.
- `root.zig` exposes the library's public API.

## Supporting files

- `test_data/` contains fixtures used by tests.
- `scripts/` contains development, analysis, and probing scripts.
- `build.zig`, `build.zig.zon`, and `test_runner.zig` configure the library and CLI build and tests.
- `.github/workflows/` contains CI workflows; `zlint.json` configures Zig linting.
