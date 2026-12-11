# Project structure

This repository contains a Zig library for Dwarf Fortress translation data and a separate CLI package.

## Library

`src/` contains the library implementation, organized by responsibility:

- `common/` holds shared infrastructure such as backup management and utilities. See the
  [backups and recovery documentation](backup-and-restore.md).
- `dictionary/` handles translation dictionaries and their CSV representation.
- `external_files/` parses and translates RAW, TEXT_SET, and Lua files, including single-file and batch operations.
- `executable/` analyzes and patches game executables with shared code and format-specific implementations
  for ELF and PE. See the [executable patching documentation](executable-patching.md).
- `testing/` contains helpers shared by library tests.
- `root.zig` exposes the library's public API.

## CLI

`cli/` is a separate Zig package that depends on the library. It contains the command-line entry point, build
configuration, and usage documentation.

## Supporting files

- `test_data/` contains fixtures used by tests.
- `scripts/` contains development, analysis, and probing scripts.
- `build.zig`, `build.zig.zon`, and `test_runner.zig` configure the library build and tests.
- `.github/workflows/` contains CI workflows; `zlint.json` configures Zig linting.
