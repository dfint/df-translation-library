# Dwarf Fortress Translation Library

[![Zig 0.17.1](https://img.shields.io/badge/Zig-0.17.1-orange)](https://ziglang.org/download/)
[![zig build test](https://github.com/dfint/df-translation-library/actions/workflows/zig-build-test.yml/badge.svg)](https://github.com/dfint/df-translation-library/actions/workflows/zig-build-test.yml)

- [CLI for the library](cli/)

- Reference implementations:
    - [df-translation-toolkit](https://github.com/dfint/df-translation-toolkit)
    - [dfint64_patch](https://github.com/dfint/dfint64_patch)
    - [dfrus](https://github.com/dfint/dfrus) (broken, discontinued, archived)

## Linux executable patches

Running a patched ELF requires Linux 5.18 or later, or a kernel with the `AT_PHDR` fix backported.
See the [CLI documentation](cli/README.md#patch_executable) for stable backport versions.
