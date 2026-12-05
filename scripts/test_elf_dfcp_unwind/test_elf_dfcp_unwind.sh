#!/bin/sh
# Compare unwinding through an ELF copy stub with and without an FDE.
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

"${CC:-cc}" -O2 -fomit-frame-pointer -fasynchronous-unwind-tables \
    "$script_dir/probe.c" "$script_dir/probe.S" -o "$work/no-cfi"
"${CC:-cc}" -O2 -fomit-frame-pointer -fasynchronous-unwind-tables -DCOPY_CFI \
    "$script_dir/probe.c" "$script_dir/probe.S" -o "$work/with-cfi"

without=$("$work/no-cfi")
with=$("$work/with-cfi")
printf 'Caller visible without stub CFI: %s\nCaller visible with stub CFI: %s\n' "$without" "$with"
test "$without" = 0 && test "$with" = 1
