# Dwarf Fortress executable string patching

This file describes the overall workflow. The [ELF plan](EXECUTABLE_PATCH_PLAN_ELF.md) and
[PE plan](EXECUTABLE_PATCH_PLAN_PE.md) cover platform-specific details, test binaries, and remaining work.

## Branch status

The patcher supports ELF64 and PE32+ on x86-64. Both platforms support in-place literal replacement,
updates to verified length operands, and relocation to a separate data section. The patcher also handles
several families of strings assembled in machine code. Both platforms use a separate executable section
for relocated patch code.

The measurements use the original `.bak` binaries and the same dictionary of 25,424 unique keys.

| Build | Unique keys | Coverage | Patched locations | Total locations | Skipped locations |
| --- | ---: | ---: | ---: | ---: | ---: |
| Steam ELF | 21,331 | 83.90% | 22,281 | 24,049 | 1,768 |
| Windows PE 53.17 | 24,145 | 94.97% | 24,178 | 25,470 | 1,292 |

The unique key count and percentage come from the `patch_executable --coverage` summary. A key counts
as covered once at least one replacement is applied. The CLI's `total` and `patched` values count locations,
including repeated occurrences, suffixes, and strings assembled in code.
The `dictionary_entries_not_found` value from `analyze_executable` measures discovery rather than patch coverage.

The `dfint_dictionary.csv` dictionary contains source strings and translations. The loader reads the field
bytes without changing their encoding. The SHA-256 of the dictionary used for these measurements is
`b35f660d86fe3544336eaa48549bcb8b0229f27ffe7f27d403ac34fba4d8214f`.

## Build and reproduction

Run the commands from the repository root. Read the current [AGENTS.md](AGENTS.md) before making changes.

```sh
zig fmt .
zig build test
zlint . --deny-warnings
(cd cli && zig build)
(cd cli && zig build -Doptimize=ReleaseFast)
```

Use these commands from the repository root.

```sh
cli=cli/zig-out/bin/df_translation_library_cli
original="$HOME/.local/share/Steam/steamapps/common/Dwarf Fortress/dwarfort.bak"
work=$(mktemp -d /tmp/df-executable-patch.XXXXXX)

"$cli" patch_executable --source "$original" \
  --dictionary dfint_dictionary.csv --output "$work/dwarfort" \
  --coverage "$work/coverage.jsonl" --timings

"$cli" analyze_executable --source "$original" \
  --dictionary dfint_dictionary.csv > "$work/analysis.jsonl"
```

For PE, supply the path to `Dwarf Fortress.exe.bak` and a separate output filename. With `--output`, the CLI
reads the specified source directly and requires a destination that does not exist. Without this flag, the
CLI atomically replaces the specified binary, creates an adjacent `.bak` on the first run, and reads the
original from the existing backup on subsequent runs. To verify changes, create a separate copy and check it
before replacing the installed game binary.

`--timings` reports the time spent finding references, collecting traces, finding intersections, and planning edits.

## Patcher architecture

- [patch_executable.zig](src/patch_executable.zig) finds dictionary literals, selects a translation strategy,
  and counts the results. Multiple occurrences of the complete source string are treated as ambiguous.
  Four-byte alignment of literal starts applies only to PE.
- [padding_patch.zig](src/executable/common/padding_patch.zig) collects cross-references and verifies patterns
  that pass explicit lengths. In-place extension requires enough unused zero bytes for the translation and
  its new terminator, as well as a verified length operand. When shortening a string, the patcher updates the
  verified operand or allows an earlier NUL for a verified C-string consumer. Other shorter translations
  retain space padding.
- [relocation_patch.zig](src/executable/common/relocation_patch.zig) plans relocations for both platforms.
  Full relocation requires checking every reference found. For shared literals, the patcher can redirect verified
  references and update their associated lengths while preserving the original bytes for other consumers.
  [x86_constants.zig](src/executable/x86/x86_constants.zig) defines shared instruction sizes and offsets.
  [x86_decoder.zig](src/executable/x86/x86_decoder.zig) recognizes RIP-relative `lea` and decodes instructions and
  operands. [x86_encoder.zig](src/executable/x86/x86_encoder.zig) checks signed `rel32` displacements,
  redirects verified RIP-relative `lea` instructions, and writes near jumps. [x86_registers.zig](src/executable/x86/x86_registers.zig) defines register
  encodings and masks shared by the decoder and patch writers.
- [x86_trace.zig](src/executable/x86/x86_trace.zig) performs a bounded local traversal of direct jumps and
  conditional branches. A standard trace ends at a `call`, a `ret`, a loop, an out-of-range target, or an
  unsupported branch. [trace_intersections.zig](src/executable/common/trace_intersections.zig) identifies
  instruction bytes shared by traces. PE relocation can handle a shared continuation when the edited
  instructions and operands belong exclusively to the target literal. The ELF plan describes its constraints.
- `build.zig.zon` pins Zydis 4.1.0. The C adapter exposes decoded instructions and operands. Zig handles
  recognition and patch decisions. The analyzer uses
  [x86_stack_values.zig](src/executable/x86/x86_stack_values.zig) to reconstruct stack writes.

When patching code that assembles text in fragments, first reconstruct the order of writes, the buffer
bounds, and how the length is passed. Copy directly from the data section when the copy fits in the verified
region. Otherwise, move only the required copy instructions and preserve the original fragment selection.
For an initial out-of-line implementation, prefer direct branches, avoid stack changes and calls, check for
entry points inside the replaced region, and preserve live registers and flags.

## Continuing the analysis

`analyze_executable` emits JSONL records for literals, references, interior targets, traces, intersections,
and the summary. Addresses are virtual addresses in ELF and RVAs in PE. In references and traces,
`target_text` shows the text at the actual target address. A `length_candidate` in an analysis record
indicates that an immediate operand matches the length. Verify the operand's role before editing it.

`--skip_untranslated` removes most records with no translation. Use the full report to find PE tables and
account for adjacent slots. To measure the effect of a new pattern, compare the report for the original
with the patched copy. For example, `shared_code` identifies overlapping traces. The PE relocation decision
depends on checks of every edited byte.

Use the CLI and scripts in `scripts/` to reproduce longer analyses. Rank the groups of remaining strings first,
then verify the selected pattern on a copy of the binary. For each new patch strategy, check reference targets,
sizes and NUL terminators, preservation of protected string bytes, and section headers. Record any in-game
display checks separately.
