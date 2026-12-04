# PE32+ patching on Windows

[General plan and coverage metrics](EXECUTABLE_PATCH_PLAN.md)

## Tested build

DF 53.17 from `../game/df_53_17_win`. The SHA-256 of the original `Dwarf Fortress.exe.bak` is
`4f833c9d92136e266e56202987dce40845a41990811413c7766fd526a08a0d8f`.
The SHA-256 of the patched test copy is
`5876bbdc2ae11e886f8f3ced25ee225ec77f84036ec1bd737f4a4cf9c1c439cb`.
Verification of the copy used static analysis. The RVAs below apply to this build. The patcher recognizes
patterns in the input PE.

## Literals and lengths

- [pe.zig](src/executable/pe/pe.zig) finds four-byte-aligned literals in `.rdata`, RIP-relative references to
  their starts and interior bytes, and slots identified by `DIR64` relocations.
- For verified C-string consumers, the length is determined by the NUL terminator. Supported consumers include
  constructors, assignment and append wrappers, concatenation, and stream output. The patcher checks pointers
  in `RDX` or `R8`, depending on the wrapper. For conditional pointer selection in `RDX`, it recognizes
  a branch that skips exactly one alternative `lea rdx` load. It verifies the continuation from the join point.
- [padding_patch.zig](src/executable/common/padding_patch.zig) matches an immediate length to a verified assignment
  or append operation. The length can be loaded before or after the address, or through a temporary register.
  A direct entry into argument setup or an overlap between edited bytes and an unrelated trace blocks a joint
  edit of the length and address.
- [pe_switch_length.zig](src/executable/pe/pe_switch_length.zig) handles branches with local or shared length
  loads, including loads through a saved register. An out-of-line block sets the translation address and
  length on the verified path. Other references can continue to use the original bytes.
  [pe_paired_length.zig](src/executable/pe/pe_paired_length.zig) and
  [pe_cmov_length.zig](src/executable/pe/pe_cmov_length.zig) handle specific forms of conditional address
  and length selection, including `cmov` and `setne`.
- Verified references to complete literals can be redirected separately from interior references.
  A suffix can be edited if it matches a standalone dictionary key and has a verified consumer.

If two branches share an immediate length and converge on the same consumer, the patcher recognizes the form
with a conditional jump that skips the second `RDX` load. Only the path through the second load gets its own
address and length. The trace for the first string may overlap at exactly the instruction that overwrites
its pointer. This added the key `rumored hunter` on DF 53.17. Verification covered the 27 bytes of translation
with a trailing NUL, the length in `R8D`, and the return to shared call setup.

## Pointer tables and sections

Dense arrays of three or more aligned `DIR64` slots at eight-byte intervals are protected. This protects
complete literals when tables point to their suffixes. Table protection caused 41 locations to be skipped
in the current run. Individual absolute pointers are also considered during analysis.

`.dftr` stores translations, and `.dfcp` stores out-of-line code. The patcher checks for free section-table
entries, alignment, absence of a certificate, and `rel32` range. It preserves the addresses of existing sections.

## Strings assembled in code

- [pe_inline_copy.zig](src/executable/pe/pe_inline_copy.zig) handles verified short MSVC objects with inline
  buffers. [pe_heap_copy.zig](src/executable/pe/pe_heap_copy.zig) handles verified heap-buffer forms, including
  SIMD assembly of long hints.
- [pe_menu_copy.zig](src/executable/pe/pe_menu_copy.zig) handles main-menu branches with shared capacity and
  preserves the length calculation used for centering. It removes leading spaces added for alignment in the
  legacy localization before copying.
- [pe_append_copy.zig](src/executable/pe/pe_append_copy.zig) handles the `Histories of ` chain and bounds
  writes by the capacity of each path.

For one form of long UI text, the patcher verifies the allocation, the load of the length and capacity pair
from data, contiguous assembly from SIMD and scalar fragments, and passage of the same object to the rendering
function. The out-of-line block copies the translation with its NUL terminator and updates the object's length.
The allocation and capacity stay the same, so the translation must fit in the original buffer.

On DF 53.17, this added four replacements and two unique keys. For `Set the weather, temperature, and time.`,
verification covered the capacity, the object's length field, and the jump back to call setup.

The variant with immediate length and capacity fields supports one SIMD block and a scalar tail. The patcher
verifies that all writes target the same allocated buffer, that the sequence ends with an explicit NUL, and
that the object reaches the UI consumer. The capacity stays the same. On DF 53.17, this form added 12 replacements
and five unique keys, including `Present Participle`.

## Analysis commands

Run these commands from the repository root after building the CLI.

```sh
cli=cli/zig-out/bin/df_translation_library_cli
original='../game/df_53_17_win/Dwarf Fortress.exe.bak'
work=$(mktemp -d /tmp/df-pe-patch.XXXXXX)

"$cli" patch_executable --source "$original" --dictionary dfint_dictionary.csv \
  --output "$work/Dwarf Fortress.exe" --coverage "$work/coverage.jsonl"

"$cli" analyze_executable --source "$original" --dictionary dfint_dictionary.csv \
  > "$work/analysis.jsonl"

python3 scripts/analyze_pe_patch_candidates.py "$original" "$work/analysis.jsonl" \
  --patched "$work/Dwarf Fortress.exe" --coverage "$work/coverage.jsonl" > "$work/remaining.json"

python3 scripts/analyze_assembled_strings.py "$original" \
  --dictionary dfint_dictionary.csv --include-data-loads \
  --include-terminator-store --include-unterminated > "$work/assembled.json"
```

`pe_relocation` helps distinguish an unverified consumer, pointer register use, overlapping edited bytes,
an interior or absolute reference, and table protection.

## Remaining work

| Consumer with explicit length | RVA | Uncovered keys | Keys with a single observed blocker |
| --- | --- | ---: | ---: |
| Append | `0x70fd0` | 99 | 54 |
| Assignment | `0x70e90` | 40 | 19 |

This snapshot of `unsupported_consumer_trace_targets` was taken after `aad2aa1`. Keys can appear in both
groups. The figures describe the sample. The actual gain depends on the patterns supported.

- Group explicit-length calls by argument setup pattern. Start with patterns where the unsupported path
  to the consumer is the only observed blocker.
- For C-string calls, analyze shared pointer loads and intermediate uses of `RDX` separately.
  For strings from a shared buffer, verify every write and the consumer first.
- Group the remaining SIMD assembly patterns separately for inline and heap buffers. Verify the actual
  allocation size, length, capacity, NUL terminator, deallocation, and direct entry points.
