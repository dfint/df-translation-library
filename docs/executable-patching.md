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

See the [CLI documentation](cli.md#patch_executable) for in-place patching, backups, restore behavior,
and report options. Use `--output` to patch a separate copy without replacing the source, or `--dry_run` to plan
edits and generate reports without modifying or writing an executable (reserved backup sidecar paths such as
`.bak` and `.bak.patch-id` are still rejected for report outputs during dry runs).

In developer builds, `patch_executable --analysis <path>` (with optional `--skip_untranslated`) and
`analyze_executable` emit JSON Lines describing literals, references, traces, and patch decisions. They use the
same single-pass planning logic and counters as the patcher (including ELF `allocated_copies` such as `rep movsd`
sites, which are reported as `status: "relocated"` and `elf_relocation: "redirected"`), retain references and
traces even on no-resize or empty-dictionary early paths, and open the executable read-only.
Use the original executable or its backup as input when comparing against the source dictionary:

```sh
zig build run -Ddev=true -- patch_executable --dry_run \
  --source "path/to/Dwarf Fortress.exe.bak" \
  --dictionary path/to/dictionary.csv \
  --analysis executable-analysis.jsonl
```

In developer builds, `patch_executable --coverage` reports dictionary-key coverage (`"summary"` and
`"uncovered_key"` records) as well as `"rejection"` JSONL records (`original`, `source` virtual address,
`stage` such as `"elf_branch_mutation"` or `"pe_relocation"`, and `reason`) for uncovered references.
`--timings` reports the time spent in analysis and planning. The detailed report fields and interpretation
are documented in the CLI guide.

## Untranslated CSV report

`patch_executable --untranslated <path>` (and `untranslated_path` in the `patch_executable_file` C ABI) writes a
CSV file of matched dictionary strings that the executable patcher could not apply. This output is intended for
downstream or external translation tools (such as runtime hooks) so they can handle remaining translatable strings
without re-processing strings that were already patched or unsafe to translate.

### Format and deduplication

- **Columns**: Headerless two-column CSV (`original,translation`), matching the dictionary input format.
- **CSV dialect**: Written by [`CsvRowWriter`](../src/dictionary/CsvRowWriter.zig) using the Python `csv` `unix`
  dialect — every field is enclosed in double quotes (`"..."`), embedded `"` characters are doubled (`""`), fields are
  separated by `,`, rows are terminated with `LF` (`\n`), and raw field bytes are preserved verbatim.
- **Deduplication**: `PreparedPlan` tracks one `Entry` per matched `original` key in `entries`
  (`std.StringHashMap(Entry)`), so each skipped `original` key appears at most once. Multiple occurrences of the same
  literal in the string section are marked `.ambiguous`, skipped as a group, and emitted once; keys whose final
  decision is `.in_place`, `.resized`, or `.relocated` are omitted even if some references could not be redirected.
  Dictionary keys absent from the executable are omitted. An empty file means no eligible matched literals were skipped.

### Filtering of technical and protected strings

`Entry.shouldReportUntranslated` in [`patch_planning.zig`](../src/executable/patch_planning.zig) excludes strings that
were already patched as well as technical or protected strings that must not be passed to downstream translation
tools:

- **Excluded (already patched)**: Entries whose final decision is `.in_place`, `.resized`, or `.relocated`.
- **Excluded (Lua-protected strings)**: Entries marked `protected_lua` (such as Lua runtime, keyword, or internal API
  strings) are omitted unless `protected_lua_keyword` is also set (indicating a direct game-code reference).
- **Excluded (path-protected strings)**: Entries marked `protected_path` (explicit file paths, path prefixes,
  path templates, resource filenames, and assembled path segments detected by
  [`path_protection.zig`](../src/executable/common/path_protection.zig)) are omitted unless `protected_path_shared`
  is also set (for assembled path segments that also have an independent non-path game-code reference, in which
  case non-path references may relocate out-of-line while original bytes stay intact; if relocation fails and
  the shared segment appears in `--untranslated`, downstream tools must restrict translation to non-path contexts
  since the CSV does not distinguish reference identities).
- **Excluded (XML-protected strings)**: Entries marked `protected_xml` (XML tags, XML declarations, and
  literals referenced only by XML-export functions detected by
  [`xml_protection.zig`](../src/executable/common/xml_protection.zig)) are omitted unless `protected_xml_shared` is
  also set (indicating an independent non-Lua, non-path, non-XML game-code reference, in which case non-XML
  references may relocate out-of-line while original bytes stay intact).
- **Excluded (PE import-protected strings)**: Entries marked `protected_import` (DLL names and imported symbol
  names from the PE Import Directory) are omitted unless `protected_import_shared` is also set (indicating an
  independent non-Lua, non-path game-code reference, in which case those references may relocate out-of-line
  while `.rdata` stays intact).
- **Excluded (comparison-protected strings)**: Entries marked `protected_comparison` (`strcmp`/`memcmp`,
  `std::string::find`, `std::string::operator==`, `std::string::compare`) are omitted unless another non-protected
  reference exists.
- **Excluded (protected consumers)**: Entries marked `protected_consumer` are omitted unless another non-protected
  reference exists (in which case eligible references may be relocated out-of-line to `.dftr` while `.rdata`
  stays intact; entries that are successfully relocated are omitted from the untranslated CSV, while externally
  referenced `protected_consumer` entries that could not relocate remain in it). Current `protected_consumer`
  recognizers:
  - **`errorlog_string` (PE & ELF)**: Writes diagnostic messages (both `const char*` and `const std::string&`
    arguments, detected via [`log_protection.zig`](../src/executable/common/log_protection.zig) and consumer
    classification) to `errorlog.txt`; kept untranslated (including shorter translations) so error logs remain
    readable in English for bug reports. If a literal is shared with UI code (`protected_consumer_shared`), only
    the independent UI references may relocate out-of-line.
  - **MSVC `std::string::insert` (PE)**: In DF 53.18 win64 it is only used for internal/file-error prefixes
    (`"Could not copy file "`, `"Failed to create directory "`, `"Save failed: "`, `"variant is: "`, etc.).
    Marked `protected_consumer` rather than adding explicit `r9` length support; if a future DF build uses
    `std::string::insert` for user-facing UI text that should be translated, move `isR8StringInsert` in
    [`pe.zig`](../src/executable/pe/pe.zig) from `.protected_consumer` to a length-aware `.recognized` path.
  - **zlib status-code error handler (PE)**: Only maps zlib return codes to internal labels such as `"deflate"` /
    `"inflate"`.
- **Excluded (technical pointer tables)**: Entries marked `technical_table` (targets of technical pointer tables) are
  omitted unless `technical_table_external_ref` is also set (indicating an external reference outside the technical
  table).
- **Included**: Remaining skipped translatable entries with decisions:
  - `.too_long`
  - `.ambiguous`
  - `.pointer_table` (non-technical or externally referenced)
  - `.protected_interior`
  - Externally referenced `.protected_lua`, `.protected_path`, `.protected_xml`, `.protected_import`,
    `.protected_comparison`, and `.protected_consumer`

### Path checks and atomicity

Before creating a backup or writing output, `checkReportPath` in
[`patch_executable_command.zig`](../src/executable/patch_executable_command.zig) requires the report path to be
unoccupied (`PathAlreadyExists` otherwise) and distinct from `--output`, `--coverage`, `--analysis`, and in-place sidecar paths
(`.bak`, `.bak.lock`, `.bak.patch-id`, `.patch-recovery`) (`ConflictingReportPath` otherwise). The report is written
to an atomic temporary file and linked only after patching succeeds.
