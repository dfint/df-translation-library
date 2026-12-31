# CLI for df_translation_library

Run commands from the repository root. Build both the library and the standard CLI with `zig build`, or build only the CLI with `zig build cli`. Use `zig build -Ddev=true` (or `zig build cli -Ddev=true`) for developer diagnostics. Either build accepts the usual `-Doptimize` option.

Pass `--log_file path/to/error.log` before the command verb to append operation failures with ISO 8601 UTC timestamps to a log file. Without `--log_file`, no log file is written.

## translate_external_files

Translate a game installation in place using a separate CSV dictionary for each file type and optional `LANGUAGE` diacritic stripping. Pass the game root as `--game` and at least one dictionary option or `--strip_language_diacritics`. Omitted dictionary options skip that file type. The command searches `data/vanilla/vanilla_*/objects` for RAW, TEXT_SET, and LANGUAGE files and searches `data/vanilla` and `data/init` for Lua scripts. It skips `language.lua`.
The CSV columns are `original`, `context`, and `translation`, with no header row. Leave the context empty for a context-free entry.

Each eligible file that requires changes gets a backup beside it before translation, such as `creature.txt.bak`. Files with no changes and no existing backup are left untouched without creating a backup. Subsequent runs translate from the existing backups using the current dictionaries. Per-file errors are reported with the path, and the command continues through the remaining files before exiting with an error. The summary shows the total including failed files, the number of failures, and the number of successfully processed files of each type (RAW, TEXT_SET, Lua, and Language).

```shell
zig build run -- translate_external_files --game path/to/game \
  --raw_dictionary path/to/raw.csv \
  --text_set_dictionary path/to/text_set.csv \
  --lua_dictionary path/to/lua.csv \
  --strip_language_diacritics
```

The batch translator uses the same SHA-256 identity records and per-file locks as executable patching.
If an installed file has changed since translation (for example, after a game update), it replaces the backup with the
updated file and translates the new contents.

## restore_external_files

Restore the original game files in place from the backups created by `translate_external_files`. The command atomically replaces existing files and recreates missing files. It keeps the backups and reports individual failures by path.

```shell
zig build run -- restore_external_files --game path/to/game
```

## clean

Run `zig build run -- clean --game path/to/game` to restore the installation and remove translation backups.
The command finds managed executable backups in the game root and managed external files in the usual translation
directories. It restores original permissions and recreates missing files. After each successful restore it removes
the adjacent `.bak` and `.bak.patch-id`. The restore commands keep both files.

If a game update or manual edit changed a file, its backup is damaged, or a recovery directory is present, cleanup
reports the path, preserves the files and continues. It exits with an error if any file needs attention. Running
cleanup again after success is safe. The persistent `.bak.lock` files allow concurrent commands to share one lock.

## patch_executable

Patch strings in a Windows PE32+ or Linux ELF64 game executable. The dictionary has two columns, original and translation. If omitted, `--dictionary` defaults to `dfint_dictionary.csv` in the current directory.

See [Linux kernel compatibility](executable-patching-elf.md#linux-kernel-compatibility)
for running patched Linux executables.

Without `--output`, the command creates a backup next to the source before replacing it. For example, `Dwarf Fortress.exe` gets a backup named `Dwarf Fortress.exe.bak`. Subsequent runs read the original bytes from the existing backup and apply the current dictionary from scratch.
An adjacent `.bak.patch-id` records the original and patched file identities. If a game update replaces the
executable, `patch_executable` detects the change, replaces `.bak` and `.bak.patch-id` from the new executable, and
patches it, while `restore_executable` and `clean` fail with `ExecutableBackupMismatch` to preserve the updated build.

In-place patching and `restore_executable` share an adjacent `.bak.lock` file. Keep it in place while either
command may be running. To publish a patch, the CLI moves the current executable into an adjacent
`.patch-recovery` directory, verifies it, and installs the patched copy only if the original path is vacant.
If a game updater installs a new file during publication, the CLI preserves it. If patching is interrupted
or recovery fails, inspect the executable and the `executable` file inside `.patch-recovery` before patching again.
Move the recovery file back if the executable is missing, or move it aside after identifying the build
that should remain installed. Remove the empty recovery directory before retrying.

```shell
zig build run -- patch_executable --source "path/to/Dwarf Fortress.exe" \
  --dictionary dfint_dictionary.csv
```

Pass `--output path/to/copy` to write a separate copy. The copy mode requires a new output path and leaves the source untouched. Pass `--dry_run` to plan patches and write any requested reports without modifying `--source`, creating a backup, or writing an output executable (cannot be combined with `--output`).

Pass `--untranslated skipped.csv` to write a two-column dictionary (original, translation) without a header.
Each original with a skipped literal appears once, even if another copy was patched. Keys absent from the executable
are omitted. Use a new report path. An empty file means no matched literals were skipped.

In a developer build, pass `--timings` to report the time spent finding references, collecting traces, identifying shared code and planning edits, in milliseconds.

In a developer build, pass `--coverage path/to/coverage.jsonl` to write a dictionary coverage report. The first record
contains the total number of distinct dictionary keys, the number with at least one applied replacement,
and the percentage. Each following record gives an original without an applied replacement. Originals
with non-UTF-8 bytes are encoded as JSON byte arrays. Use a new report path for each run.

In a developer build, pass `--analysis path/to/analysis.jsonl` (optionally with `--skip_untranslated`) to write the full JSON Lines analysis report in the same planning pass without re-scanning the executable.

## restore_executable

Restore an executable from the adjacent `.bak` created by `patch_executable`. Pass the executable path
as `--source`. The command atomically replaces or recreates the executable, copies the backup's file
permissions, and keeps the backup.

```shell
zig build run -- restore_executable --source "path/to/Dwarf Fortress.exe"
```

## extract_executable_strings

Use the developer build to extract potential translation keys from a Windows x86-64 PE32+ executable.
Pass the executable with `--source` and a new text file path with `--output`. The command reads the supplied
executable directly and needs no dictionary.

```shell
zig build run -Ddev=true -Doptimize=ReleaseFast -- extract_executable_strings \
  --source "path/to/Dwarf Fortress.exe" --output executable-strings.txt
```

The UTF-8 file contains one candidate per line, in order of first occurrence in the executable. Leading and trailing
spaces are preserved.

The scan includes:
- Aligned literals
- Referenced text
- Targets of pointer tables
- Text recovered from recognized instructions

It keeps printable ASCII strings with at least one letter, and excludes:
- Strings containing `$`, `^`, or `@`
- PE import-table strings
- Explicit file paths and assembled path segments without an independent non-path code reference
- XML tags, XML declarations, and XML-export-only strings without an independent non-XML code reference

Pass `--unfiltered` to disable those protection and reference-based filters and dump all text candidates matching the
printable-ASCII check.

## extract_context_strings

Use the developer build to extract potential translation keys with function-derived context identifiers from a
Windows x86-64 PE32+ executable into a two-column headerless CSV (`original`, `context`). Pass the executable with
`--source`, a new CSV file path with `--output`, and optionally `--max_contexts` (defaults to `10`).

```shell
zig build run -Ddev=true -Doptimize=ReleaseFast -- extract_context_strings \
  --source "path/to/Dwarf Fortress.exe" --output executable-context-strings.csv
```

The command reuses the candidate scan from `extract_executable_strings` and maps both `.rdata` references and
code-reconstructed candidates to enclosing `.pdata` runtime functions. For each function, it selects the shortest
trimmed unique anchor string (preferring anchors of at least 3 bytes and falling back to shorter unique anchors
only when none qualify, capped at 120 bytes, with uniqueness counted after whitespace trimming) as the context label,
escaping literal anchors starting with `caller: ` or `literal: ` with a `literal: ` prefix. For single-string
functions, it falls back to `caller: <anchor>` when a direct caller has a unique anchor.

- Strings referenced by `1..max_contexts` functions receive one row per function context.
- Strings referenced by `2..max_contexts` functions also receive a context-free fallback row (`""`).
- Strings with `0` or more than `max_contexts` functions receive only a single row with an empty context (`""`).
- Rows are grouped by non-empty context in discovery order, followed by empty-context rows.

Planned:

- Support blocking entire contexts from translation so that all references within a blocked context stay untranslated,
  even when a context-free fallback translation exists in the dictionary.

## analyze_executable

This developer-only command inspects a PE32+ or ELF64 executable and writes a JSON Lines report to standard output. Pass the exact file to inspect with `--source`. Use the original or its `.bak` to compare against the original strings in the dictionary. You can also generate the same report in a single pass via `patch_executable --dry_run --analysis path/to/analysis.jsonl` alongside `--coverage` or `--untranslated`.

```shell
zig build run -Ddev=true -Doptimize=ReleaseFast -- analyze_executable \
  --source "path/to/Dwarf Fortress.exe.bak" \
  --dictionary dfint_dictionary.csv > executable-analysis.jsonl
```

The report lists dictionary matches and printable ASCII literals, with separate records for references, local
traces and dictionary entries that were absent. The last record summarizes the results. Its `patch_stats` object
uses the same plan and counters as `patch_executable`, including relocations of suffixes and instruction-level
replacements. `patchable` means the current patcher would accept the literal. In `status_without_overlap`,
`length_analysis_required` means the translation could fit in the observed zero bytes if reference and length
checks succeed. Other reasons include `too_long`, `unaligned`, `ambiguous` and `no_translation`.

Addresses are RVAs for PE and virtual addresses for ELF. Length candidates are immediate values found by a bounded forward trace. A match does not establish that the instruction controls copying. `DIR64` data-pointer references (PE relocations and ELF 64-bit data pointers) have a `pointer_table` flag for runs of at least three adjacent aligned cells targeting string data. The patcher skips their target literals, and the report classifies eligible dictionary matches as `pointer_table`. ELF stack traces cover the currently recognized immediate-string pattern. The command opens the executable read-only.

Pass `--skip_untranslated` to omit strings that have no translation in the dictionary, along with their references and traces. Trace records include the original text.

A `trace_intersection` record lists the strings and reports the shared instruction bytes as a half-open range. The
`shared_code` flag identifies literals that share code. The literal’s `status` reports the final patch decision.
The diagnostic `status_without_overlap` records padding candidates that require a verified length edit. With
`--skip_untranslated`, an untranslated string may still appear as a participant in an intersection that blocks a
translated string. These classifications apply to the analysis report.

`patchable_with_padding` identifies a string that can grow into padding at a recognized length-setting site. The analyzer checks references, the affected instruction range and the code that consumes the length. The patch summary counts these replacements under `using padding`.

For ELF, `protected_interior` marks a parent literal whose bytes must be preserved because a reference targets
its interior. If the patcher can redirect independent uses to a translation while preserving those bytes,
the analyzer reports `relocated`. The summary counts the two outcomes separately.

ELF `reference` records for dictionary matches include `elf_relocation`. It reports planned redirects,
in-place literal edits, and identifiable blockers such as shared pointer instructions, unavailable relocation
layouts, and alternate entries or shared length operands in the recognized `_M_replace` pattern.
`no_verified_relocation` means the plan kept the reference and the report has no more specific diagnosis.

For PE, `pe_reference_decision` reports planned redirects, in-place changes, or a structural blocker for
each dictionary-matched reference. `no_verified_relocation` means the individual reference passed structural
checks but has no relocation in the final plan. The existing `pe_relocation` field reports the structural
assessment for longer replacements of full literals.

A `pe_append_copy` record identifies each planned PE subtitle fragment, its instruction range, and how the
patcher will replace the copy. A separate literal record still describes the original bytes in the data section.

An `interior_string` record identifies a referenced suffix and its parent literal. It reports the suffix offset and length, whether it has a dictionary translation, and the number of references. A suffix with a translation appears even if `--skip_untranslated` hides its untranslated parent. For references and forward traces, `text` is the full literal and `target_text` starts at the referenced byte. A reference into a literal can also be a partial read.

For literals whose translation is shorter than the original, `shorter_c_string` marks strings that can end at the translated length because every reference uses a recognized C-string consumer. The summary counts these under `shorter_c_strings`.
