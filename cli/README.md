# CLI for df_translation_library

Run commands from the cli directory. Build the standard CLI with `zig build`. Use `zig build -Ddev=true`
for developer diagnostics. Either build accepts the usual `-Doptimize` option.

## translate_external_files

Translate a game installation in place using a separate CSV dictionary for each file type. Pass the game root as `--game` and at least one dictionary option. Omitted dictionary options skip that file type. The command searches `data/vanilla/vanilla_*/objects` for RAW and TEXT_SET files and searches `data/vanilla` and `data/init` for Lua scripts. It skips LANGUAGE objects and `language.lua`.
The CSV columns are `original`, `context`, and `translation`, with no header row. Leave the context empty for a context-free entry.

Each eligible file gets a backup beside it before translation, such as `creature.txt.bak`. Subsequent runs translate from the existing backups using the current dictionaries. Per-file errors are reported with the path, and the command continues through the remaining files before exiting with an error. The summary shows the total including failed files, the number of failures, and the number of successfully processed files of each type.

```shell
zig build run -- translate_external_files --game path/to/game \
  --raw_dictionary path/to/raw.csv \
  --text_set_dictionary path/to/text_set.csv \
  --lua_dictionary path/to/lua.csv
```

The batch translator uses the same SHA-256 identity records and per-file locks as executable patching.
It reports a conflict if the installed file has changed since translation and continues with the other files.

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

Linux must include the [kernel fix for `AT_PHDR` in unusual ELF files](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=0da1d5002745cdc721bc018b582a8a9704d56c42)
to run patched executables with relocated program headers. This requirement is met by upstream Linux 5.18
and later, and by the following stable backports and later releases in the same series:

- [Linux 5.10.110](https://cdn.kernel.org/pub/linux/kernel/v5.x/ChangeLog-5.10.110)
- [Linux 5.15.33](https://cdn.kernel.org/pub/linux/kernel/v5.x/ChangeLog-5.15.33)
- [Linux 5.17.2](https://cdn.kernel.org/pub/linux/kernel/v5.x/ChangeLog-5.17.2)

Other kernel builds can also run the patched executable if they include the fix. For distribution kernels,
check the distribution's kernel changelog for the backport.

Without `--output`, the command creates a backup next to the source before replacing it. For example, `Dwarf Fortress.exe` gets a backup named `Dwarf Fortress.exe.bak`. Subsequent runs read the original bytes from the existing backup and apply the current dictionary from scratch.
An adjacent `.bak.patch-id` records the original and patched file identities. If a game update leaves an old
backup behind, move both the old `.bak` and its `.bak.patch-id` aside before patching the new build.

In-place patching and `restore_executable` share an adjacent `.bak.lock` file. Keep it in place while either
command may be running. To publish a patch, the CLI moves the current executable into an adjacent
`.patch-recovery` directory, verifies it, and installs the patched copy only if the original path is vacant.
If a game updater installs a new file during publication, the CLI preserves it. If patching is interrupted
or recovery fails, inspect the executable and the `executable` file inside `.patch-recovery` before patching again.
Move the recovery file back if the executable is missing, or move it aside after identifying the build
that should remain installed. Remove the empty recovery directory before retrying.

```shell
zig build run -- patch_executable --source "path/to/Dwarf Fortress.exe" \
  --dictionary ../dfint_dictionary.csv
```

Pass `--output path/to/copy` to write a separate copy. The copy mode requires a new output path and leaves the source untouched.

Pass `--untranslated skipped.csv` to write a two-column dictionary (original, translation) without a header.
Each original with a skipped literal appears once, even if another copy was patched. Keys absent from the executable
are omitted. Use a new report path. An empty file means no matched literals were skipped.

In a developer build, pass `--timings` to report the time spent finding references, collecting traces, identifying shared code and planning edits, in milliseconds.

In a developer build, pass `--coverage path/to/coverage.jsonl` to write a dictionary coverage report. The first record
contains the total number of distinct dictionary keys, the number with at least one applied replacement,
and the percentage. Each following record gives an original without an applied replacement. Originals
with non-UTF-8 bytes are encoded as JSON byte arrays. Use a new report path for each run.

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

The UTF-8 file contains one candidate per line, in order of first occurrence in the executable.
The scan includes aligned literals, referenced text, targets of pointer tables and text recovered from
recognized instructions. It keeps printable ASCII strings with at least one letter and excludes strings
containing `$`, `^` or `@`. Leading and trailing spaces are preserved.

## analyze_executable

This developer-only command inspects a PE32+ or ELF64 executable and writes a JSON Lines report to standard output. Pass the exact file to inspect with `--source`. Use the original or its `.bak` to compare against the original strings in the dictionary.

```shell
zig build run -Ddev=true -Doptimize=ReleaseFast -- analyze_executable \
  --source "path/to/Dwarf Fortress.exe.bak" \
  --dictionary ../dfint_dictionary.csv > executable-analysis.jsonl
```

The report lists dictionary matches and printable ASCII literals, with separate records for references, local
traces and dictionary entries that were absent. The last record summarizes the results. Its `patch_stats` object
uses the same plan and counters as `patch_executable`, including relocations of suffixes and instruction-level
replacements. `patchable` means the current patcher would accept the literal. In `status_without_overlap`,
`length_analysis_required` means the translation could fit in the observed zero bytes if reference and length
checks succeed. Other reasons include `too_long`, `unaligned`, `ambiguous` and `no_translation`.

Addresses are RVAs for PE and virtual addresses for ELF. Length candidates are immediate values found by a bounded forward trace. A match does not establish that the instruction controls copying. PE `DIR64` references have a `pointer_table` flag for runs of at least three adjacent aligned cells targeting string data. The patcher skips their target literals, and the report classifies eligible dictionary matches as `pointer_table`. ELF stack traces cover the currently recognized immediate-string pattern. The command opens the executable read-only.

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
