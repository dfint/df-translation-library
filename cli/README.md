# CLI for df_translation_library

Run commands from the cli directory.

## translate_external_file

Translate one RAW, TEXT_SET, or Lua file with a CSV dictionary. The CSV columns are `original`, `context`, and `translation`; the first row is data, not a header. Leave the context column empty for a context-free dictionary entry.

```shell
zig build run -- translate_external_file --raw path/to/input.txt --dictionary path/to/dictionary.csv --output path/to/output.txt
```

## translate_external_files

Translate a game installation in place using a separate CSV dictionary for each file type. Pass the game root as `--game`. The command searches `data/vanilla/vanilla_*/objects` for RAW and TEXT_SET files and searches `data/vanilla` and `data/init` for Lua scripts. It skips LANGUAGE objects and `language.lua`.

Each eligible file gets a backup beside it before translation, such as `creature.txt.bak`. Subsequent runs translate from the existing backups using the current dictionaries. Per-file errors are reported with the path, and the command continues through the remaining files before exiting with an error. The summary shows the total including failed files, the number of failures, and the number of successfully processed files of each type.

```shell
zig build run -- translate_external_files --game path/to/game \
  --raw_dictionary path/to/raw.csv \
  --text_set_dictionary path/to/text_set.csv \
  --lua_dictionary path/to/lua.csv
```

## restore_external_files

Restore the original game files in place from the backups created by `translate_external_files`. The command atomically replaces existing files and recreates missing files. It keeps the backups and reports individual failures by path.

```shell
zig build run -- restore_external_files --game path/to/game
```

## patch_executable

Patch strings in a Windows PE32+ or Linux ELF64 game executable. The dictionary has two columns, original and translation. If omitted, `--dictionary` defaults to `dfint_dictionary.csv` in the current directory.

Without `--output`, the command creates a backup next to the source before replacing it. For example, `Dwarf Fortress.exe` gets a backup named `Dwarf Fortress.exe.bak`. Subsequent runs read the original bytes from the existing backup and apply the current dictionary from scratch.

```shell
zig build run -- patch_executable --source "path/to/Dwarf Fortress.exe" \
  --dictionary ../dfint_dictionary.csv
```

Pass `--output path/to/copy` to write a separate copy. The copy mode requires a new output path and leaves the source untouched.
