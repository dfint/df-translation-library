# Shared library C ABI

The shared library exports C ABI functions for the regular CLI operations.
All path arguments are null-terminated strings. Functions return `0` on
success, `1` when an operation fails, and `2` when a required argument is
null. Operation failures are written to stderr and, when a log file path is
configured via `set_log_file`, appended to that file. No log file is written
until a path is set (passing `NULL` disables file logging again). Each entry
starts with a UTC timestamp in ISO 8601 format (`YYYY-MM-DDTHH:MM:SSZ`).

```c
int set_log_file(const char *log_path);
int patch_executable_file(
    const char *source_path,
    const char *dictionary_path,
    const char *output_path,
    const char *untranslated_path
);
int restore_executable(const char *source_path);
int clean(const char *game_path);
int restore_external_files(const char *game_path);
int translate_external_files(
    const char *game_path,
    const char *raw_dictionary,
    const char *text_set_dictionary,
    const char *lua_dictionary,
    bool strip_language_diacritics
);
```

For `patch_executable_file`, a null dictionary path selects
`dfint_dictionary.csv`; the output and untranslated-report paths are optional.
For `translate_external_files`, null dictionary paths skip that file type, and
`strip_language_diacritics` enables stripping CP437 diacritics from `LANGUAGE`
files. At least one of the RAW, TEXT_SET, or Lua dictionaries or
`strip_language_diacritics` must be enabled.
RAW and Lua CSVs use source, context, and translation columns. TEXT_SET CSVs
use source and translation columns.
The analysis command and diagnostic options are developer-only and are not
exported through this ABI.
