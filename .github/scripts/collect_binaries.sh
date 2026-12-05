#!/usr/bin/env bash
set -euo pipefail

mkdir dist
package="$RUNNER_TEMP/package"
if [[ "$TARGET" == x86_64-windows-gnu ]]; then
  cp "$package/bin/df_translation_cli.exe" "$package/bin/df_translation_library.dll" dist/
else
  cp "$package/bin/df_translation_cli" "$package/lib/libdf_translation_library.so" dist/
fi
