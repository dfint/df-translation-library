#!/usr/bin/env bash
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_root"

echo "==> zig fmt --check ."
zig fmt --check .

echo "==> zlint . --deny-warnings"
zlint . --deny-warnings

echo "==> zig build lint"
zig build lint

echo "==> zig build test"
zig build test

echo "==> cli: zig build test"
(cd cli && zig build test)

echo "==> cli: zig build"
(cd cli && zig build)
