#!/usr/bin/env bash
# Prints the body of the CHANGELOG.md section "## <version> — ..." (REL-01).
set -euo pipefail
cd "$(dirname "$0")/.."
version=${1:?usage: changelog_section.sh X.Y.Z}
awk -v v="$version" '
  /^## / { if (found) exit; found = ($2 == v); next }
  found { print }
' CHANGELOG.md | sed -e '/./,$!d' | sed -e :a -e '/^\n*$/{$d;N;ba' -e '}'
