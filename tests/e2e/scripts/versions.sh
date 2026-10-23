#!/usr/bin/env bash
# Prints the value of one component in versions.yml: scripts/versions.sh auth-server
set -euo pipefail
file="$(dirname "$0")/../versions.yml"
value=$(sed -n "s/^$1:[[:space:]]*\([^[:space:]#]*\).*/\1/p" "$file")
if [ -z "$value" ]; then
  echo "versions.yml has no entry for $1" >&2
  exit 1
fi
printf '%s\n' "$value"
