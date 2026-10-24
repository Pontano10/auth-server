#!/usr/bin/env bash
# Compatibility adapter for older documentation; all orchestration lives in the root Node CLI.
set -euo pipefail
repo_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../.." && pwd)"
exec node "$repo_root/scripts/monorepo.mjs" stack "$@"
