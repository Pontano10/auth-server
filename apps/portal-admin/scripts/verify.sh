#!/usr/bin/env bash
# Linux/macOS equivalent of scripts/verify.ps1 (BAS-06): same checks, same order.
#
#   scripts/verify.sh [--install] [--browser] [--auth-server [path]]
#
# --browser runs the Playwright suite against the mock issuer; --auth-server also checks the
# contract against an auth-server checkout (default ../auth-server) and runs the suite
# against it.
set -euo pipefail
cd "$(dirname "$0")/.."
repo_root="$(cd ../.. && pwd)"

install=false browser=false auth_server=false auth_server_project=../auth-server
while [ $# -gt 0 ]; do
  case "$1" in
    --install) install=true ;;
    --browser) browser=true ;;
    --auth-server)
      auth_server=true
      if [ $# -gt 1 ] && [ "${2#--}" = "$2" ]; then auth_server_project=$2; shift; fi ;;
    *) echo "Usage: $0 [--install] [--browser] [--auth-server [path]]" >&2; exit 2 ;;
  esac
  shift
done

node_version=$(node --version)
npm_version=$(npm --version)
if [ "$node_version" != "v$(cat "$repo_root/.node-version")" ] || [ "$npm_version" != 11.19.0 ]; then
  echo "Usa Node $(cat "$repo_root/.node-version") y npm 11.19.0, definidos en la raíz del monorepo." >&2
  exit 1
fi
if $install; then npm --prefix "$repo_root" ci --ignore-scripts; fi
for task in format:check typecheck lint test build audit; do
  npm run "$task" || { echo "Falló la comprobación: $task" >&2; exit 1; }
done
if $browser || $auth_server; then
  PORTAL_TEST_SERVER=false npm run e2e
fi
if $auth_server; then
  project=$(cd "$auth_server_project" && pwd)
  npm run contract -- "$project"
  AUTH_SERVER_PROJECT=$project PORTAL_TEST_SERVER=true npm run e2e
fi
