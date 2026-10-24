#!/usr/bin/env bash
# Linux equivalent of verify.ps1: tests with the coverage gate and SpotBugs, plus optional
# database, browser, dependency, secret and auth-rs-lib checks. Stops at the first failure.
#
#   scripts/verify.sh [--database] [--browser] [--dependencies] [--secrets] [--library]
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/lib.sh
database=false browser=false dependencies=false secrets=false library=false
for arg in "$@"; do
  case "$arg" in
    --database) database=true ;; --browser) browser=true ;; --dependencies) dependencies=true ;;
    --secrets) secrets=true ;; --library) library=true ;;
    *) echo "Usage: $0 [--database] [--browser] [--dependencies] [--secrets] [--library]" >&2; exit 2 ;;
  esac
done
gitleaks() {  # gitleaks <repository>
  docker run --rm -v "$1:/repo" -v "$PWD/.gitleaks.toml:/audit.toml:ro" zricethezav/gitleaks:v8.30.1 \
    dir /repo --config /audit.toml --redact=100 --no-banner --report-format json \
    --report-path /repo/apps/auth-server/target/gitleaks-current.json
}
./mvnw -f "$AUTH_SERVER_ROOT/pom.xml" -B -ntp -Psecurity-audit clean verify spotbugs:spotbugs
python3 scripts/check_static_analysis.py "$AUTH_SERVER_TARGET/spotbugsXml.xml"
if $dependencies; then
  ./mvnw -f "$AUTH_SERVER_ROOT/pom.xml" -B -ntp dependency:tree "-DoutputFile=$AUTH_SERVER_TARGET/audit-dependency-tree.txt"
  python3 scripts/audit_dependencies.py "$AUTH_SERVER_TARGET/audit-dependency-tree.txt" \
    --include-owned-public-group es.construk.sendmail --output "$AUTH_SERVER_TARGET/osv-report.json"
  python3 scripts/audit_npm_lock.py "$PWD/package-lock.json" --output "$AUTH_SERVER_TARGET/osv-npm-workspaces.json"
  python3 scripts/audit_npm_lock.py "$AUTH_SERVER_E2E/package-lock.json" --output "$AUTH_SERVER_TARGET/osv-npm-server-e2e.json"
fi
if $secrets; then gitleaks "$PWD"; fi
if $database; then
  for script in scripts/verify_postgresql.sh; do
    if [ -x "$script" ]; then "$script"; fi
  done
fi
if $browser; then scripts/verify_browser.sh; fi
if $library; then
  lib=$AUTH_SDK_ROOT
  [ -f "$lib/pom.xml" ] || { echo "Missing library project: $lib" >&2; exit 1; }
  ./mvnw -B -ntp -f "$lib/pom.xml" verify
  if $dependencies; then
    ./mvnw -B -ntp -f "$lib/pom.xml" dependency:tree "-DoutputFile=$lib/target/audit-dependency-tree.txt"
    python3 scripts/audit_dependencies.py "$lib/target/audit-dependency-tree.txt" --output "$lib/target/osv-report.json"
  fi
  if $secrets; then gitleaks "$lib"; fi
fi
