#!/usr/bin/env bash
# Linux equivalent of verify_security.ps1: the acceptance sequence of the plan (section 8).
# Independent checks keep running after a failure; each result goes to
# target/security/checks.json and the script fails if any check failed.
#
#   scripts/verify_security.sh [--database] [--browser] [--secrets] [--frontend]
#                              [--portal-directory DIR] [--library-directory DIR]
set -uo pipefail
cd "$(dirname "$0")/.."
. scripts/lib.sh
root=$PWD
server=$AUTH_SERVER_ROOT
database=false browser=false secrets=false frontend=false
portal=$root/apps/portal-admin library=$AUTH_SDK_ROOT
while [ $# -gt 0 ]; do
  case "$1" in
    --database) database=true ;; --browser) browser=true ;;
    --secrets) secrets=true ;; --frontend) frontend=true ;;
    --portal-directory) portal=$2; shift ;; --library-directory) library=$2; shift ;;
    *) echo "Usage: $0 [--database] [--browser] [--secrets] [--frontend] [--portal-directory DIR] [--library-directory DIR]" >&2; exit 2 ;;
  esac
  shift
done
mkdir -p "$AUTH_SERVER_TARGET/security"
results=()
check() {  # check <name> <command...>
  local name=$1; shift
  "$@"; local code=$?
  [ $code -eq 0 ] || echo "::warning::$name did not pass ($code). Continuing independent checks." >&2
  results+=("{\"check\":\"$name\",\"exit_code\":$code}")
}
check server-verify ./mvnw -f "$server/pom.xml" -B -ntp -Psecurity-audit clean verify
check evidence-collector-tests python3 -m unittest discover -s scripts/tests
# Validates preparation contracts, not an execution of the official OIDC suite.
check oidc-profile-catalogue python3 scripts/prepare_oidc_conformance.py check
check server-sast ./mvnw -f "$server/pom.xml" -B -ntp -Psecurity-audit spotbugs:spotbugs
check sast-gate python3 scripts/check_static_analysis.py "$AUTH_SERVER_TARGET/spotbugsXml.xml"
check server-dependency-tree ./mvnw -f "$server/pom.xml" -B -ntp dependency:tree "-DoutputFile=$AUTH_SERVER_TARGET/security/dependencies.txt"
check server-osv python3 scripts/audit_dependencies.py "$AUTH_SERVER_TARGET/security/dependencies.txt" \
  --include-owned-public-group es.construk.sendmail --output "$AUTH_SERVER_TARGET/security/osv.json"
check npm-osv-workspaces python3 scripts/audit_npm_lock.py "$PWD/package-lock.json" --output "$AUTH_SERVER_TARGET/security/osv-npm-workspaces.json"
check npm-osv-server-e2e python3 scripts/audit_npm_lock.py "$AUTH_SERVER_E2E/package-lock.json" --output "$AUTH_SERVER_TARGET/security/osv-npm-server-e2e.json"
check library-verify ./mvnw -B -ntp -f "$library/pom.xml" verify
check library-dependency-tree ./mvnw -B -ntp -f "$library/pom.xml" dependency:tree \
  "-DoutputFile=$library/target/security-dependencies.txt"
check library-osv python3 scripts/audit_dependencies.py "$library/target/security-dependencies.txt" \
  --output "$AUTH_SERVER_TARGET/security/osv-library.json"
if $database; then
  for script in scripts/verify_postgresql.sh; do
    [ -x "$script" ] && check database "$script"
  done
fi
if $browser; then
  check oidc-official scripts/verify_oidc_official.sh
  check oidc-interop scripts/verify_oidc_interop.sh
  check server-browser scripts/verify_browser.sh
  check passkeys-browser scripts/verify_browser.sh --passkeys
fi
if $secrets; then
  for repo in "$root" "$library" "$portal"; do
    name=secrets-$(basename "$repo")
    if [ ! -d "$repo" ]; then results+=("{\"check\":\"$name\",\"exit_code\":2}"); continue; fi
    check "$name" docker run --rm -v "$repo:/repo:ro" -v "$root/.gitleaks.toml:/audit.toml:ro" \
      -v "$AUTH_SERVER_TARGET/security:/reports" zricethezav/gitleaks:v8.30.1 dir /repo --config /audit.toml \
      --redact=100 --no-banner --report-format=json "--report-path=/reports/$name.json"
  done
fi
if $frontend; then
  if ! require_node 24.21.0 || [ ! -f "$portal/angular.json" ]; then
    results+=('{"check":"portal","exit_code":2}')
  else
    (
      cd "$portal" || exit 2
      for script in format:check typecheck lint contract test build e2e; do
        check "portal-$script" env -u PORTAL_TEST_SERVER -u PORTAL_TEST_TOKEN_FORMAT npm run "$script"
      done
      if $browser; then
        check portal-e2e-server env PORTAL_TEST_SERVER=true PORTAL_TEST_TOKEN_FORMAT=OPAQUE npm run e2e
        check portal-e2e-server-jwt env PORTAL_TEST_SERVER=true PORTAL_TEST_TOKEN_FORMAT=JWT npm run e2e
      fi
      check frontend-runtime-advisories npm audit --package-lock-only --omit=dev --audit-level=low --registry=https://registry.npmjs.org
      # The complete inventory is a separate gate: development tools can compromise builds.
      check frontend-all-advisories npm audit --package-lock-only --audit-level=low --registry=https://registry.npmjs.org
      printf '%s\n' "${results[@]}" > "$AUTH_SERVER_TARGET/security/.portal-results"
    )
    [ -f "$AUTH_SERVER_TARGET/security/.portal-results" ] && mapfile -t results < "$AUTH_SERVER_TARGET/security/.portal-results"
    rm -f "$AUTH_SERVER_TARGET/security/.portal-results"
  fi
fi
(IFS=,; printf '[%s]\n' "${results[*]}") | python3 -m json.tool > "$AUTH_SERVER_TARGET/security/checks.json"
! grep -q '"exit_code": [1-9]' "$AUTH_SERVER_TARGET/security/checks.json"
