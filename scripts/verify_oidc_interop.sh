#!/usr/bin/env bash
# Linux equivalent of verify_oidc_interop.ps1: independent Node and Python relying parties
# against auth-server with both token formats.
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/lib.sh
require_node 26.14.0
unset NODE_TLS_REJECT_UNAUTHORIZED
mkdir -p "$AUTH_SERVER_TARGET/e2e" "$AUTH_SERVER_TARGET/security"
aggregate="$AUTH_SERVER_TARGET/e2e/oidc-interop.json"
rm -f "$aggregate"
venv="$PWD/.tmp/oidc-rp-python"
[ -x "$venv/bin/python" ] || python3 -m venv "$venv"
python="$venv/bin/python"
"$python" -m pip install --disable-pip-version-check --require-hashes --only-binary=:all: -r "$AUTH_SERVER_E2E/rp/requirements.lock"
"$python" scripts/audit_python_dependencies.py "$AUTH_SERVER_E2E/rp/requirements.lock" --output "$AUTH_SERVER_TARGET/security/oidc-rp-osv.json"
"$python" -m unittest discover -s "$AUTH_SERVER_E2E/rp/tests" -v
e2e_prepare oidc-lab-classpath.txt
reports=()
write_failure_projection() {
  local exit_code=$?
  trap - EXIT
  if (( exit_code != 0 )); then
    local available=()
    for report in "${reports[@]}"; do
      [[ -f "$report" ]] && available+=("$report")
    done
    if ((${#available[@]})); then
      python3 scripts/collect_oidc_interop.py "${available[@]}" --output "$aggregate" || true
    fi
  fi
  exit "$exit_code"
}
trap write_failure_projection EXIT
for format in OPAQUE JWT; do
  dir="$PWD/.tmp/oidc-interop-${format,,}-$(random_hex 4)"
  python3 scripts/prepare_oidc_conformance.py prepare --output-directory "$dir" \
    --suite-base-url "https://localhost:$(free_port)" --access-token-format "$format" --interop
  reports+=("$dir/interop-results.json")
  NODE_EXTRA_CA_CERTS="$dir/server.crt" node "$AUTH_SERVER_E2E/interop/run.mjs" "$dir" "$python"
done
python3 scripts/collect_oidc_interop.py "${reports[@]}" --output "$aggregate"
