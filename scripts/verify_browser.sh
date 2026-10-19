#!/usr/bin/env bash
# Linux equivalent of verify_browser.ps1 and, with --passkeys, verify_passkeys_browser.ps1:
# the Playwright suite in e2e/ against an in-process auth-server on a free loopback port.
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/lib.sh
passkeys=false
case "${1:-}" in --passkeys) passkeys=true ;; '') ;; *) echo "Usage: $0 [--passkeys]" >&2; exit 2 ;; esac
require_node 20.0.0
e2e_prepare e2e-classpath.txt
if ! $passkeys; then
  (cd e2e && AUTH_E2E_PORT=$(free_port) npm test &&
    npm audit --package-lock-only --audit-level=low --registry=https://registry.npmjs.org)
  exit 0
fi
mkdir -p .tmp
export AUTH_E2E_PASSKEY_KEYSTORE="$PWD/.tmp/passkey-e2e.p12" AUTH_E2E_PASSKEYS=true
if [ ! -f "$AUTH_E2E_PASSKEY_KEYSTORE" ]; then
  keytool -genkeypair -alias passkey-e2e -keyalg RSA -keysize 2048 -validity 3650 -dname CN=localhost \
    -ext SAN=dns:localhost -storetype PKCS12 -keystore "$AUTH_E2E_PASSKEY_KEYSTORE" \
    -storepass fixture-only -keypass fixture-only -noprompt
fi
for format in OPAQUE JWT; do
  (cd e2e && AUTH_E2E_TOKEN_FORMAT=$format AUTH_E2E_PORT=$(free_port) npm test)
done
