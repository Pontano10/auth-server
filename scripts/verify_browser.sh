#!/usr/bin/env bash
# Linux equivalent of verify_browser.ps1; use --passkeys for the virtual WebAuthn project
# (--prepare only builds the test classpath and Playwright, as verify_cluster.sh needs):
# the central Playwright suite against an in-process auth-server on a free loopback port.
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/lib.sh
passkeys=false
prepare=false
case "${1:-}" in --passkeys) passkeys=true ;; --prepare) prepare=true ;; '') ;; *) echo "Usage: $0 [--passkeys|--prepare]" >&2; exit 2 ;; esac
require_node 26.14.0
e2e_prepare e2e-classpath.txt
$prepare && exit 0
if ! $passkeys; then
  (cd "$REPO_ROOT" && AUTH_MONO_E2E_PROFILE=browser-fixture AUTH_E2E_PORT=$(free_port) \
    npm run --workspace @construk/auth-e2e test -- --project=browser-fixture)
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
  (cd "$REPO_ROOT" && AUTH_MONO_E2E_PROFILE=passkeys AUTH_E2E_TOKEN_FORMAT=$format \
    AUTH_E2E_PORT=$(free_port) npm run --workspace @construk/auth-e2e test -- --project=passkeys)
done
