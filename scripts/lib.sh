# Helpers shared by the Linux verification scripts (sourced, not executed).
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AUTH_SERVER_ROOT="$REPO_ROOT/apps/auth-server"
AUTH_SERVER_TARGET="$AUTH_SERVER_ROOT/target"
AUTH_SERVER_E2E="$AUTH_SERVER_ROOT/e2e"
AUTH_SDK_ROOT="$REPO_ROOT/libs/auth-rs-lib"
MONOREPO_E2E_ROOT="$REPO_ROOT/tests/e2e"
free_port() { python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()'; }
random_hex() { od -An -N"${1:-4}" -tx1 /dev/urandom | tr -d ' \n'; }
require_node() {  # require_node <minimum major.minor.patch>
  local have
  have=$(node -p 'process.versions.node') || { echo "Node.js >= $1 is required." >&2; return 1; }
  if [ "$(printf '%s\n%s\n' "$1" "$have" | sort -V | head -1)" != "$1" ]; then
    echo "Node.js >= $1 is required; found $have." >&2; return 1
  fi
}
# Docker publishes ports on its daemon: loopback locally, the sidecar named by a tcp://
# DOCKER_HOST on the self-hosted runners.
docker_host() { if [[ "${DOCKER_HOST:-}" =~ ^tcp://([^:/]+) ]]; then echo "${BASH_REMATCH[1]}"; else echo 127.0.0.1; fi; }
e2e_prepare() {  # Test classpath for the in-process server and the shared Playwright runtime.
  "$REPO_ROOT/mvnw" -f "$AUTH_SERVER_ROOT/pom.xml" -B -ntp test-compile dependency:build-classpath \
    -Dmdep.includeScope=test "-Dmdep.outputFile=$AUTH_SERVER_TARGET/$1"
  if [[ ! -f "$REPO_ROOT/node_modules/.package-lock.json" ]]; then
    (cd "$REPO_ROOT" && npm ci --no-audit --no-fund)
  fi
  (cd "$REPO_ROOT" && npm exec --workspace @construk/auth-e2e -- playwright install chromium)
}
