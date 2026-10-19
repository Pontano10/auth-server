# Helpers shared by the Linux verification scripts (sourced, not executed).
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
e2e_prepare() {  # Test classpath for the in-process server and the Playwright runtime.
  ./mvnw -B -ntp test-compile dependency:build-classpath -Dmdep.includeScope=test "-Dmdep.outputFile=target/$1"
  (cd e2e && npm ci --no-audit --no-fund && npx --no-install playwright install chromium)
}
