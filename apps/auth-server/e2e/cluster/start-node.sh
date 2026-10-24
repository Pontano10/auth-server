#!/usr/bin/env bash
set -euo pipefail
agent=$(find /app/deps -maxdepth 1 -type f -name 'mockito-core-*.jar' -print -quit)
if [[ -z "$agent" ]]; then
  echo 'Mockito javaagent is missing from the cluster test image.' >&2
  exit 2
fi
# Explicit heap, direct-buffer, class-metadata and JIT-cache caps keep the node
# within its Docker budget even if the JVM cannot read the runner's cgroup limit.
exec java -javaagent:"$agent" -Dapp.shared-state.session-lock.wait-timeout=1s -Xshare:off \
  -Xms128m -Xmx768m -XX:MaxDirectMemorySize=256m -XX:MaxMetaspaceSize=384m \
  -XX:ReservedCodeCacheSize=128m -XX:+ExitOnOutOfMemoryError -Xss512k \
  -cp '/app/test-classes:/app/classes:/app/deps/*' \
  es.construk.authserver.BrowserE2eServer "${1:-8080}" /tmp/e2e
