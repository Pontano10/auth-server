#!/usr/bin/env bash
# Runs a two-node authorization stack with PostgreSQL and an unprivileged TLS Nginx gateway.
# All containers, generated secrets, sessions and data are disposable and removed on exit.
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/lib.sh
require_node 26.14.0
[[ -f "$AUTH_SERVER_TARGET/e2e-classpath.txt" && -f "$REPO_ROOT/node_modules/.package-lock.json" ]] || {
  echo 'Run scripts/verify_browser.sh first to prepare the test classpath and Playwright.' >&2
  exit 2
}

prefix="auth-cluster-$(random_hex 8)"
network="$prefix-net"
database="$prefix-db"
node_a="$prefix-node-a"
node_b="$prefix-node-b"
gateway="$prefix-gateway"
cluster_image="$prefix:local"
tls_root="$(mktemp -d)"
tls_dir="$tls_root/tls"
mkdir -p "$tls_dir"
postgres_image='postgres:18.6@sha256:74935e72241653ca55e0414067e6d8763aceb8a810eb51b452253ec3dcfc4336'
nginx_image='nginxinc/nginx-unprivileged:1.29-alpine@sha256:0c79d56aee561a1d81c63f00eee5fb5fe29279560cdc55e91425133104c7fbe6'
java_image='eclipse-temurin:25-jre-noble@sha256:3f2223fe04b750aa5a8179e29b5c9a1ddf7665fc9bb08bfe11ad01d143bc13a5'
# Both application nodes were OOM-killed at 6 GiB on the CI Docker host.
cluster_node_memory='8g'
db_password="$(random_hex 32)"
pepper="$(random_hex 32)"
key_v1="$(openssl rand -base64 32 | tr -d '\r\n')"
key_v2="$(openssl rand -base64 32 | tr -d '\r\n')"
docker_host_address="$(docker_host)"
gateway_port=''
gateway_publish=''
trusted_proxy_regex=''
if [[ "${DOCKER_HOST:-}" =~ ^tcp://([^:/]+) ]]; then
  gateway_publish='0.0.0.0::8080'
else
  docker_host_address=127.0.0.1
  gateway_publish='127.0.0.1::8080'
fi

containers=("$gateway" "$node_a" "$node_b" "$database")
cleanup() {
  result=$?
  trap - EXIT
  if (( result != 0 )); then
    echo 'Cluster container state (status, exit code, OOM flag and address only):' >&2
    for container in "${containers[@]}"; do
      docker inspect --format '{{.Name}} status={{.State.Status}} exit={{.State.ExitCode}} oom={{.State.OOMKilled}} memory_limit={{.HostConfig.Memory}} error={{json .State.Error}} ip={{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' \
        "$container" 2>/dev/null || true
      docker logs --since 5m --tail 200 "$container" 2>/dev/null || true
      if [[ "$(docker inspect --format '{{.State.Running}}' "$container" 2>/dev/null || true)" == true ]]; then
        docker stats --no-stream --format 'container={{.Name}} cpu={{.CPUPerc}} memory={{.MemUsage}}' \
          "$container" 2>/dev/null || true
      fi
    done
    free -h 2>/dev/null || true
    docker info --format 'Docker host: cpus={{.NCPU}} memory_bytes={{.MemTotal}}' 2>/dev/null || true
    for file in \
      /sys/fs/cgroup/memory.max \
      /sys/fs/cgroup/memory.current \
      /sys/fs/cgroup/memory.peak \
      /sys/fs/cgroup/memory.events \
      /sys/fs/cgroup/memory/memory.limit_in_bytes \
      /sys/fs/cgroup/memory/memory.usage_in_bytes \
      /sys/fs/cgroup/memory/memory.max_usage_in_bytes \
      /sys/fs/cgroup/memory/memory.failcnt; do
      if [[ -r "$file" ]]; then
        printf 'Runner cgroup %s=' "${file#/sys/fs/cgroup/}"
        tr '\n' ' ' < "$file" 2>/dev/null || true
        printf '\n'
      fi
    done
  fi
  for container in "${containers[@]}"; do docker rm -f "$container" >/dev/null 2>&1 || true; done
  docker network rm "$network" >/dev/null 2>&1 || true
  docker image rm "$cluster_image" >/dev/null 2>&1 || true
  rm -rf "$tls_root"
  exit "$result"
}
trap cleanup EXIT

echo 'Preparing the isolated test image and PostgreSQL network.'
if [[ "$docker_host_address" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
  certificate_host="IP:$docker_host_address"
else
  certificate_host="DNS:$docker_host_address"
fi
certificate_sans="$certificate_host"
[[ "$certificate_host" == 'IP:127.0.0.1' ]] || certificate_sans+=',IP:127.0.0.1'
[[ "$certificate_host" == 'DNS:localhost' ]] || certificate_sans+=',DNS:localhost'
# MSYS treats the slash-prefixed distinguished name as a filesystem path.
MSYS2_ARG_CONV_EXCL='/CN=' openssl req -x509 -nodes -newkey rsa:2048 -days 1 \
  -keyout "$tls_dir/tls.key" -out "$tls_dir/tls.crt" \
  -subj '/CN=auth-cluster-test' \
  -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,digitalSignature,keyEncipherment,keyCertSign' \
  -addext 'extendedKeyUsage=serverAuth' \
  -addext "subjectAltName=$certificate_sans" >/dev/null 2>&1
chmod 0644 "$tls_dir/tls.key" "$tls_dir/tls.crt"
./mvnw -f "$AUTH_SERVER_ROOT/pom.xml" --batch-mode --no-transfer-progress dependency:copy-dependencies \
  -DincludeScope=test "-DoutputDirectory=$AUTH_SERVER_TARGET/cluster-e2e-deps"
docker build --pull --file "$AUTH_SERVER_E2E/cluster/Dockerfile" --tag "$cluster_image" "$AUTH_SERVER_ROOT"
docker network create "$network" >/dev/null
MSYS2_ARG_CONV_EXCL='*' docker run -d --name "$database" --network "$network" --network-alias auth-cluster-db \
  --memory=512m --memory-swap=512m --cpus=1 --pids-limit=128 \
  -e "POSTGRES_PASSWORD=$db_password" -e POSTGRES_DB=postgres "$postgres_image" >/dev/null

ready=false
for _ in $(seq 90); do
  if docker exec "$database" psql -h 127.0.0.1 -U postgres -Atc 'SELECT 1' >/dev/null 2>&1; then
    ready=true
    break
  fi
  sleep 1
done
$ready || { echo 'The cluster PostgreSQL container did not become ready.' >&2; exit 1; }
docker exec "$database" psql -U postgres -v ON_ERROR_STOP=1 -q \
  -c "CREATE ROLE authserver LOGIN PASSWORD '$db_password'" \
  -c 'CREATE DATABASE auth OWNER authserver'
docker cp "$AUTH_SERVER_ROOT/db/schema.sql" "$database:/tmp/schema.sql" >/dev/null
# MSYS must leave the in-container /tmp path untouched when invoking docker.exe.
MSYS2_ARG_CONV_EXCL='/tmp/' docker exec -e "PGPASSWORD=$db_password" "$database" \
  psql -h localhost -U authserver -d auth -v ON_ERROR_STOP=1 -q -f /tmp/schema.sql

start_node() {
  local name="$1" alias="$2" key="$3" key_id="$4" previous="$5" skip_seed="$6"
  docker rm -f "$name" >/dev/null 2>&1 || true
  MSYS2_ARG_CONV_EXCL='*' docker run -d --name "$name" --network "$network" --network-alias "$alias" \
    --memory="$cluster_node_memory" --memory-swap="$cluster_node_memory" --cpus=1.5 --pids-limit=256 \
    --health-cmd="bash -c 'exec 3<>/dev/tcp/127.0.0.1/8081 && printf \"GET /actuator/health/readiness HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n\" >&3 && head -1 <&3 | grep -q \" 200\"'" \
    --health-interval=5s --health-timeout=3s --health-retries=30 \
    -e AUTH_E2E_BIND_ADDRESS=0.0.0.0 -e AUTH_E2E_MANAGEMENT_PORT=8081 \
    -e "AUTH_E2E_ORIGIN=$origin" -e AUTH_E2E_SECURE_COOKIES=true \
    -e "AUTH_TRUSTED_PROXIES=$trusted_proxy_regex" \
    -e AUTH_E2E_DATABASE_URL=jdbc:postgresql://auth-cluster-db:5432/auth \
    -e AUTH_E2E_DATABASE_USERNAME=authserver -e "AUTH_E2E_DATABASE_PASSWORD=$db_password" \
    -e AUTH_E2E_SHARED_STATE_MODE=jdbc -e "AUTH_E2E_SKIP_SEED=$skip_seed" \
    -e "AUTH_E2E_PEPPER=$pepper" -e "AUTH_E2E_KEY_ENCRYPTION_KEY=$key" \
    -e "AUTH_E2E_KEY_ENCRYPTION_KEY_ID=$key_id" \
    -e "AUTH_E2E_PREVIOUS_KEY_ENCRYPTION_KEYS=$previous" \
    "$cluster_image" 8080 >/dev/null
  local ready=false
  for _ in $(seq 600); do
    if docker logs "$name" 2>&1 | grep -q 'BROWSER_E2E_READY'; then
      ready=true
      break
    fi
    local status
    status="$(docker inspect --format '{{.State.Status}}' "$name" 2>/dev/null || true)"
    if [[ "$status" != running ]]; then break; fi
    sleep 1
  done
  if [[ "$ready" != true ]]; then
    docker logs --tail 100 "$name" >&2 || true
    local oom
    oom="$(docker inspect --format '{{.State.OOMKilled}}' "$name" 2>/dev/null || true)"
    if [[ "$oom" == true ]]; then
      echo "Cluster node $alias was OOM-killed during startup (container limit: $cluster_node_memory)." >&2
    else
      echo "Cluster node $alias failed to start." >&2
    fi
    return 1
  fi
  local healthy=false
  for _ in $(seq 60); do
    if [[ "$(docker inspect --format '{{.State.Health.Status}}' "$name")" == healthy ]]; then
      healthy=true
      break
    fi
    sleep 1
  done
  if [[ "$healthy" != true ]]; then
    docker inspect --format '{{json .State.Health}}' "$name" >&2 || true
    local oom
    oom="$(docker inspect --format '{{.State.OOMKilled}}' "$name" 2>/dev/null || true)"
    if [[ "$oom" == true ]]; then
      echo "Cluster node $alias was OOM-killed before readiness (container limit: $cluster_node_memory)." >&2
    else
      echo "Cluster node $alias did not become ready." >&2
    fi
    return 1
  fi
}

wait_node_healthy() {
  local name="$1"
  for _ in $(seq 90); do
    if docker logs "$name" 2>&1 | grep -q 'BROWSER_E2E_READY' \
      && [[ "$(docker inspect --format '{{.State.Health.Status}}' "$name")" == healthy ]]; then
      return 0
    fi
    sleep 1
  done
  docker inspect --format '{{json .State.Health}}' "$name" >&2 || true
  echo "Cluster node $name did not recover health." >&2
  return 1
}

node_ip() {
  local name="$1" status oom
  status="$(docker inspect --format '{{.State.Status}}' "$name")"
  oom="$(docker inspect --format '{{.State.OOMKilled}}' "$name")"
  if [[ "$oom" == true ]]; then
    echo "Cluster node $name was OOM-killed (configured memory limit: $cluster_node_memory)." >&2
    return 1
  fi
  if [[ "$status" != running ]]; then
    echo "Cluster node $name is not running (status: $status)." >&2
    return 1
  fi
  docker inspect --format "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}" "$name"
}

now_millis() {
  date +%s%3N
}

start_gateway() {
  if ! docker container inspect "$gateway" >/dev/null 2>&1; then
    docker create --name "$gateway" --network "$network" --memory=64m --memory-swap=64m \
      --cpus=0.5 --pids-limit=64 -p "$gateway_publish" "$nginx_image" >/dev/null
    docker cp "$tls_dir/tls.crt" "$gateway:/etc/nginx/tls.crt" >/dev/null
    docker cp "$tls_dir/tls.key" "$gateway:/etc/nginx/tls.key" >/dev/null
    docker cp "$AUTH_SERVER_E2E/cluster/nginx.conf" "$gateway:/etc/nginx/nginx.conf" >/dev/null
    docker start "$gateway" >/dev/null
    if [[ "$(docker inspect --format '{{.State.Running}}' "$gateway")" != true ]]; then
      docker logs --tail 80 "$gateway" >&2 || true
      echo 'The cluster gateway exited during startup.' >&2
      return 1
    fi
    if ! docker exec "$gateway" nginx -t >/dev/null; then
      docker logs --tail 80 "$gateway" >&2 || true
      echo 'The cluster gateway configuration failed validation.' >&2
      return 1
    fi
    local port_line
    port_line="$(docker port "$gateway" 8080/tcp | grep -m1 -oE ':[0-9]+$' || true)"
    if [[ ! "$port_line" =~ :([0-9]+)$ ]]; then
      echo 'The cluster gateway did not publish its port.' >&2
      return 1
    fi
    gateway_port="${BASH_REMATCH[1]}"
    origin="https://$docker_host_address:$gateway_port"
    return 0
  fi
  docker start "$gateway" >/dev/null 2>&1 || true
  if [[ "$(docker inspect --format '{{.State.Running}}' "$gateway")" != true ]]; then
    docker logs --tail 80 "$gateway" >&2 || true
    echo 'The cluster gateway exited during restart.' >&2
    return 1
  fi
  docker cp "$AUTH_SERVER_E2E/cluster/nginx.conf" "$gateway:/etc/nginx/nginx.conf" >/dev/null
  docker exec "$gateway" nginx -t >/dev/null
  docker exec "$gateway" nginx -s reload >/dev/null
  for _ in $(seq 90); do
    if curl --silent --show-error --fail --cacert "$tls_dir/tls.crt" \
      "$origin/auth-server/.well-known/openid-configuration" >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  echo 'The cluster gateway did not become ready.' >&2
  return 1
}

run_cluster_spec() {
  local spec="$1" state_file="${2:-}" expected_upstream="${3:-}" cluster_route="${4:-}"
  if [[ -n "$state_file" ]]; then
    (cd "$REPO_ROOT" && AUTH_MONO_E2E_PROFILE=platform-tls AUTH_E2E_CLUSTER=true \
      AUTH_E2E_CLUSTER_SPEC="$spec" AUTH_E2E_PORT="$gateway_port" \
      AUTH_E2E_ORIGIN="$origin" AUTH_E2E_STORAGE_STATE="$state_file" \
      AUTH_E2E_EXPECT_UPSTREAM="$expected_upstream" \
      AUTH_E2E_CLUSTER_ROUTE="$cluster_route" \
      npm run --workspace @construk/auth-e2e test -- --project=platform-tls)
  else
    (cd "$REPO_ROOT" && AUTH_MONO_E2E_PROFILE=platform-tls AUTH_E2E_CLUSTER=true \
      AUTH_E2E_CLUSTER_SPEC="$spec" AUTH_E2E_PORT="$gateway_port" \
      AUTH_E2E_ORIGIN="$origin" AUTH_E2E_EXPECT_UPSTREAM="$expected_upstream" \
      AUTH_E2E_CLUSTER_ROUTE="$cluster_route" \
      npm run --workspace @construk/auth-e2e test -- --project=platform-tls)
  fi
}

echo 'Allocating the isolated gateway port and starting shared-state nodes.'
start_gateway
gateway_ip="$(node_ip "$gateway")"
if [[ ! "$gateway_ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo 'The cluster gateway did not receive a valid network address.' >&2
  exit 1
fi
trusted_proxy_regex="^$(printf '%s' "$gateway_ip" | sed 's/\./\\./g')$"
start_node "$node_a" auth-node-a "$key_v1" v1 '' false
mkdir -p "$AUTH_SERVER_TARGET/e2e"
docker cp "$node_a:/tmp/e2e/fixture.json" "$AUTH_SERVER_TARGET/e2e/fixture.json" >/dev/null
start_node "$node_b" auth-node-b "$key_v1" v1 '' true
node_a_ip="$(node_ip "$node_a")"
node_b_ip="$(node_ip "$node_b")"
if [[ ! "$node_a_ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ || ! "$node_b_ip" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo 'A cluster application node lost its network address before the first request.' >&2
  exit 1
fi
echo "Cluster addresses: gateway=$gateway_ip node_a=$node_a_ip node_b=$node_b_ip database=$(node_ip "$database")"
start_gateway

echo 'Checking cross-node login, single-use code, revocation, logout and rate limits.'
run_cluster_spec cluster.spec.cjs
state_file="$AUTH_SERVER_TARGET/e2e/cluster-session.json"
[[ -f "$AUTH_SERVER_TARGET/e2e/cluster-session.json" ]] || { echo 'The browser did not preserve its test session.' >&2; exit 1; }
echo 'Checking the persisted session directly on both nodes before partition.'
run_cluster_spec cluster-recovery.spec.cjs "$state_file" "$node_a_ip:8080" node-a
run_cluster_spec cluster-recovery.spec.cjs "$state_file" "$node_b_ip:8080" node-b

echo 'Partitioning one node from proxy and PostgreSQL, then checking failover.'
node_b_ip="$(node_ip "$node_b")"
node_a_ip="$(node_ip "$node_a")"
docker network disconnect "$network" "$node_a"
run_cluster_spec cluster-recovery.spec.cjs "$state_file" "$node_b_ip:8080" node-b
docker network connect --alias auth-node-a "$network" "$node_a"
start_gateway
wait_node_healthy "$node_a"
run_cluster_spec cluster-recovery.spec.cjs "$state_file" "$node_a_ip:8080" node-a
run_cluster_spec cluster-recovery.spec.cjs "$state_file" "$node_b_ip:8080" node-b

echo 'Stopping one application process and checking that the proxy uses the survivor.'
failover_started_ms="$(now_millis)"
docker stop --time 1 "$node_a" >/dev/null
run_cluster_spec cluster-recovery.spec.cjs "$state_file" "$node_b_ip:8080"
failover_ms=$(( $(now_millis) - failover_started_ms ))
echo "Node-loss failover and recovered session flow: ${failover_ms} ms (limit 30000 ms)."
(( failover_ms <= 30000 )) || { echo 'Node-loss failover exceeded the 30-second staging objective.' >&2; exit 1; }
echo 'Replacing the stopped node with a fresh instance against the shared database.'
start_node "$node_a" auth-node-a "$key_v1" v1 '' true
node_a_ip="$(node_ip "$node_a")"
wait_node_healthy "$node_a"
start_gateway

echo 'Preloading the next encryption key on both K1 nodes before a rolling promotion.'
start_node "$node_b" auth-node-b "$key_v1" v1 "v2:$key_v2" true
node_b_ip="$(node_ip "$node_b")"
start_gateway
start_node "$node_a" auth-node-a "$key_v1" v1 "v2:$key_v2" true
node_a_ip="$(node_ip "$node_a")"
start_gateway
run_cluster_spec cluster-recovery.spec.cjs "$state_file" "$node_a_ip:8080" node-a
run_cluster_spec cluster-recovery.spec.cjs "$state_file" "$node_b_ip:8080" node-b

echo 'Promoting one node while the other continues to read both key generations.'
start_node "$node_b" auth-node-b "$key_v2" v2 "v1:$key_v1" true
node_b_ip="$(node_ip "$node_b")"
start_gateway
run_cluster_spec cluster-recovery.spec.cjs "$state_file" "$node_b_ip:8080" node-b
run_cluster_spec cluster-recovery.spec.cjs "$state_file" "$node_a_ip:8080" node-a

echo 'Promoting the survivor to K2 and verifying both nodes after the rolling rotation.'
start_node "$node_a" auth-node-a "$key_v2" v2 "v1:$key_v1" true
node_a_ip="$(node_ip "$node_a")"
start_gateway
run_cluster_spec cluster-recovery.spec.cjs "$state_file" "$node_a_ip:8080" node-a
run_cluster_spec cluster-recovery.spec.cjs "$state_file" "$node_b_ip:8080" node-b

echo 'Stopping PostgreSQL and asserting fail-closed behavior from the stored session.'
docker stop --time 1 "$database" >/dev/null
run_cluster_spec cluster-database-outage.spec.cjs "$state_file"

echo 'Restoring PostgreSQL and verifying that shared sessions recover.'
database_recovery_started_ms="$(now_millis)"
docker start "$database" >/dev/null
ready=false
for _ in $(seq 30); do
  if docker exec "$database" psql -h 127.0.0.1 -U postgres -Atc 'SELECT 1' >/dev/null 2>&1; then
    ready=true
    break
  fi
  sleep 1
done
$ready || { echo 'PostgreSQL did not recover within the 30-second staging objective.' >&2; exit 1; }
# PostgreSQL answering inside its own container does not mean the nodes can reach it yet: the
# container name must resolve again (the JVM caches failed lookups for ~10 s) and Hikari has to
# reopen its pool. Wait for the service to answer through the proxy, inside the same 30 s budget.
served=false
while (( $(now_millis) - database_recovery_started_ms <= 30000 )); do
  if curl --silent --fail --max-time 3 --cacert "$tls_dir/tls.crt" \
    "$origin/auth-server/.well-known/openid-configuration" >/dev/null 2>&1; then
    served=true
    break
  fi
  sleep 1
done
$served || { echo 'The nodes did not serve again within the 30-second staging objective after PostgreSQL recovered.' >&2; exit 1; }
run_cluster_spec cluster-recovery.spec.cjs "$state_file"
database_recovery_ms=$(( $(now_millis) - database_recovery_started_ms ))
echo "PostgreSQL restart and recovered session flow: ${database_recovery_ms} ms (limit 30000 ms)."
(( database_recovery_ms <= 30000 )) || { echo 'Database-backed recovery exceeded the 30-second staging objective.' >&2; exit 1; }

echo 'Stopping the only proxy and confirming the authorization endpoint is unavailable.'
docker stop --time 1 "$gateway" >/dev/null
if curl --silent --max-time 3 --cacert "$tls_dir/tls.crt" \
  "$origin/auth-server/.well-known/openid-configuration" >/dev/null 2>&1; then
  echo 'The authorization endpoint remained reachable while its only proxy was stopped.' >&2
  exit 1
fi

echo 'Two-node shared-state, node-loss, key-rotation and database-outage checks passed.'
