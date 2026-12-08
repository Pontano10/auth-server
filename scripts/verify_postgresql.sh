#!/usr/bin/env bash
# Runs the database-sensitive suites against an isolated, randomly named PostgreSQL container
# with db/schema.sql loaded by a non-superuser owner, and removes exactly that container afterwards.
set -euo pipefail
cd "$(dirname "$0")/.."
container="auth-audit-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
password="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
# PostgreSQL 18.6, the version deployed next to ConsBonela Gestión; update deliberately after testing.
image="${AUTH_POSTGRES_IMAGE:-postgres:18.6}@sha256:74935e72241653ca55e0414067e6d8763aceb8a810eb51b452253ec3dcfc4336"
# Published ports live on the Docker daemon: loopback locally, the sidecar daemon named by a
# tcp:// DOCKER_HOST on the self-hosted runners (only reachable there on its own address).
host=127.0.0.1
bind=127.0.0.1::5432
if [[ "${DOCKER_HOST:-}" =~ ^tcp://([^:/]+) ]]; then host="${BASH_REMATCH[1]}"; bind=5432; fi
trap 'docker rm -f "$container" >/dev/null 2>&1 || true' EXIT
docker run -d --name "$container" -e "POSTGRES_PASSWORD=$password" -p "$bind" "$image" >/dev/null
ready=false
for _ in $(seq 60); do
  # The entrypoint first runs a temporary server on the Unix socket only and restarts it after
  # the init scripts, so a socket query can succeed and the next one hit "starting up". Probe
  # over TCP, which only the final server listens on.
  if docker exec -e "PGPASSWORD=$password" "$container" \
      psql -h 127.0.0.1 -U postgres -Atc 'SELECT 1' >/dev/null 2>&1; then
    ready=true; break
  fi
  sleep 1
done
$ready || { echo 'The isolated PostgreSQL did not become ready' >&2; exit 1; }
# Same layout as the deployment: the application account owns its database but is not superuser.
docker exec "$container" psql -h 127.0.0.1 -U postgres -v ON_ERROR_STOP=1 -q \
  -c "CREATE ROLE authserver LOGIN PASSWORD '$password'" -c 'CREATE DATABASE auth OWNER authserver'
docker cp apps/auth-server/db/schema.sql "$container:/tmp/schema.sql"
docker exec -e "PGPASSWORD=$password" "$container" \
  psql -h localhost -U authserver -d auth -v ON_ERROR_STOP=1 -q -f /tmp/schema.sql
# ASVS V16.4.2: la cuenta del servicio solo puede añadir filas de auditoría; la purga de retención
# es el único borrado admitido (docs/security/INVENTARIO_DE_REGISTROS.md).
audit_sql() {
  docker exec -e "PGPASSWORD=$password" "$container" \
    psql -h localhost -U authserver -d auth -v ON_ERROR_STOP=1 -Atq -c "$1"
}
audit_sql "INSERT INTO audit_log (id, action, actor, created_at, target_type) VALUES ('v16-check', 'CHECK', 'SYSTEM', now(), 'CHECK')"
if audit_sql "UPDATE audit_log SET actor = 'x' WHERE id = 'v16-check'" >/dev/null 2>&1; then
  echo 'audit_log admitted an UPDATE' >&2; exit 1
fi
if audit_sql "DELETE FROM audit_log WHERE id = 'v16-check'" >/dev/null 2>&1; then
  echo 'audit_log admitted a DELETE outside retention' >&2; exit 1
fi
audit_sql "BEGIN; SET LOCAL auth.audit_purge = 'on'; DELETE FROM audit_log WHERE id = 'v16-check'; COMMIT;"
[[ "$(audit_sql "SELECT count(*) FROM audit_log WHERE id = 'v16-check'")" == 0 ]] \
  || { echo 'The retention purge could not delete audit rows' >&2; exit 1; }
port="$(docker port "$container" 5432/tcp | grep -m1 -oE ':[0-9]+$' | tr -d :)"
[[ "$port" =~ ^[0-9]+$ ]] || { echo 'Unexpected database port binding' >&2; exit 1; }
# Preserve the coverage and reports from clean verify; this is an additional database run.
./mvnw -f apps/auth-server/pom.xml -B -ntp \
  -Dtest=SecurityFlowTest,AdminApiIntegrationTest,OidcComplianceTest,OidcRobustnessTest,SessionLifecycleTest,PersistentSessionModelTest,ProtocolPolicyTest,RevocationBarrierTest,SessionManagementApiTest,AuthorizationCodeReplayTest,BackchannelLogoutTest,IdentityNotificationTest,EmailVerificationTest,PasswordRecoveryTest,FactorRecoveryTest,PasskeyFlowTest,SharedStateJdbcTest,ClientCredentialsFlowTest,ClientAssertionReplayIntegrationTest,ErasureTrailTest \
  -Djacoco.skip=true "-Dtest.reports.directory=$PWD/apps/auth-server/target/postgresql-reports" \
  "-Daudit.jdbc.url=jdbc:postgresql://$host:$port/auth" -Daudit.jdbc.driver=org.postgresql.Driver \
  -Daudit.jdbc.username=authserver "-Daudit.jdbc.password=$password" -Daudit.jdbc.ddl=validate \
  "$@" test
