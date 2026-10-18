#!/usr/bin/env bash
# Linux equivalent of verify_mariadb.ps1: runs the database-sensitive suites against an
# isolated, randomly named MariaDB container and removes exactly that container afterwards.
set -euo pipefail
cd "$(dirname "$0")/.."
container="auth-audit-$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
password="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
# MariaDB 11.8 image used in the 2026-10-07 audit; update deliberately after testing.
image='mariadb@sha256:6422478cb8e159f080fb1d8ccf65101e26fe51385787fde7d16c3b165a331f15'
# Published ports live on the Docker daemon: loopback locally, the sidecar daemon named by a
# tcp:// DOCKER_HOST on the self-hosted runners (only reachable there on its own address).
host=127.0.0.1
bind=127.0.0.1::3306
if [[ "${DOCKER_HOST:-}" =~ ^tcp://([^:/]+) ]]; then host="${BASH_REMATCH[1]}"; bind=3306; fi
trap 'docker rm -f "$container" >/dev/null 2>&1 || true' EXIT
docker run -d --name "$container" -e "MARIADB_ROOT_PASSWORD=$password" -e MARIADB_DATABASE=auth \
  -p "$bind" "$image" >/dev/null
ready=false
for _ in $(seq 60); do
  # mysqladmin ping can return 0 on "Access denied" during initialization; execute a real query.
  if docker exec "$container" mariadb -uroot "-p$password" --batch -e 'SELECT 1' >/dev/null 2>&1; then
    ready=true; break
  fi
  sleep 1
done
$ready || { echo 'The isolated MariaDB did not become ready' >&2; exit 1; }
docker cp db/schema.sql "$container:/tmp/schema.sql"
docker exec "$container" sh -c "mariadb -uroot -p$password auth < /tmp/schema.sql"
port="$(docker port "$container" 3306/tcp | grep -m1 -oE ':[0-9]+$' | tr -d :)"
[[ "$port" =~ ^[0-9]+$ ]] || { echo 'Unexpected database port binding' >&2; exit 1; }
# Preserve the coverage and reports from clean verify; this is an additional database run.
./mvnw -B -ntp \
  -Dtest=SecurityFlowTest,AdminApiIntegrationTest,OidcComplianceTest,OidcRobustnessTest,SessionLifecycleTest,PersistentSessionModelTest,ProtocolPolicyTest,RevocationBarrierTest,SessionManagementApiTest,AuthorizationCodeReplayTest,BackchannelLogoutTest,IdentityNotificationTest,EmailVerificationTest,PasswordRecoveryTest,FactorRecoveryTest,PasskeyFlowTest \
  -Djacoco.skip=true -Dtest.reports.directory=target/mariadb-reports \
  "-Daudit.jdbc.url=jdbc:mariadb://$host:$port/auth" -Daudit.jdbc.driver=org.mariadb.jdbc.Driver \
  -Daudit.jdbc.username=root "-Daudit.jdbc.password=$password" -Daudit.jdbc.ddl=validate \
  "$@" test
