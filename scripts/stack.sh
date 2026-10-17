#!/usr/bin/env bash
# Starts or stops the e2e stack.
#
#   scripts/stack.sh up     pull images, load schema + seed, build the demo API, start, wait
#   scripts/stack.sh down   remove containers, network and the generated .work/ directory
#   scripts/stack.sh logs   print the logs of every service
#
# Components default to versions.yml; override with AUTH_SERVER_TAG, PORTAL_ADMIN_TAG and
# AUTH_RS_LIB_VERSION. E2E_HOST is where the published port is reachable (default
# localhost; "docker" on the self-hosted runners, whose Docker daemon is a sidecar).
set -euo pipefail
cd "$(dirname "$0")/.."

AUTH_SERVER_TAG=${AUTH_SERVER_TAG:-$(scripts/versions.sh auth-server)}
PORTAL_ADMIN_TAG=${PORTAL_ADMIN_TAG:-$(scripts/versions.sh portal-admin)}
AUTH_RS_LIB_VERSION=${AUTH_RS_LIB_VERSION:-$(scripts/versions.sh auth-rs-lib)}
E2E_HOST=${E2E_HOST:-localhost}
export AUTH_SERVER_TAG PORTAL_ADMIN_TAG

compose() { docker compose --project-directory . -f compose.yml "$@"; }

case "${1:-}" in
  up)
    echo "auth-server  $AUTH_SERVER_TAG"
    echo "portal-admin $PORTAL_ADMIN_TAG"
    echo "auth-rs-lib  $AUTH_RS_LIB_VERSION"
    rm -rf .work
    mkdir -p .work/initdb
    if [ "${E2E_SKIP_PULL:-}" != 1 ]; then
      docker pull --quiet "ghcr.io/construk/auth-server:$AUTH_SERVER_TAG"
      docker pull --quiet "ghcr.io/construk/portal-admin:$PORTAL_ADMIN_TAG"
    fi
    # The schema comes from the image under test, so both always match.
    schema=$(docker create "ghcr.io/construk/auth-server:$AUTH_SERVER_TAG")
    docker cp "$schema:/app/db/schema.sql" .work/initdb/01-schema.sql
    docker rm "$schema" > /dev/null
    node scripts/seed.mjs .work
    (cd resource-server && ./mvnw --batch-mode --no-transfer-progress --quiet --update-snapshots \
      "-Dauth-rs-lib.version=$AUTH_RS_LIB_VERSION" -DskipTests clean package)
    compose up --detach --build --wait --wait-timeout 240 db auth-server portal-admin gateway
    compose up --detach --build resource-server
    for _ in $(seq 1 90); do
      if curl --silent --fail --output /dev/null "http://$E2E_HOST:8080/api/health"; then
        echo "Stack ready at http://$E2E_HOST:8080"
        exit 0
      fi
      sleep 2
    done
    echo "The demo API did not become ready."
    compose logs --no-color resource-server auth-server | tail -100
    exit 1
    ;;
  down)
    compose down --volumes --remove-orphans || true
    rm -rf .work
    ;;
  logs)
    compose logs --no-color --timestamps
    ;;
  *)
    echo "Usage: $0 up|down|logs" >&2
    exit 2
    ;;
esac
