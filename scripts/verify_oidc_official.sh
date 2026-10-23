#!/usr/bin/env bash
# Linux equivalent of verify_oidc_official.ps1: the pinned official OpenID conformance suite
# (prepared under .tmp/oidc-conformance-suite, see docs/OIDC_CONFORMANCE.md) with both token
# formats, against an isolated MongoDB.
set -euo pipefail
cd "$(dirname "$0")/.."
. scripts/lib.sh
source_dir="$PWD/.tmp/oidc-conformance-suite"
container="auth-oidc-official-$(random_hex 16)"
image='mongo@sha256:b415b12f638e2685d06c58ab7fb5943577c50fadec6d9340ef67d21aeac72070'
[ -d "$source_dir" ] || { echo 'Prepare the pinned official suite checkout as described in docs/OIDC_CONFORMANCE.md.' >&2; exit 1; }
mkdir -p "$AUTH_SERVER_TARGET/e2e"
aggregate="$AUTH_SERVER_TARGET/e2e/oidc-official.json"
rm -f "$aggregate"
python3 scripts/prepare_oidc_conformance.py check --source-directory "$source_dir"
if [ -n "$(git -C "$source_dir" status --porcelain --untracked-files=no)" ]; then
  echo 'The pinned official suite checkout must have unmodified tracked files.' >&2; exit 1
fi
# Upstream's documented build-only command; product gates stay enabled.
# The suite targets JDK 21; OIDC_SUITE_JAVA_HOME selects that JDK when the default is newer.
JAVA_HOME="${OIDC_SUITE_JAVA_HOME:-${JAVA_HOME:-}}" ./mvnw -B -ntp -f "$source_dir/pom.xml" -Dmaven.test.skip=true -Dpmd.skip=true -Dcheckstyle.skip=true package
e2e_prepare oidc-lab-classpath.txt
trap 'docker rm -f "$container" >/dev/null 2>&1 || true' EXIT
host=$(docker_host); bind=127.0.0.1::27017; [ "$host" = 127.0.0.1 ] || bind=27017
docker run -d --name "$container" -p "$bind" "$image" >/dev/null
OIDC_OFFICIAL_MONGO_PORT=$(docker port "$container" 27017/tcp | head -1 | sed 's/.*://')
OIDC_OFFICIAL_MONGO_HOST=$host
export OIDC_OFFICIAL_MONGO_PORT OIDC_OFFICIAL_MONGO_HOST
reports=()
for format in OPAQUE JWT; do
  dir="$PWD/.tmp/oidc-official-${format,,}-$(random_hex 4)"
  python3 scripts/prepare_oidc_conformance.py prepare --output-directory "$dir" \
    --suite-base-url "https://localhost:$(free_port)" --access-token-format "$format"
  node "$AUTH_SERVER_E2E/conformance/run.mjs" "$dir"
  reports+=("$dir/official-results.json")
done
python3 scripts/collect_oidc_official.py "${reports[@]}" --output "$aggregate"
