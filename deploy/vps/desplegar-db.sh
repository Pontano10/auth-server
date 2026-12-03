#!/usr/bin/env bash
# Arranca o actualiza el PostgreSQL compartido (proyecto `infra-db`). Casi nunca hace falta.
#
#   deploy/vps/desplegar-db.sh            copia las bases que existan y aplica el compose (recrea postgres si cambió)
#   deploy/vps/desplegar-db.sh --sin-copia
#
# Datos y secretos en DB_HOME (por defecto ~/infra-db): .env, crear-bases.sh y tls/ (server.crt, server.key,
# pg_hba.conf, ca.crt). Los datos viven en el volumen consbonela-gestion_datos.
set -euo pipefail

repo="$(cd "$(dirname "$0")/../.." && pwd)"
home="${DB_HOME:-$HOME/infra-db}"
copia=1
[ "${1:-}" = "--sin-copia" ] && copia=0

[ -f "$home/.env" ] || { echo "Falta $home/.env (plantilla: deploy/vps/db/.env.ejemplo)" >&2; exit 1; }
exec 9>"$home/.cerrojo"
flock -n 9 || { echo "Otro despliegue de la base está en curso." >&2; exit 1; }

compose() { docker compose --project-directory "$home" -f "$repo/deploy/vps/db/compose.yaml" --env-file "$home/.env" "$@"; }
# Una red por aplicación con subred fija: pg_hba.conf solo deja entrar a cada usuario desde la suya.
crear_red() {
  docker network inspect "$1" >/dev/null 2>&1 ||
    docker network create --driver bridge --subnet "$2.0/24" --gateway "$2.1" --label construk.uso=bd "$1" >/dev/null
}
crear_red red-db-auth 172.31.1
crear_red red-db-gestion 172.31.2
crear_red red-db-residencia 172.31.3
crear_red red-db-stargold 172.31.4
crear_red red-db-aforia 172.31.5
crear_red red-db-custodia 172.31.6
crear_red red-db-admin 172.31.9

compose config --quiet

# Postgres corre como el usuario 999: los ficheros no secretos deben ser legibles y la clave del
# servidor debe pertenecer a root:999 con modo 640 (si no, Postgres no arranca).
chmod 755 "$home" "$home/tls"
chmod 644 "$home/crear-bases.sh" "$home/tls/server.crt" "$home/tls/pg_hba.conf" "$home/tls/ca.crt"
imagen="$(compose config --images | grep postgres | head -n1)"
docker run --rm -u 0 -v "$home/tls:/tls" --entrypoint sh "$imagen" \
  -c 'chown 0:999 /tls/server.key && chmod 640 /tls/server.key'

if [ "$copia" = 1 ] && [ -n "$(compose ps -q postgres 2>/dev/null)" ]; then
  umask 077
  mkdir -p "$home/copias"
  for base in auth consgest residencia marketplace aforia custodia; do
    compose exec -T --user postgres postgres psql -Atc "select 1 from pg_database where datname='$base'" | grep -q 1 || continue
    destino="$home/copias/$base-$(date -u +%Y%m%dT%H%M%SZ).dump"
    compose exec -T --user postgres postgres pg_dump -U postgres -d "$base" -Fc >"$destino.parcial"
    mv "$destino.parcial" "$destino"
    echo "Copia creada: $destino"
    ls -1t "$home/copias/$base"-*.dump | tail -n +31 | xargs -r rm --
  done
fi

compose up -d --wait postgres puente
compose ps
