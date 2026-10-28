#!/usr/bin/env bash
# Arranca o actualiza el PostgreSQL compartido (proyecto `infra-db`). Casi nunca hace falta.
#
#   deploy/vps/desplegar-db.sh            copia las dos bases y aplica el compose (recrea postgres si cambió)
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
compose config --quiet

if [ "$copia" = 1 ] && [ -n "$(compose ps -q postgres 2>/dev/null)" ]; then
  umask 077
  mkdir -p "$home/copias"
  for base in auth consgest; do
    destino="$home/copias/$base-$(date -u +%Y%m%dT%H%M%SZ).dump"
    compose exec -T --user postgres postgres pg_dump -U postgres -d "$base" -Fc >"$destino.parcial"
    mv "$destino.parcial" "$destino"
    echo "Copia creada: $destino"
    ls -1t "$home/copias/$base"-*.dump | tail -n +31 | xargs -r rm --
  done
fi

compose up -d --wait postgres
compose ps postgres
