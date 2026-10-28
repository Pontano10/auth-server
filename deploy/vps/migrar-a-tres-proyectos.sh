#!/usr/bin/env bash
# UNA SOLA VEZ: separa el proyecto antiguo `consbonela-gestion` (postgres + auth-server + aplicación)
# en tres: `infra-db`, `auth-server` y `gestion`. Los datos de Postgres no se mueven: se reutiliza
# el volumen consbonela-gestion_datos. Después de ejecutarlo con éxito este script se borra del repo.
#
#   deploy/vps/migrar-a-tres-proyectos.sh preparar   copia y crea ficheros; no para nada
#   deploy/vps/migrar-a-tres-proyectos.sh migrar     para el proyecto antiguo y arranca los nuevos
#
# Antes de `migrar`, el repositorio de Gestión (GESTION_DIR) debe tener ya su compose nuevo
# (solo `aplicacion`, proyecto `gestion`, red externa red-db); guarda antes el compose antiguo
# (cp compose.yaml compose.antiguo.yaml) y pásalo con VIEJO_COMPOSE=ruta. Vuelta atrás: docs/OPERATIONS.md.
set -euo pipefail

repo="$(cd "$(dirname "$0")/../.." && pwd)"
gestion="${GESTION_DIR:-$HOME/consbonela-gestion}"
viejo="$gestion/despliegue"
db="${DB_HOME:-$HOME/infra-db}"
auth="${AUTH_HOME:-$HOME/auth-server-datos}"
accion="${1:-}"

[ -f "$viejo/.env" ] || { echo "Falta $viejo/.env" >&2; exit 1; }
antiguo="${VIEJO_COMPOSE:-$viejo/compose.yaml}"
viejo_compose() { docker compose --project-name consbonela-gestion -f "$antiguo" --env-file "$viejo/.env" "$@"; }
valor() { grep -E "^$1=" "$viejo/.env" | head -n1 | cut -d= -f2- || true; }

preparar() {
  [ ! -e "$db/.env" ] && [ ! -e "$auth/.env" ] || { echo "Ya existen $db/.env o $auth/.env; nada que preparar." >&2; return 0; }
  umask 077
  mkdir -p "$db/tls" "$db/copias" "$auth/portal" "$auth/copias"
  echo "Copia de las bases antes de tocar nada"
  for base in auth consgest; do
    destino="$db/copias/$base-previa-$(date -u +%Y%m%dT%H%M%SZ).dump"
    viejo_compose exec -T --user postgres postgres pg_dump -U postgres -d "$base" -Fc >"$destino"
    echo "  $destino"
  done
  cp "$viejo/postgres/crear-bases.sh" "$db/crear-bases.sh"
  cp "$viejo/postgres-tls/server.crt" "$viejo/postgres-tls/server.key" "$viejo/postgres-tls/pg_hba.conf" "$viejo/postgres-tls/ca.crt" "$db/tls/"
  # La clave de la CA no la usa Postgres, pero sin ella no se pueden emitir certificados nuevos: va en la copia.
  for f in ca.key server.ext; do [ -f "$viejo/postgres-tls/$f" ] && cp "$viejo/postgres-tls/$f" "$db/tls/$f"; done
  for k in POSTGRES_CLAVE CONSGEST_DB_CLAVE AUTH_DB_CLAVE CONSGEST_REGISTRO; do
    v="$(valor "$k")"; [ -n "$v" ] || continue
    [ "$k" = CONSGEST_REGISTRO ] && k=REGISTRO
    echo "$k=$v"
  done >"$db/.env"
  for k in AUTH_NOMBRE CONSGEST_NOMBRE AUTH_PUERTO AUTH_DB_CLAVE AUTH_KEY_ENCRYPTION_KEY AUTH_AUDIT_PEPPER AUTH_BFF_SECRETO \
           SMTP_HOST SMTP_PORT SMTP_USERNAME SMTP_PASSWORD SMTP_FROM CONSGEST_REGISTRO; do
    v="$(valor "$k")"; [ -n "$v" ] || continue
    [ "$k" = CONSGEST_REGISTRO ] && k=REGISTRO
    echo "$k=$v"
  done >"$auth/.env"
  cp "$viejo/auth-server-local.yml" "$auth/auth-server-local.yml"
  cp "$viejo/postgres-tls/ca.crt" "$auth/postgres-ca.crt"
  chmod 600 "$db/.env" "$auth/.env"
  echo "Preparado: $db y $auth (con copias previas en $db/copias)."
}

migrar() {
  [ -f "$db/.env" ] && [ -f "$auth/.env" ] || { echo "Ejecuta antes: $0 preparar" >&2; exit 1; }
  grep -q '^name: consbonela-gestion' "$antiguo" || { echo "$antiguo no es el compose antiguo (VIEJO_COMPOSE=ruta)." >&2; exit 1; }
  echo "Parando el proyecto antiguo (sin borrar volúmenes)"
  viejo_compose stop
  echo "Arrancando infra-db"
  "$repo/deploy/vps/desplegar-db.sh" --sin-copia
  echo "Bases presentes:"
  docker exec -u postgres infra-db-postgres-1 psql -U postgres -Atc "select datname from pg_database where datname in ('auth','consgest')"
  echo "Desplegando auth-server (proyecto propio)"
  "$repo/deploy/vps/desplegar-auth.sh" --sin-traer --sin-copia
  echo "Retirando los contenedores antiguos (el volumen de datos se conserva)"
  viejo_compose down --remove-orphans
  echo "Listo. Falta arrancar Gestión con su compose nuevo (proyecto gestion)."
}

case "$accion" in
  preparar) preparar ;;
  migrar) migrar ;;
  *) echo "Uso: $0 preparar|migrar" >&2; exit 2 ;;
esac
