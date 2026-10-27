#!/usr/bin/env bash
# Despliega auth-server y su portal desde este monorepo en el VPS de pruebas, sin tocar
# ConsBonela Gestión ni la base de Gestión.
#
#   deploy/vps/desplegar-auth.sh               trae main, compila el portal, copia la base `auth`,
#                                              aplica el esquema y recrea solo auth-server
#   deploy/vps/desplegar-auth.sh --sin-copia   igual, sin la copia previa de la base
#   deploy/vps/desplegar-auth.sh --sin-traer   usa el árbol tal como está (no hace git fetch/merge)
#   deploy/vps/desplegar-auth.sh volver        vuelve a la imagen anterior de auth-server
#
# El compose y el .env del despliegue viven en el repositorio de Gestión (GESTION_DIR, por
# defecto ~/consbonela-gestion); la imagen se construye con deploy/vps/auth-server.Dockerfile.
# Este script solo los lee y usa
# `--no-deps auth-server`, de modo que ni `aplicacion` ni `postgres` se recrean.
set -euo pipefail

repo="$(cd "$(dirname "$0")/../.." && pwd)"
gestion="${GESTION_DIR:-$HOME/consbonela-gestion}"
entorno="$gestion/despliegue/.env"
rama="${AUTH_RAMA:-main}"

copia=1
traer=1
accion=desplegar
for argumento in "$@"; do
  case "$argumento" in
    --sin-copia) copia=0 ;;
    --sin-traer) traer=0 ;;
    volver) accion=volver ;;
    *) echo "Argumento desconocido: $argumento" >&2; exit 2 ;;
  esac
done

[ -f "$gestion/despliegue/compose.yaml" ] || { echo "No se encuentra $gestion/despliegue/compose.yaml" >&2; exit 1; }
[ -f "$entorno" ] || { echo "Falta $entorno" >&2; exit 1; }

# El compose usa ${PWD} para localizar el Dockerfile: hay que ejecutarlo desde el repositorio de Gestión.
cd "$gestion"
compose() { docker compose -f despliegue/compose.yaml -f "$repo/deploy/vps/compose.auth.yaml" --env-file despliegue/.env "$@"; }

# El portal que sirve el contenedor sale de este monorepo, nunca del clon antiguo ~/portal-admin.
# El Dockerfile de auth-server sale de este monorepo (el de Gestión no conoce los módulos nuevos).
export AUTH_DOCKERFILE="$repo/deploy/vps/auth-server.Dockerfile"
export PORTAL_ADMIN_DIST="$repo/apps/portal-admin/dist/portal-admin/browser"

valor() { grep -E "^$1=" "$entorno" | head -n1 | cut -d= -f2-; }
puerto="$(valor AUTH_PUERTO)"; puerto="${puerto:-18083}"
registro="$(valor CONSGEST_REGISTRO)"; registro="${registro:-docker.io/library}"
fuentes="$(cd despliegue && cd "$(valor AUTH_SERVER_FUENTES)" && pwd)"
[ "$fuentes" = "$repo" ] || {
  echo "AUTH_SERVER_FUENTES apunta a $fuentes, no a este monorepo ($repo)." >&2
  echo "Corrige despliegue/.env o ejecuta el script desde el clon que usa el compose." >&2
  exit 1
}

comprobar() {
  echo "Esperando a que auth-server esté sano..."
  compose up -d --no-deps --wait auth-server
  curl -fsS "http://127.0.0.1:$puerto/auth-server/.well-known/openid-configuration" >/dev/null
  curl -fsS -o /dev/null "http://127.0.0.1:$puerto/auth-server/portal-admin/"
  echo "auth-server responde (OIDC discovery y portal) en el puerto local $puerto."
  compose ps auth-server
}

if [ "$accion" = volver ]; then
  docker image inspect auth-server:anterior >/dev/null 2>&1 || { echo "No hay imagen auth-server:anterior" >&2; exit 1; }
  docker tag auth-server:anterior auth-server:local
  compose up -d --no-build --no-deps --wait auth-server
  echo "Imagen anterior restaurada. Si la versión nueva cambió la base, restaura antes la copia auth-*.dump."
  echo "El portal estático no se revierte: reconstrúyelo desde el commit anterior."
  exit 0
fi

if [ "$traer" = 1 ]; then
  [ -z "$(git -C "$repo" status --porcelain --untracked-files=no)" ] || {
    echo "El árbol de $repo tiene cambios sin confirmar; no se puede avanzar a $rama." >&2
    exit 1
  }
  git -C "$repo" fetch origin "$rama"
  git -C "$repo" checkout -q "$rama"
  git -C "$repo" merge --ff-only "origin/$rama"
fi
revision="$(git -C "$repo" rev-parse --short HEAD)"
echo "Desplegando auth-server y portal en $revision"

# Compila el portal en un contenedor (el host no tiene Node). La carpeta de salida debe existir
# antes de arrancar el contenedor, o Docker crearía una vacía en su lugar.
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e CI=true \
  -v "$repo:/repo" -w /repo \
  "$registro/node:24.21.0-bookworm-slim" \
  sh -c 'npm ci --no-audit --no-fund && npm run --workspace @construk/portal-admin build'
test -f "$PORTAL_ADMIN_DIST/index.html" || { echo "El portal no generó $PORTAL_ADMIN_DIST" >&2; exit 1; }

compose config --quiet

if [ -n "$(compose ps -q postgres 2>/dev/null)" ]; then
  if [ "$copia" = 1 ]; then
    umask 077
    mkdir -p despliegue/copias && chmod 700 despliegue/copias
    destino="despliegue/copias/auth-$(date -u +%Y%m%dT%H%M%SZ).dump"
    if ! compose exec -T --user postgres postgres pg_dump -U postgres -d auth -Fc >"$destino.parcial"; then
      rm -f "$destino.parcial"
      exit 1
    fi
    mv "$destino.parcial" "$destino"
    echo "Copia creada: $destino"
    ls -1t despliegue/copias/auth-*.dump | tail -n +31 | xargs -r rm --
  fi
  echo "Aplicando el esquema repetible de auth-server"
  compose exec -T postgres sh -c \
    'PGPASSWORD="$AUTH_DB_CLAVE" PGSSLMODE=require PGOPTIONS="-c client_min_messages=warning" psql -h 127.0.0.1 -U authserver -d auth -q -v ON_ERROR_STOP=1' \
    <"$repo/apps/auth-server/db/schema.sql"
fi

if docker image inspect auth-server:local >/dev/null 2>&1; then
  docker tag auth-server:local auth-server:anterior
fi
compose build auth-server
comprobar
echo "Listo: auth-server y portal en $revision. Para volver atrás: deploy/vps/desplegar-auth.sh volver"
