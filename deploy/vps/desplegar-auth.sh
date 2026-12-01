#!/usr/bin/env bash
# ÚNICA vía de despliegue de auth-server y su portal en el VPS. Solo toca el proyecto Docker
# `auth-server`: ni la base de datos (`infra-db`) ni Gestión (`gestion`).
#
#   deploy/vps/desplegar-auth.sh               trae main, compila el portal, copia la base `auth`,
#                                              aplica las migraciones nuevas y el esquema, y recrea
#                                              auth-server
#   deploy/vps/desplegar-auth.sh --sin-copia   igual, sin la copia previa de la base
#   deploy/vps/desplegar-auth.sh --sin-traer   usa el árbol tal como está (no hace git fetch/merge)
#   deploy/vps/desplegar-auth.sh volver        vuelve a la imagen Y al portal anteriores
#
# Se puede lanzar en el servidor, desde el PC (scripts/desplegar.sh|.ps1) o desde GitHub (workflow
# «Desplegar»): siempre es este mismo script.
#
# Datos fuera de Git en AUTH_HOME (por defecto ~/auth-server-datos): .env (plantilla .env.ejemplo),
# auth-server-local.yml, postgres-ca.crt, portal/<commit>/ y copias/.
set -euo pipefail

repo="$(cd "$(dirname "$0")/../.." && pwd)"
home="${AUTH_HOME:-$HOME/auth-server-datos}"
rama="${AUTH_RAMA:-main}"
bd="${DB_CONTAINER:-infra-db-postgres-1}"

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

for fichero in .env auth-server-local.yml postgres-ca.crt; do
  [ -f "$home/$fichero" ] || { echo "Falta $home/$fichero (ver docs/OPERATIONS.md)" >&2; exit 1; }
done

# El contenedor corre con otro usuario: estos dos ficheros no son secretos y deben ser legibles.
chmod 644 "$home/auth-server-local.yml" "$home/postgres-ca.crt"

# Un solo despliegue a la vez.
exec 9>"$home/.cerrojo"
flock -n 9 || { echo "Ya hay un despliegue de auth-server en curso." >&2; exit 1; }

export AUTH_REPO="$repo" AUTH_HOME="$home"
# Ajustes propios de este servidor que no van en Git (por ejemplo, un origen más en
# OIDC_ALLOWED_ORIGINS para desarrollar en local): si existe $AUTH_HOME/compose.local.yaml se
# aplica encima del compose del repositorio en todos los despliegues, también en `volver`.
ficheros=(-f "$repo/deploy/vps/compose.yaml")
if [ -f "$home/compose.local.yaml" ]; then
  ficheros+=(-f "$home/compose.local.yaml")
  echo "Se aplica además $home/compose.local.yaml"
fi
compose() { docker compose --project-directory "$home" "${ficheros[@]}" --env-file "$home/.env" "$@"; }
valor() { grep -E "^$1=" "$home/.env" | head -n1 | cut -d= -f2- || true; }
puerto="$(valor AUTH_PUERTO)"; puerto="${puerto:-18083}"
registro="$(valor REGISTRO)"; registro="${registro:-docker.io/library}"
contenedor="auth-server-auth-server-1"

# Falla en rojo si lo que corre no es lo que se acaba de desplegar.
comprobar() {
  echo "Esperando a que auth-server esté sano..."
  # Se recrea siempre: el portal se monta por el enlace `portal/actual` y Docker lo resuelve al crear el
  # contenedor, así que con la misma imagen Java seguiría sirviendo el portal anterior.
  compose up -d --no-build --no-deps --force-recreate --wait auth-server
  curl -fsS "http://127.0.0.1:$puerto/auth-server/.well-known/openid-configuration" >/dev/null
  curl -fsS -o /dev/null "http://127.0.0.1:$puerto/auth-server/portal-admin/"
  proyecto="$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project"}}' "$contenedor")"
  [ "$proyecto" = auth-server ] || { echo "El contenedor no pertenece al proyecto auth-server ($proyecto)." >&2; exit 1; }
  esperado="$(readlink -f "$home/portal/actual")"
  montado="$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/app/static/portal-admin"}}{{.Source}}{{end}}{{end}}' "$contenedor")"
  [ "$(readlink -f "$montado")" = "$esperado" ] || { echo "El contenedor monta $montado, no $esperado." >&2; exit 1; }
  # El index.html servido debe referenciar los mismos bundles que el dist del commit.
  servido="$(curl -fsS "http://127.0.0.1:$puerto/auth-server/portal-admin/" | grep -oE 'main-[A-Za-z0-9]+\.js' | head -n1)"
  [ -n "$servido" ] && [ -f "$esperado/$servido" ] || { echo "El portal servido ($servido) no coincide con $esperado." >&2; exit 1; }
  echo "auth-server responde en el puerto $puerto; portal $(basename "$esperado") ($servido)."
  compose ps auth-server
}

if [ "$accion" = volver ]; then
  docker image inspect auth-server:anterior >/dev/null 2>&1 || { echo "No hay imagen auth-server:anterior" >&2; exit 1; }
  [ -L "$home/portal/anterior" ] || { echo "No hay portal anterior" >&2; exit 1; }
  docker tag auth-server:anterior auth-server:local
  ln -sfn "$(readlink "$home/portal/anterior")" "$home/portal/actual"
  compose up -d --no-build --no-deps --force-recreate --wait auth-server
  comprobar
  echo "Imagen y portal anteriores restaurados. Si la versión nueva cambió la base, restaura antes la copia auth-*.dump."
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

# Compila el portal en un contenedor (el host no tiene Node).
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e CI=true \
  -v "$repo:/repo" -w /repo \
  "$registro/node:26.14.0-bookworm-slim" \
  sh -c 'npm ci --no-audit --no-fund && npm run --workspace @construk/portal-admin build'
dist="$repo/apps/portal-admin/dist/portal-admin/browser"
test -f "$dist/index.html" || { echo "El portal no generó $dist" >&2; exit 1; }

compose config --quiet

if [ -n "$(docker ps -q --filter "name=^$bd$")" ]; then
  if [ "$copia" = 1 ]; then
    umask 077
    mkdir -p "$home/copias"
    destino="$home/copias/auth-$(date -u +%Y%m%dT%H%M%SZ).dump"
    if ! docker exec -u postgres "$bd" pg_dump -U postgres -d auth -Fc >"$destino.parcial"; then
      rm -f "$destino.parcial"
      exit 1
    fi
    mv "$destino.parcial" "$destino"
    echo "Copia creada: $destino"
    ls -1t "$home/copias"/auth-*.dump | tail -n +31 | xargs -r rm --
  fi
  psql_auth() {
    PGPASSWORD="$(valor AUTH_DB_CLAVE)" \
      docker exec -i -e PGPASSWORD -e PGSSLMODE=require -e PGOPTIONS="-c client_min_messages=warning" "$bd" \
      psql -h 127.0.0.1 -U authserver -d auth -q -t -A -v ON_ERROR_STOP=1 "$@"
  }
  # Migraciones db/20*.sql: cada una se aplica una sola vez y se anota en oidc_migracion_aplicada.
  # La primera vez la tabla no existe: se anotan todas las actuales como ya aplicadas (la base
  # desplegada ya las tiene, y una instalación nueva nace de schema.sql). Van ANTES del esquema
  # porque `CREATE TABLE IF NOT EXISTS` no añade columnas a tablas que ya existen.
  migraciones="$repo/apps/auth-server/db"
  if [ "$(psql_auth -c "SELECT to_regclass('oidc_migracion_aplicada') IS NOT NULL")" != t ]; then
    psql_auth -c "CREATE TABLE oidc_migracion_aplicada (nombre varchar(200) PRIMARY KEY, aplicada_en timestamptz NOT NULL DEFAULT now())"
    for fichero in "$migraciones"/20*.sql; do
      psql_auth -c "INSERT INTO oidc_migracion_aplicada (nombre) VALUES ('$(basename "$fichero")')"
    done
    echo "Migraciones anteriores anotadas como aplicadas"
  fi
  for fichero in "$migraciones"/20*.sql; do
    nombre="$(basename "$fichero")"
    if [ "$(psql_auth -c "SELECT count(*) FROM oidc_migracion_aplicada WHERE nombre='$nombre'")" = 0 ]; then
      echo "Aplicando migración $nombre"
      { echo "BEGIN;"; cat "$fichero"; echo "INSERT INTO oidc_migracion_aplicada (nombre) VALUES ('$nombre');"; echo "COMMIT;"; } | psql_auth
    fi
  done
  echo "Aplicando el esquema repetible de auth-server"
  psql_auth <"$migraciones/schema.sql"
else
  echo "No corre $bd: arranca antes la base con deploy/vps/desplegar-db.sh" >&2
  exit 1
fi

# Portal por commit: portal/<commit>/, con `actual` y `anterior` como enlaces para poder volver.
mkdir -p "$home/portal"
if [ ! -d "$home/portal/$revision" ]; then
  cp -a "$dist" "$home/portal/$revision.nuevo"
  mv "$home/portal/$revision.nuevo" "$home/portal/$revision"
fi
if [ -L "$home/portal/actual" ] && [ "$(readlink "$home/portal/actual")" != "$home/portal/$revision" ]; then
  ln -sfn "$(readlink "$home/portal/actual")" "$home/portal/anterior"
fi
ln -sfn "$home/portal/$revision" "$home/portal/actual"
ls -1dt "$home/portal"/*/ 2>/dev/null | tail -n +6 | xargs -r rm -rf --

# `:anterior` solo cambia si la imagen nueva es distinta de la actual. Se fija `:previa` antes del
# build porque Docker (containerd) borra la imagen antigua al mover `:local` y el id ya no existiría.
antes="$(docker image inspect -f '{{.Id}}' auth-server:local 2>/dev/null || true)"
[ -z "$antes" ] || docker tag auth-server:local auth-server:previa
compose build auth-server
despues="$(docker image inspect -f '{{.Id}}' auth-server:local)"
if [ -n "$antes" ] && [ "$antes" != "$despues" ]; then
  docker tag auth-server:previa auth-server:anterior
fi
docker rmi auth-server:previa >/dev/null 2>&1 || true
comprobar
echo "Listo: auth-server y portal en $revision. Para volver atrás: deploy/vps/desplegar-auth.sh volver"
