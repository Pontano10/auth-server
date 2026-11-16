#!/usr/bin/env bash
# Copias de seguridad de los proyectos del VPS (infra-db, auth-server, gestion, residencia). Lo llama el
# trabajo nocturno de copias del servidor (~/infraestructura-ia, 03:15 Europe/Madrid, poco uso).
#
#   deploy/vps/respaldar.sh db          volcado verificado de las bases `auth`, `consgest` y `residencia` en ~/infra-db/copias
#   deploy/vps/respaldar.sh manifiesto  imprime, uno por línea, los ficheros que la copia externa debe subir
#   deploy/vps/respaldar.sh estado      sale con error si el último volcado correcto tiene más de 26 h
#
# `db` conserva RETENCION volcados por base (14 por defecto) y escribe copias/ULTIMA_OK solo si todos
# los volcados se verificaron con pg_restore --list. El manifiesto incluye lo que no está en Git:
# datos de la base, secretos (.env), certificados y configuración local de cada proyecto.
set -euo pipefail

db_home="${DB_HOME:-$HOME/infra-db}"
auth_home="${AUTH_HOME:-$HOME/auth-server-datos}"
gestion="${GESTION_DIR:-$HOME/consbonela-gestion}"
residencia="${RESIDENCIA_DIR:-$HOME/residencia-gestion}"
bd="${DB_CONTAINER:-infra-db-postgres-1}"
retencion="${RETENCION:-14}"
maximo_horas="${MAXIMO_HORAS:-26}"

volcar() {
  [ -n "$(docker ps -q --filter "name=^$bd$")" ] || { echo "No corre $bd: no se puede copiar la base." >&2; exit 1; }
  umask 077
  mkdir -p "$db_home/copias"
  exec 9>"$db_home/copias/.cerrojo"
  flock -n 9 || { echo "Ya hay una copia en curso." >&2; exit 1; }
  rm -f "$db_home/copias/ULTIMA_OK"
  marca="$(date -u +%Y%m%dT%H%M%SZ)"
  for base in auth consgest residencia; do
    destino="$db_home/copias/$base-$marca.dump"
    if ! docker exec -u postgres "$bd" pg_dump -U postgres -d "$base" -Fc >"$destino.parcial"; then
      rm -f "$destino.parcial"; echo "Falló el volcado de $base." >&2; exit 1
    fi
    # Un volcado que pg_restore no sabe listar no sirve: se descarta y se falla.
    if ! docker exec -i "$bd" pg_restore --list <"$destino.parcial" >/dev/null; then
      rm -f "$destino.parcial"; echo "El volcado de $base no se puede leer." >&2; exit 1
    fi
    mv "$destino.parcial" "$destino"
    echo "Copia verificada: $destino"
    ls -1t "$db_home/copias/$base"-2*.dump | tail -n +$((retencion + 1)) | xargs -r rm --
  done
  date -u +%Y-%m-%dT%H:%M:%SZ >"$db_home/copias/ULTIMA_OK"
  # ConsGest (UID 10002) solo necesita leer esta fecha; los volcados siguen privados.
  chmod 0644 "$db_home/copias/ULTIMA_OK"
}

# Con pipefail, una base sin volcados todavía (p. ej. recién añadida) no debe abortar el manifiesto.
ultimos() { ls -1t "$db_home/copias/$1"-2*.dump 2>/dev/null | head -n1 || true; }

manifiesto() {
  # Base de datos: último volcado de cada base, secretos y certificados (ca.key y server.ext permiten reemitir server.crt).
  for base in auth consgest residencia; do ultimos "$base"; done
  for f in .env crear-bases.sh tls/ca.crt tls/ca.key tls/server.ext tls/pg_hba.conf tls/server.crt tls/server.key; do
    [ -e "$db_home/$f" ] && echo "$db_home/$f"
  done
  # auth-server: secretos y configuración local; el portal se recompila desde Git.
  for f in .env auth-server-local.yml compose.local.yaml postgres-ca.crt; do
    [ -e "$auth_home/$f" ] && echo "$auth_home/$f"
  done
  # Gestión: secretos y compose; el código está en Git.
  for f in .env compose.yaml; do
    [ -e "$gestion/despliegue/$f" ] && echo "$gestion/despliegue/$f"
  done
  # Residencia: secretos y compose; el código está en Git.
  for f in .env compose.yaml; do
    [ -e "$residencia/despliegue/$f" ] && echo "$residencia/despliegue/$f"
  done
  return 0
}

estado() {
  [ -f "$db_home/copias/ULTIMA_OK" ] || { echo "No hay ninguna copia verificada." >&2; exit 1; }
  edad=$(( $(date -u +%s) - $(date -u -d "$(cat "$db_home/copias/ULTIMA_OK")" +%s) ))
  [ "$edad" -le $((maximo_horas * 3600)) ] || { echo "La última copia verificada tiene $((edad / 3600)) h." >&2; exit 1; }
  echo "Última copia verificada hace $((edad / 3600)) h."
}

case "${1:-}" in
  db) volcar ;;
  manifiesto) manifiesto ;;
  estado) estado ;;
  *) echo "Uso: $0 db|manifiesto|estado" >&2; exit 2 ;;
esac
