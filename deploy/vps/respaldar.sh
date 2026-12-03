#!/usr/bin/env bash
# Copias de seguridad de los proyectos del VPS (infra-db, auth-server, gestion, residencia, aforia, custodia). Lo llama el
# trabajo nocturno de copias del servidor (~/infraestructura-ia, 03:15 Europe/Madrid, poco uso).
#
#   deploy/vps/respaldar.sh db          volcado verificado de las bases `auth`, `consgest`, `residencia` y, si existe,
#                                       `aforia` y `custodia` en ~/infra-db/copias; con custodia desplegada, además
#                                       su copia de SeaweedFS (~/custodia/despliegue/vps/respaldar.sh s3)
#   deploy/vps/respaldar.sh manifiesto  imprime, uno por línea, los ficheros que la copia externa debe subir
#   deploy/vps/respaldar.sh estado      sale con error si el último volcado correcto tiene más de 26 h
#   deploy/vps/respaldar.sh verificar-ficheros <carpeta> [inventario]
#                                       comprueba con SHA-256 una copia restaurada de los ficheros de Residencia
#
# `db` conserva RETENCION volcados por base (14 por defecto) y escribe copias/ULTIMA_OK solo si todos
# los volcados se verificaron con pg_restore --list. El manifiesto incluye lo que no está en Git:
# datos de la base, secretos (.env), certificados y configuración local de cada proyecto.
#
# Ficheros de Residencia (escaneados del expediente: datos personales y de salud). Si existe
# ~/residencia-gestion/despliegue/ficheros, `db` escribe en copias/ su inventario SHA-256
# (ficheros-residencia.sha256) y un resumen con cuántos ficheros hay y cuánto ocupan
# (ficheros-residencia.resumen), y el manifiesto lista cada fichero (no la carpeta: la copia externa
# solo admite ficheros regulares no vacíos) más esos dos: la copia externa (Restic, cifrada e
# incremental) los sube con la misma retención que el resto. Los ficheros vacíos no se copian. Como
# esos ficheros solo se añaden, cada noche solo viaja lo nuevo. Si la carpeta existe pero no se puede
# leer entera, `db` falla en rojo (después de dejar bien los volcados).
set -euo pipefail

db_home="${DB_HOME:-$HOME/infra-db}"
auth_home="${AUTH_HOME:-$HOME/auth-server-datos}"
gestion="${GESTION_DIR:-$HOME/consbonela-gestion}"
residencia="${RESIDENCIA_DIR:-$HOME/residencia-gestion}"
aforia="${AFORIA_DIR:-$HOME/aforia/despliegue/pruebas-vps}"
custodia="${CUSTODIA_DIR:-$HOME/custodia/despliegue/vps}"
custodia_datos="${CUSTODIA_DATOS:-$HOME/custodia-datos}"
# Bases que deben existir siempre, y las que se copian solo si están creadas en este servidor.
obligatorias="auth consgest residencia"
opcionales="${BASES_OPCIONALES:-aforia custodia}"
ficheros="${RESIDENCIA_FICHEROS_DIR:-$residencia/despliegue/ficheros}"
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
  local presentes base
  presentes="$(docker exec -u postgres "$bd" psql -Atc "select datname from pg_database")"
  local bases="$obligatorias"
  for base in $opcionales; do
    grep -qx "$base" <<<"$presentes" && bases="$bases $base"
  done
  for base in $bases; do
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
  # custodia: un .tar con los objetos de su SeaweedFS (inmutables por SHA-256). Si falla, no hay ULTIMA_OK.
  if [ -x "$custodia/respaldar.sh" ] && [ -f "$custodia/.env" ]; then
    "$custodia/respaldar.sh" s3 || { echo "Falló la copia de SeaweedFS de custodia." >&2; exit 1; }
  fi
  date -u +%Y-%m-%dT%H:%M:%SZ >"$db_home/copias/ULTIMA_OK"
  # ConsGest (UID 10002) solo necesita leer esta fecha; los volcados siguen privados.
  chmod 0644 "$db_home/copias/ULTIMA_OK"
  inventariar
}

# Inventario de los ficheros de Residencia: rutas relativas a la carpeta y su SHA-256, ordenadas.
inventariar() {
  [ -d "$ficheros" ] || return 0
  local inventario="$db_home/copias/ficheros-residencia.sha256"
  local resumen="$db_home/copias/ficheros-residencia.resumen"
  if ! (cd "$ficheros" && find . -type f -size +0c -print0 | LC_ALL=C sort -z | xargs -0 -r sha256sum --) \
      >"$inventario.parcial"; then
    rm -f "$inventario.parcial"
    echo "No se pudieron leer todos los ficheros de $ficheros: no están en la copia." >&2
    exit 1
  fi
  mv "$inventario.parcial" "$inventario"
  local cuantos bytes
  cuantos="$(wc -l <"$inventario" | tr -d ' ')"
  bytes="$(cd "$ficheros" && find . -type f -size +0c -printf '%s\n' | awk '{s += $1} END {print s + 0}')"
  printf 'fecha=%s\nficheros=%s\nbytes=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$cuantos" "$bytes" >"$resumen"
  echo "Ficheros de Residencia inventariados: $cuantos ($bytes bytes)."
}

# Compara una copia restaurada de la carpeta con el inventario (por defecto, el de copias/).
verificar_ficheros() {
  local carpeta="${1:-}" inventario="${2:-$db_home/copias/ficheros-residencia.sha256}"
  [ -n "$carpeta" ] && [ -d "$carpeta" ] || { echo "Uso: $0 verificar-ficheros <carpeta-restaurada> [inventario]" >&2; exit 2; }
  [ -f "$inventario" ] || { echo "No hay inventario en $inventario." >&2; exit 1; }
  inventario="$(cd "$(dirname "$inventario")" && pwd)/$(basename "$inventario")"
  (cd "$carpeta" && sha256sum --quiet --strict -c "$inventario") || { echo "La copia restaurada NO coincide con el inventario." >&2; exit 1; }
  local esperados reales
  esperados="$(wc -l <"$inventario" | tr -d ' ')"
  reales="$(cd "$carpeta" && find . -type f -size +0c | wc -l | tr -d ' ')"
  [ "$esperados" = "$reales" ] || echo "Aviso: la carpeta tiene $reales ficheros y el inventario $esperados (los nuevos aún no estaban inventariados)." >&2
  echo "Copia restaurada correcta: $esperados ficheros con el mismo SHA-256."
}

# Con pipefail, una base sin volcados todavía (p. ej. recién añadida) no debe abortar el manifiesto.
ultimos() { ls -1t "$db_home/copias/$1"-2*.dump 2>/dev/null | head -n1 || true; }

manifiesto() {
  # Base de datos: último volcado de cada base, secretos y certificados (ca.key y server.ext permiten reemitir server.crt).
  for base in $obligatorias; do ultimos "$base"; done
  # Una base opcional solo entra si su volcado es de la misma ejecución que el de auth: si la base se
  # retira, un volcado viejo haría que la copia externa rechazara la noche entera («same run»).
  local marca_auth volcado
  marca_auth="$(basename "$(ultimos auth)" .dump)"; marca_auth="${marca_auth#auth-}"
  for base in $opcionales; do
    volcado="$(ultimos "$base")"
    [ -n "$marca_auth" ] && [ "$volcado" = "$db_home/copias/$base-$marca_auth.dump" ] && echo "$volcado"
  done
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
  # AFORIA (entorno de pruebas): secretos y compose; el código está en Git.
  for f in .env compose.yaml; do
    [ -e "$aforia/$f" ] && echo "$aforia/$f"
  done
  # custodia: secretos y compose (el código está en Git), la clave maestra cifrada (Q-17 de custodia) y el
  # último .tar de SeaweedFS con su SHA-256 (un solo fichero aunque haya millones de objetos).
  for f in .env compose.yaml clamd.conf; do
    [ -e "$custodia/$f" ] && echo "$custodia/$f"
  done
  [ -s "$db_home/copias/custodia-clave-maestra.enc" ] && echo "$db_home/copias/custodia-clave-maestra.enc"
  local tar_s3
  tar_s3="$(ls -1t "$custodia_datos/copias"/s3-2*.tar 2>/dev/null | head -n1 || true)"
  if [ -n "$tar_s3" ] && [ -s "$tar_s3.sha256" ]; then echo "$tar_s3"; echo "$tar_s3.sha256"; fi
  # Residencia: escaneados del expediente, uno por línea, y su inventario. La copia externa solo
  # acepta ficheros regulares no vacíos (no carpetas): una carpeta o un inventario vacío abortan
  # toda la copia nocturna (incidente del 28-11-2026). Mientras no haya escaneados no se lista nada.
  if [ -d "$ficheros" ] && [ -s "$db_home/copias/ficheros-residencia.sha256" ]; then
    find "$ficheros" -type f -size +0c | LC_ALL=C sort
    echo "$db_home/copias/ficheros-residencia.sha256"
    [ -s "$db_home/copias/ficheros-residencia.resumen" ] && echo "$db_home/copias/ficheros-residencia.resumen"
  fi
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
  verificar-ficheros) shift; verificar_ficheros "$@" ;;
  *) echo "Uso: $0 db|manifiesto|estado|verificar-ficheros" >&2; exit 2 ;;
esac
