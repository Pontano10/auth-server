#!/usr/bin/env bash
# Ensayo cronometrado de recuperación (OPS-01). NO toca producción: restaura los últimos volcados en
# un PostgreSQL desechable, mide cada fase y comprueba el RPO. Escribe un informe en texto.
#
#   deploy/vps/ensayar-recuperacion.sh [informe.txt]
#
# Mide: antigüedad de la copia (RPO, objetivo <= 24 h), arranque de la base, restauración de `auth`,
# `consgest` y `residencia`, y comprobaciones funcionales (tablas y filas clave). Después hay que completar a mano la
# fase de la aplicación: levantar auth-server contra la base restaurada y comprobar /actuator/health.
set -euo pipefail

db_home="${DB_HOME:-$HOME/infra-db}"
imagen="${POSTGRES_IMAGE:-$(docker inspect -f '{{.Config.Image}}' "${DB_CONTAINER:-infra-db-postgres-1}")}"
informe="${1:-recuperacion-$(date -u +%Y%m%dT%H%M%SZ).txt}"
nombre="ensayo-recuperacion-$$"
rpo_horas="${RPO_HORAS:-24}"
rto_minutos="${RTO_MINUTOS:-30}"

limpiar() { docker rm -f "$nombre" >/dev/null 2>&1 || true; }
trap limpiar EXIT

inicio=$(date +%s)
log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*" | tee -a "$informe"; }
fase() { local t0; t0=$(date +%s); "$@"; log "  -> $(( $(date +%s) - t0 )) s"; }

: >"$informe"
log "Inicio del ensayo (declaración de indisponibilidad simulada)"

ultima="$(cat "$db_home/copias/ULTIMA_OK" 2>/dev/null || true)"
[ -n "$ultima" ] || { log "FALLO: no existe copias/ULTIMA_OK"; exit 1; }
edad_h=$(( ( $(date +%s) - $(date -u -d "$ultima" +%s) ) / 3600 ))
log "Última copia correcta: $ultima (${edad_h} h). RPO objetivo <= ${rpo_horas} h"
[ "$edad_h" -le "$rpo_horas" ] || log "AVISO: la copia supera el RPO"

arrancar() {
  docker run -d --name "$nombre" -e POSTGRES_PASSWORD=ensayo "$imagen" >/dev/null
  until docker exec "$nombre" pg_isready -U postgres >/dev/null 2>&1; do sleep 1; done
}
log "Arranque de PostgreSQL desechable ($imagen)"; fase arrancar

for base in auth consgest residencia; do
  volcado="$(ls -1t "$db_home/copias/$base"-2*.dump | head -n1)"
  log "Restauración de $base desde $(basename "$volcado")"
  docker exec "$nombre" createdb -U postgres "$base"
  fase docker exec -i "$nombre" pg_restore -U postgres -d "$base" --no-owner --exit-on-error <"$volcado"
  tablas="$(docker exec "$nombre" psql -U postgres -d "$base" -Atc "select count(*) from information_schema.tables where table_schema='public'")"
  log "  $base: $tablas tablas"
done

log "Comprobaciones funcionales (auth)"
for tabla in oidc_user oidc_client oidc_app oidc_key; do
  filas="$(docker exec "$nombre" psql -U postgres -d auth -Atc "select count(*) from $tabla")"
  log "  $tabla: $filas filas"
done
activas="$(docker exec "$nombre" psql -U postgres -d auth -Atc "select count(*) from oidc_key where active")"
[ "$activas" -ge 1 ] || { log "FALLO: ninguna clave de firma activa"; exit 1; }

total=$(( $(date +%s) - inicio ))
log "Total medido (sin la fase de aplicación): $(( total / 60 )) min $(( total % 60 )) s; objetivo RTO ${rto_minutos} min"
log "Pendiente a mano: levantar auth-server contra esta restauración y registrar la hora en que /actuator/health responde UP."
log "Informe: $informe"
