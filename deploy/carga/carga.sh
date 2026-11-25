#!/usr/bin/env bash
# Entorno aislado de pruebas de carga de auth-server en el VPS. Ver docs/PRUEBAS_DE_CARGA.md.
#
#   deploy/carga/carga.sh levantar [--imagen IMG] [--usuarios 2000] [--mfa 0.3] [--clientes 20]
#                                  [--cpus 2.0] [--memoria 2g] [--formato OPAQUE|JWT] [--instancias 1]
#       Genera usuarios y secretos nuevos, arranca PostgreSQL y auth-server en 127.0.0.1:18094 y
#       deja datos-k6.json y servidor.meta.json en ~/carga-auth/actual/. Con --instancias N (N > 1)
#       levanta N instancias (cada una con --cpus y --memoria) detrás de un balanceador sin afinidad.
#   deploy/carga/carga.sh metricas <ensayo> [segundos]
#       Muestrea CPU, memoria, carga, steal y conexiones cada 5 s en
#       ~/carga-auth/resultados/<ensayo>/servidor.csv hasta Ctrl+C (o durante los segundos dados).
#   deploy/carga/carga.sh bd <ensayo>
#       Al terminar: tamaños de tablas, estadísticas de PostgreSQL y log de errores del servidor.
#   deploy/carga/carga.sh parar
#       Borra el entorno (contenedores, datos en memoria y secretos de ~/carga-auth/actual).
#
# Por defecto ensaya la imagen desplegada (auth-server:local). Para otra versión, construirla
# antes desde un checkout de ese commit: docker build -f deploy/vps/auth-server.Dockerfile -t auth-server:carga .
set -euo pipefail

repo="$(cd "$(dirname "$0")/../.." && pwd)"
raiz="${CARGA_HOME:-$HOME/carga-auth}"
trabajo="$raiz/actual"
proyecto=(docker compose -p auth-carga -f "$repo/deploy/carga/compose.yaml")
# Las acciones posteriores a levantar leen cuántas instancias hay del propio entorno.
if [ -f "$trabajo/instancias" ] && [ "$(cat "$trabajo/instancias")" -gt 1 ]; then
  proyecto+=(-f "$repo/deploy/carga/compose.varias.yaml")
  export CARGA_INSTANCIAS="$(cat "$trabajo/instancias")"
fi
puerto="${CARGA_PUERTO:-18094}"
registro="${REGISTRO:-docker.io/library}"
export CARGA_TRABAJO="$trabajo" CARGA_PUERTO="$puerto" REGISTRO="$registro"

accion="${1:-}"
shift || true

case "$accion" in
  levantar)
    imagen=auth-server:local usuarios=2000 mfa=0.3 clientes=20 cpus=2.0 memoria=2g formato=OPAQUE instancias=1
    while [ $# -gt 0 ]; do
      case "$1" in
        --imagen) imagen="$2"; shift 2 ;;
        --usuarios) usuarios="$2"; shift 2 ;;
        --mfa) mfa="$2"; shift 2 ;;
        --clientes) clientes="$2"; shift 2 ;;
        --cpus) cpus="$2"; shift 2 ;;
        --memoria) memoria="$2"; shift 2 ;;
        --formato) formato="$2"; shift 2 ;;
        --instancias) instancias="$2"; shift 2 ;;
        *) echo "Opción desconocida: $1" >&2; exit 2 ;;
      esac
    done
    [[ "$instancias" =~ ^[1-8]$ ]] || { echo "--instancias va de 1 a 8" >&2; exit 2; }
    docker image inspect "$imagen" >/dev/null 2>&1 || { echo "No existe la imagen $imagen" >&2; exit 1; }
    # Baja lo que hubiera (con 1 o con varias instancias) antes de cambiar de forma.
    docker compose -p auth-carga -f "$repo/deploy/carga/compose.yaml" -f "$repo/deploy/carga/compose.varias.yaml" \
      down -v --remove-orphans >/dev/null 2>&1 || true
    rm -rf "$trabajo"
    mkdir -p "$trabajo/initdb"
    chmod 700 "$trabajo"
    echo "$instancias" > "$trabajo/instancias"
    proyecto=(docker compose -p auth-carga -f "$repo/deploy/carga/compose.yaml")
    if [ "$instancias" -gt 1 ]; then
      proyecto+=(-f "$repo/deploy/carga/compose.varias.yaml")
      export CARGA_INSTANCIAS="$instancias"
    fi
    # El esquema sale de la imagen que se ensaya, no del checkout.
    docker run --rm --entrypoint cat "$imagen" /app/db/schema.sql > "$trabajo/schema.sql"
    # Node 24 en un contenedor: el VPS no necesita Node instalado.
    docker run --rm --user "$(id -u):$(id -g)" \
      -v "$repo/tests/carga:/carga:ro" -v "$trabajo:/trabajo" \
      "$registro/node:24.21.0-bookworm-slim" \
      node /carga/preparar.mjs /trabajo --usuarios "$usuarios" --mfa "$mfa" --clientes "$clientes" \
      --origen "http://127.0.0.1:$puerto" --esquema /trabajo/schema.sql
    # Commit desplegado: desplegar-auth.sh enlaza portal/actual -> portal/<commit>.
    commit=""
    if [ "$imagen" = auth-server:local ] && [ -L "${AUTH_HOME:-$HOME/auth-server-datos}/portal/actual" ]; then
      commit="$(basename "$(readlink -f "${AUTH_HOME:-$HOME/auth-server-datos}/portal/actual")")"
    fi
    CARGA_IMAGEN="$imagen" CARGA_CPUS="$cpus" CARGA_MEMORIA="$memoria" CARGA_FORMATO_TOKEN="$formato" \
      "${proyecto[@]}" up -d --wait
    curl -fsS "http://127.0.0.1:$puerto/auth-server/.well-known/openid-configuration" >/dev/null
    cat > "$trabajo/servidor.meta.json" <<EOF
{
 "imagen": "$imagen",
 "idImagen": "$(docker image inspect -f '{{.Id}}' "$imagen" | cut -c8-19)",
 "commit": "${CARGA_COMMIT:-$commit}",
 "cpus": "$cpus",
 "memoria": "$memoria",
 "formatoToken": "$formato",
 "instancias": $instancias,
 "usuarios": $usuarios,
 "fraccionMfa": $mfa,
 "clientes": $clientes,
 "host": "$(hostname)",
 "vcpuHost": $(nproc),
 "levantado": "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
}
EOF
    echo "Entorno de carga listo en http://127.0.0.1:$puerto/auth-server"
    echo "Copia a cada PC generador: $trabajo/datos-k6.json (credenciales sintéticas, solo valen aquí)."
    ;;

  metricas)
    ensayo="${1:?Indica el nombre del ensayo}"
    limite="${2:-0}"
    salida="$raiz/resultados/$ensayo"
    mkdir -p "$salida"
    cp "$trabajo/servidor.meta.json" "$salida/" 2>/dev/null || true
    fichero="$salida/servidor.csv"
    # Con varias instancias, auth_cpu y auth_mem_mb suman todas y auth_cpu_max es la más cargada
    # (si una va al límite y otra no, el balanceo está desigual).
    echo "epoch,auth_cpu,auth_mem_mb,db_cpu,db_mem_mb,carga1,steal_pct,conexiones_bd,auth_cpu_max,instancias" > "$fichero"
    contenedor_bd="auth-carga-db-1"
    leer_steal() { awk '/^cpu /{print $2+$3+$4+$5+$6+$7+$8+$9, $9}' /proc/stat; }
    read -r total0 steal0 < <(leer_steal)
    inicio=$(date +%s)
    echo "Muestreando cada 5 s en $fichero (Ctrl+C para terminar)"
    while :; do
      ahora=$(date +%s)
      [ "$limite" -gt 0 ] && [ $((ahora - inicio)) -ge "$limite" ] && break
      # docker stats tarda ~2 s: el intervalo real es de unos 5 s.
      mapfile -t contenedores_auth < <(docker ps --filter name='^auth-carga-auth-server-[0-9]+$' --format '{{.Names}}')
      stats="$(docker stats --no-stream --format '{{.Name}} {{.CPUPerc}} {{.MemUsage}}' "${contenedores_auth[@]}" "$contenedor_bd" 2>/dev/null || true)"
      valor() { echo "$stats" | awk -v n="$1" -v c="$2" '$1==n {print $c}'; }
      a_cpu=0 a_mb=0 a_max=0
      for c in "${contenedores_auth[@]}"; do
        cpu="$(valor "$c" 2 | tr -d '%')"
        mem="$(valor "$c" 3)"
        mb="$(numfmt --from=iec-i --to-unit=1048576 "${mem%B}" 2>/dev/null || echo 0)"
        read -r a_cpu a_mb a_max < <(awk -v a="$a_cpu" -v m="$a_mb" -v x="$a_max" -v c="${cpu:-0}" -v b="$mb" \
          'BEGIN { printf "%.2f %d %.2f\n", a+c, m+b, (c>x?c:x) }')
      done
      d_cpu="$(valor "$contenedor_bd" 2 | tr -d '%')"
      d_mem="$(valor "$contenedor_bd" 3)"
      d_mb="$(numfmt --from=iec-i --to-unit=1048576 "${d_mem%B}" 2>/dev/null || echo "")"
      carga="$(cut -d' ' -f1 /proc/loadavg)"
      read -r total1 steal1 < <(leer_steal)
      steal="$(awk -v a="$total0" -v b="$total1" -v s="$steal0" -v t="$steal1" 'BEGIN { d=b-a; printf "%.1f", (d>0 ? 100*(t-s)/d : 0) }')"
      total0=$total1 steal0=$steal1
      conexiones="$(docker exec "$contenedor_bd" psql -U authserver -tAd auth -c 'select count(*) from pg_stat_activity where datname = current_database()' 2>/dev/null || echo "")"
      echo "$ahora,$a_cpu,$a_mb,$d_cpu,$d_mb,$carga,$steal,$conexiones,$a_max,${#contenedores_auth[@]}" >> "$fichero"
      sleep 3
    done
    ;;

  bd)
    ensayo="${1:?Indica el nombre del ensayo}"
    salida="$raiz/resultados/$ensayo"
    mkdir -p "$salida"
    docker exec auth-carga-db-1 psql -U authserver -d auth -c "
      select relname as tabla, n_live_tup as filas, pg_size_pretty(pg_total_relation_size(relid)) as tamano
        from pg_stat_user_tables order by pg_total_relation_size(relid) desc limit 15;" > "$salida/servidor-bd.txt"
    docker exec auth-carga-db-1 psql -U authserver -d auth -c "
      select xact_commit, xact_rollback, blks_hit, blks_read, deadlocks, temp_bytes
        from pg_stat_database where datname = 'auth';" >> "$salida/servidor-bd.txt"
    # Agrupa por mensaje: sin fecha, hilo ni id de petición.
    # De todas las instancias; el prefijo «auth-server-N  | » de compose se quita.
    "${proyecto[@]}" logs --no-color --no-log-prefix auth-server 2>&1 | grep -E ' (ERROR|WARN) ' \
      | sed -E 's/^[^ ]+ +//; s/\[[^]]*\] //g; s/ [0-9]+ --- / /' | cut -c1-240 | sort | uniq -c | sort -rn | head -40 \
      > "$salida/servidor-errores.txt" || true
    echo "Estado de la base y errores en $salida"
    ;;

  parar)
    docker compose -p auth-carga -f "$repo/deploy/carga/compose.yaml" -f "$repo/deploy/carga/compose.varias.yaml" \
      down -v --remove-orphans
    rm -rf "$trabajo"
    echo "Entorno de carga eliminado."
    ;;

  *)
    sed -n '2,19p' "$0"
    exit 2
    ;;
esac
