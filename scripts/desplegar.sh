#!/usr/bin/env bash
# Despliega auth-server desde este PC: hace ssh al VPS y ejecuta el MISMO script que en el servidor
# (deploy/vps/desplegar-auth.sh). Pide confirmación antes de lanzarlo.
#
#   scripts/desplegar.sh [--sin-copia|--sin-traer|volver]
#
# DESPLEGAR_SSH: alias o host de ssh (por defecto infraestructura-ia).
# DESPLEGAR_REPO: ruta del clon en el servidor (por defecto ~/auth-server).
set -euo pipefail
host="${DESPLEGAR_SSH:-infraestructura-ia}"
repo="${DESPLEGAR_REPO:-auth-server}"
read -r -p "Desplegar auth-server en $host ($*)? [s/N] " respuesta
[ "$respuesta" = s ] || [ "$respuesta" = S ] || { echo "Cancelado."; exit 1; }
args=""
for a in "$@"; do args="$args $(printf '%q' "$a")"; done
exec ssh "$host" "cd ~/$repo && deploy/vps/desplegar-auth.sh$args"
