#!/bin/sh
# Carga la siembra de desarrollo después del esquema (la imagen de PostgreSQL ejecuta este script
# una sola vez, al crear la base). La genera el servicio «seed» en el volumen compartido.
set -eu
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" -f /seed/initdb/02-seed.sql
