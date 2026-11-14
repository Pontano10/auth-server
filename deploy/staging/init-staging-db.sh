#!/usr/bin/env bash
# The PostgreSQL entrypoint can source this file. Keep shell options local.
(
  set -euo pipefail
  if [[ ! "$AUTH_DB_USERNAME" =~ ^[a-z][a-z0-9_]{0,62}$ || "$AUTH_DB_USERNAME" == postgres || "$AUTH_DB_USERNAME" == pg_* ]]; then
    echo "AUTH_DB_USERNAME must name a dedicated runtime role" >&2
    exit 1
  fi
  if [[ "$AUTH_DB_PASSWORD" == "$POSTGRES_PASSWORD" ]]; then
    echo "Use different PostgreSQL bootstrap and runtime passwords" >&2
    exit 1
  fi
  psql --username postgres --dbname auth --set ON_ERROR_STOP=1 <<'SQL'
\getenv runtime_user AUTH_DB_USERNAME
\getenv runtime_password AUTH_DB_PASSWORD
CREATE ROLE :"runtime_user" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD :'runtime_password';
REVOKE CONNECT, TEMPORARY ON DATABASE auth FROM PUBLIC;
GRANT CONNECT ON DATABASE auth TO :"runtime_user";
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
\i /bootstrap/schema.sql
GRANT USAGE ON SCHEMA public TO :"runtime_user";
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO :"runtime_user";
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO :"runtime_user";
SQL
)
