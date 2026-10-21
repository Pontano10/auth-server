#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
tls_dir="$script_dir/postgres-tls"
postgres_image='postgres:18.6@sha256:74935e72241653ca55e0414067e6d8763aceb8a810eb51b452253ec3dcfc4336'

mkdir -p "$tls_dir"
for name in ca.key ca.crt server.key server.crt; do
  if [[ -e "$tls_dir/$name" ]]; then
    printf 'Refusing to overwrite existing TLS material: %s\n' "$tls_dir/$name" >&2
    exit 1
  fi
done

# Use Docker's root identity to create a key readable by the postgres UID/GID
# (999:999) while keeping it root-owned as PostgreSQL requires for mode 0640.
docker run --rm --user 0:0 \
  --volume "$tls_dir:/tls" \
  --entrypoint bash \
  "$postgres_image" \
  -euo pipefail -c '
    umask 077
    openssl genrsa -out /tls/ca.key 3072
    openssl req -x509 -new -sha256 -days 3650 -key /tls/ca.key \
      -out /tls/ca.crt -subj "/CN=auth-staging-postgres-ca"
    openssl genrsa -out /tls/server.key 3072
    openssl req -new -key /tls/server.key -out /tls/server.csr \
      -subj "/CN=db"
    cat > /tls/server.ext <<EOF
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:db
EOF
    openssl x509 -req -in /tls/server.csr -CA /tls/ca.crt \
      -CAkey /tls/ca.key -CAcreateserial -out /tls/server.crt \
      -days 825 -sha256 -extfile /tls/server.ext
    chown 0:999 /tls/server.key
    chmod 0600 /tls/ca.key
    chmod 0640 /tls/server.key
    chmod 0644 /tls/ca.crt /tls/server.crt
    openssl verify -verify_hostname db -CAfile /tls/ca.crt /tls/server.crt
    openssl pkey -in /tls/ca.key -pubout | diff - <(openssl x509 -in /tls/ca.crt -pubkey -noout)
    openssl pkey -in /tls/server.key -pubout | diff - <(openssl x509 -in /tls/server.crt -pubkey -noout)
    rm -f /tls/server.csr /tls/server.ext /tls/ca.srl
  '

printf 'Generated and verified PostgreSQL TLS files in %s\n' "$tls_dir"
printf 'Keep ca.key and server.key out of Git; server.key is root:999 mode 0640.\n'
