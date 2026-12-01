#!/usr/bin/env bash
# Iguala la sesión en la nube de Claude Code al stack real de los proyectos de Construk (mismo
# fichero en residencia-gestion, stargold, aforia, auth-server y consbonela-gestion):
#   JDK 25 LTS (y 8, 17 y 21 para las pruebas de compatibilidad, registrados en ~/.m2/toolchains.xml),
#   Node 26 LTS, Docker para Testcontainers (PostgreSQL 18.7), Chromium de Playwright, k6 y Trivy.
# Idempotente: la primera vez instala (lo lanza el script de configuración del entorno «Residencia y
# Stargold») y en cada inicio o reanudación solo arranca lo parado (gancho SessionStart de
# .claude/settings.json). Fuera de la nube no hace nada, salvo que se llame con --forzar.
# Al subir una versión: cambiarla aquí y copiar el fichero a los cinco repos.
set -euo pipefail

[ "${CLAUDE_CODE_REMOTE:-}" = "true" ] || [ "${1:-}" = "--forzar" ] || exit 0

RAIZ="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
GH=https://github.com
PG_IMAGEN=postgres:18.7
BD_LOCAL=no   # «si» solo en residencia-gestion: sus pruebas usan localhost:5432/residencia_test
log() { echo "[entorno-nube] $*" >&2; }

# instalar <carpeta> <url> <sha256> [ficheros a extraer]: descarga, comprueba y descomprime una vez.
instalar() {
  local dir="$1" url="$2" sha="$3"; shift 3
  [ -e "$dir/.instalado-$sha" ] && return 0
  log "instalando $(basename "$dir") desde $url"
  local tmp; tmp="$(mktemp -d)"
  curl -fsSL -o "$tmp/paquete" "$url"
  echo "$sha  $tmp/paquete" | sha256sum -c --quiet
  rm -rf "$dir" && mkdir -p "$dir"
  if [[ "$url" == *.tar.xz ]]; then tar -xJf "$tmp/paquete" -C "$dir" --strip-components=1
  else tar -xzf "$tmp/paquete" -C "$dir" "$@"; fi
  touch "$dir/.instalado-$sha"
  rm -rf "$tmp"
}

# 1. Java: 25 por defecto; 8, 17 y 21 para las matrices de compatibilidad (remote-fs, sendmail, auth-rs-lib).
T=$GH/adoptium
instalar /opt/jdk-25 "$T/temurin25-binaries/releases/download/jdk-25.0.5.1%2B2/OpenJDK25U-jdk_x64_linux_hotspot_25.0.5.1_2.tar.gz" \
  760f91b22c3efc9bd1b64ff950598231be82928cc807e30691a0e7a2995a62c0 --strip-components=1
instalar /opt/jdk-21 "$T/temurin21-binaries/releases/download/jdk-21.0.13.1%2B2/OpenJDK21U-jdk_x64_linux_hotspot_21.0.13.1_2.tar.gz" \
  bb8a93f9ae6e7a693b2b721e85dbeff26ae1a77447985a8d7afcdd9c7cf6222e --strip-components=1
instalar /opt/jdk-17 "$T/temurin17-binaries/releases/download/jdk-17.0.21.1%2B2/OpenJDK17U-jdk_x64_linux_hotspot_17.0.21.1_2.tar.gz" \
  0b0ac5eab6db6abaec68c9913bcddb31321e5da411c45073d520d9c125e6f7b4 --strip-components=1
instalar /opt/jdk-8 "$T/temurin8-binaries/releases/download/jdk8u492-b09/OpenJDK8U-jdk_x64_linux_hotspot_8u492b09.tar.gz" \
  da257f161d7f8c6ca5b0e5d9e4090f65ac28c5e398072e68b8ae87988b1d1a2e --strip-components=1
TC="$HOME/.m2/toolchains.xml"
if [ ! -f "$TC" ] || grep -q 'entorno-nube' "$TC"; then
  mkdir -p "$HOME/.m2"
  {
    echo '<?xml version="1.0" encoding="UTF-8"?>'
    echo '<!-- entorno-nube: generado por .claude/nube/preparar.sh -->'
    echo '<toolchains>'
    for v in 8 17 21 25; do
      echo "  <toolchain><type>jdk</type><provides><version>$v</version><vendor>temurin</vendor></provides>"
      echo "    <configuration><jdkHome>/opt/jdk-$v</jdkHome></configuration></toolchain>"
    done
    echo '</toolchains>'
  } >"$TC"
fi

# 2. Node 26 LTS.
instalar /opt/node26 https://nodejs.org/dist/v26.14.0/node-v26.14.0-linux-x64.tar.xz \
  9d71dc178e15eb59247e7acfc863b1ad501d0c8feffbec81ff775d43cfb0e8f1
NODE_DIR=/opt/node26

# 3. k6 (pruebas de carga) y Trivy (vulnerabilidades de imágenes y dependencias).
instalar /opt/k6 "$GH/grafana/k6/releases/download/v2.4.0/k6-v2.4.0-linux-amd64.tar.gz" \
  5a5ecf23529ccf93135bc7e5b0c1cd5126ecf5f2672e22eed1556a0ab74abb87 --strip-components=1
instalar /opt/trivy "$GH/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz" \
  c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6 trivy
ln -sf /opt/k6/k6 /usr/local/bin/k6
ln -sf /opt/trivy/trivy /usr/local/bin/trivy

# 4. Docker. Docker Hub limita las descargas anónimas por IP (429) y la IP de la nube es compartida:
# se descarga a través del espejo público de Google y, si no tiene la imagen, de Docker Hub.
if [ ! -f /etc/docker/daemon.json ]; then
  mkdir -p /etc/docker
  echo '{"registry-mirrors": ["https://mirror.gcr.io"]}' >/etc/docker/daemon.json
fi
if ! docker info >/dev/null 2>&1; then
  log "arrancando Docker"
  nohup dockerd >/var/log/dockerd.log 2>&1 &
  for _ in $(seq 30); do docker info >/dev/null 2>&1 && break; sleep 1; done
fi
docker image inspect "$PG_IMAGEN" >/dev/null 2>&1 || docker pull -q "$PG_IMAGEN" >/dev/null

# 5. Solo residencia-gestion: PostgreSQL fijo en 127.0.0.1:5432 con la base de pruebas residencia_test.
if [ "$BD_LOCAL" = "si" ]; then
  if pg_lsclusters -h 2>/dev/null | grep -q ' online '; then
    log "parando el PostgreSQL de la imagen"
    service postgresql stop >/dev/null || true
  fi
  if [ "$(docker inspect -f '{{.Config.Image}}' residencia-pg 2>/dev/null)" != "$PG_IMAGEN" ]; then
    docker rm -f residencia-pg >/dev/null 2>&1 || true
    log "creando residencia-pg ($PG_IMAGEN)"
    docker run -d --name residencia-pg --restart unless-stopped -p 127.0.0.1:5432:5432 \
      -e POSTGRES_USER=residencia -e POSTGRES_PASSWORD=residencia -e POSTGRES_DB=residencia_test \
      -e TZ=Europe/Madrid "$PG_IMAGEN" >/dev/null
  else
    docker start residencia-pg >/dev/null
  fi
  for _ in $(seq 30); do docker exec residencia-pg pg_isready -q -U residencia && break; sleep 1; done
fi

# 6. Dependencias del frontend y el Chromium que pide la versión de Playwright del proyecto.
for FRONT in "$RAIZ/frontend" "$RAIZ" "$RAIZ/tests/e2e"; do
  [ -f "$FRONT/package-lock.json" ] || continue
  if [ ! -d "$FRONT/node_modules" ]; then
    log "npm ci en $FRONT"
    (cd "$FRONT" && PATH="$NODE_DIR/bin:$PATH" npm ci --no-audit --no-fund >/dev/null 2>&1) || log "falló npm ci en $FRONT"
  fi
  if [ -x "$FRONT/node_modules/.bin/playwright" ]; then
    (cd "$FRONT" && PATH="$NODE_DIR/bin:$PATH" PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers \
      npx playwright install chromium >/dev/null 2>&1) || log "no se pudo instalar Chromium (¿falta cdn.playwright.dev en la red?)"
  fi
done

# 7. Variables para los comandos de la sesión (CLAUDE_ENV_FILE solo existe dentro del gancho SessionStart).
if [ -n "${CLAUDE_ENV_FILE:-}" ]; then
  cat >>"$CLAUDE_ENV_FILE" <<EOF
export JAVA_HOME=/opt/jdk-25
export PATH=/opt/jdk-25/bin:$NODE_DIR/bin:\$PATH
export TZ=Europe/Madrid
export LC_ALL=C.UTF-8
export PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers
EOF
fi
log "listo: $(/opt/jdk-25/bin/java -version 2>&1 | grep -m1 version), node $("$NODE_DIR/bin/node" -v), $PG_IMAGEN, k6 $(/opt/k6/k6 version 2>/dev/null | grep -oE 'v[0-9.]+' | head -1), trivy $(/opt/trivy/trivy --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | head -1)"
