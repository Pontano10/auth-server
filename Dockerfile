# Runtime image for portal-admin: the Angular production build served by nginx as an
# unprivileged user. `npm run build` runs beforehand (see .github/workflows/image.yml),
# so this build only copies static files.
FROM nginxinc/nginx-unprivileged:1.29-alpine@sha256:0c79d56aee561a1d81c63f00eee5fb5fe29279560cdc55e91425133104c7fbe6

ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="portal-admin" \
      org.opencontainers.image.description="Portal de administración de identidad de construk.es" \
      org.opencontainers.image.source="https://github.com/construk/portal-admin" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

COPY docker/nginx.conf /etc/nginx/conf.d/default.conf
COPY dist/portal-admin/browser/ /usr/share/nginx/html/

EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --retries=6 \
  CMD wget -q -O /dev/null http://127.0.0.1:8080/healthz || exit 1
