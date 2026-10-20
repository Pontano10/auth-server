# Runtime image for auth-server. The JAR is built beforehand by Maven (see
# .github/workflows/image.yml), so this build only adds layers and needs no network.
FROM eclipse-temurin:25-jre-noble@sha256:3f2223fe04b750aa5a8179e29b5c9a1ddf7665fc9bb08bfe11ad01d143bc13a5

ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="auth-server" \
      org.opencontainers.image.description="Servidor OAuth 2.0 / OpenID Connect de construk.es" \
      org.opencontainers.image.source="https://github.com/construk/auth-server" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"

RUN groupadd --system --gid 10001 auth \
 && useradd --system --uid 10001 --gid auth --home-dir /app --shell /usr/sbin/nologin auth \
 && mkdir -p /app/static /app/db

# The schema travels with the image so a deployment (or the e2e stack) loads exactly
# the schema this version validates against.
COPY --chown=root:root db/schema.sql /app/db/schema.sql
COPY --chown=root:root target/auth-server.jar /app/auth-server.jar

USER 10001:10001
WORKDIR /app
EXPOSE 8080
ENV JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=75 -XX:+ExitOnOutOfMemoryError"

# Readiness on the management port (OPS-02): database, signing key and outbox. The port is
# internal; only 8080 is meant to be published behind the proxy.
HEALTHCHECK --interval=10s --timeout=3s --start-period=60s --retries=6 \
  CMD bash -c 'exec 3<>/dev/tcp/127.0.0.1/8081 && printf "GET /actuator/health/readiness HTTP/1.0\r\nHost: localhost\r\n\r\n" >&3 && head -1 <&3 | grep -q " 200 "'

ENTRYPOINT ["java", "-jar", "/app/auth-server.jar"]
