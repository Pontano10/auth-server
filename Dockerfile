# Runtime image for auth-server. The JAR is built beforehand by Maven (see
# .github/workflows/image.yml), so this build only adds layers and needs no network.
FROM eclipse-temurin:21-jre-noble@sha256:435763596c3be2b929e8bb4282520849804715c3483cfffaa323a7433f2caf71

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

HEALTHCHECK --interval=10s --timeout=3s --start-period=60s --retries=6 \
  CMD bash -c 'exec 3<>/dev/tcp/127.0.0.1/8080 && printf "GET /auth-server/.well-known/openid-configuration HTTP/1.0\r\nHost: localhost\r\n\r\n" >&3 && head -1 <&3 | grep -q " 200 "'

ENTRYPOINT ["java", "-jar", "/app/auth-server.jar"]
