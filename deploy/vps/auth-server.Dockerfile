# Imagen de auth-server construida en el VPS desde este monorepo (la usa desplegar-auth.sh en lugar
# del Dockerfile de Gestión, para no depender de otro repositorio cuando cambian los módulos). Compila el módulo apps/auth-server aquí porque en el servidor no hay CI que deje
# el JAR preparado.
ARG REGISTRO=docker.io/library

FROM ${REGISTRO}/eclipse-temurin:25-jdk-noble@sha256:ba0f0e1a33864105e1d454e88105c617ab40f71062db1f306bf58be32a3f8e5e AS servidor
# Sin unzip, mvnw descarga el .tar.gz de Maven y lo compara con la suma del .zip: falla.
RUN apt-get update && apt-get install -y --no-install-recommends unzip && rm -rf /var/lib/apt/lists/*
WORKDIR /fuente
COPY .mvn/ .mvn/
COPY mvnw pom.xml ./
COPY apps/auth-server/pom.xml apps/auth-server/pom.xml
COPY libs/auth-rs-lib/pom.xml libs/auth-rs-lib/pom.xml
COPY libs/auth-rs-lib-java8/pom.xml libs/auth-rs-lib-java8/pom.xml
RUN ./mvnw -B -ntp -pl apps/auth-server dependency:go-offline
COPY apps/auth-server/src/ apps/auth-server/src/
COPY apps/auth-server/config/ apps/auth-server/config/
COPY apps/auth-server/db/ apps/auth-server/db/
RUN ./mvnw -B -ntp -pl apps/auth-server package -DskipTests \
 && cp apps/auth-server/target/auth-server.jar /fuente/auth-server.jar

FROM ${REGISTRO}/eclipse-temurin:25-jre-noble@sha256:3f2223fe04b750aa5a8179e29b5c9a1ddf7665fc9bb08bfe11ad01d143bc13a5
RUN groupadd --system --gid 10001 auth \
 && useradd --system --uid 10001 --gid auth --home-dir /app --shell /usr/sbin/nologin auth \
 && mkdir -p /app/static /app/db
COPY --chown=root:root apps/auth-server/db/schema.sql /app/db/schema.sql
COPY --from=servidor --chown=root:root /fuente/auth-server.jar /app/auth-server.jar
USER 10001:10001
WORKDIR /app
EXPOSE 8080
ENV JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=75 -XX:+ExitOnOutOfMemoryError"
HEALTHCHECK --interval=10s --timeout=3s --start-period=60s --retries=6 \
  CMD bash -c 'exec 3<>/dev/tcp/127.0.0.1/8080 && printf "GET /auth-server/.well-known/openid-configuration HTTP/1.0\r\nHost: localhost\r\n\r\n" >&3 && head -1 <&3 | grep -q " 200 "'
ENTRYPOINT ["java", "-jar", "/app/auth-server.jar"]
