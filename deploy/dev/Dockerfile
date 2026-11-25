# syntax=docker/dockerfile:1.7
# auth-server para DESARROLLO LOCAL, compilado desde este repositorio (P2.17). No es la imagen de
# despliegue: esa la construye la CI a partir del JAR (apps/auth-server/Dockerfile).
# Contexto de construcción: la raíz del repositorio (ver compose.yml).
FROM maven:3.10.0-eclipse-temurin-25-noble AS build
WORKDIR /src
COPY apps/auth-server/pom.xml apps/auth-server/pom.xml
COPY apps/auth-server/src apps/auth-server/src
RUN --mount=type=cache,target=/root/.m2 \
    mvn -B -ntp -q -f apps/auth-server/pom.xml package \
      -DskipTests -Djacoco.skip=true -Dspotbugs.skip=true -Dcyclonedx.skip=true -Ddependency-check.skip=true \
 && cp apps/auth-server/target/auth-server.jar /auth-server.jar

FROM eclipse-temurin:25-jre-noble
RUN groupadd --system --gid 10001 auth \
 && useradd --system --uid 10001 --gid auth --home-dir /app --shell /usr/sbin/nologin auth \
 && mkdir -p /app/static
COPY --from=build /auth-server.jar /app/auth-server.jar
USER 10001:10001
WORKDIR /app
EXPOSE 8080
ENV JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=75 -XX:+ExitOnOutOfMemoryError"
ENTRYPOINT ["java", "-jar", "/app/auth-server.jar"]
