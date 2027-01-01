# Example resource server for the e2e stack. The JAR is built beforehand with the
# auth-rs-lib version under test (scripts/stack.sh), so this build only adds layers.
FROM eclipse-temurin:25-jre-noble@sha256:e1f573688f5faf6da5726c0edc3a52bfd8b160f512532ba3aa5a37a79d5c9ffb
RUN useradd --system --uid 10001 --home-dir /app --shell /usr/sbin/nologin demo
COPY target/demo-resource-server.jar /app/demo-resource-server.jar
USER 10001
WORKDIR /app
ENV JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=70 -XX:+ExitOnOutOfMemoryError -XX:TieredStopAtLevel=1"
ENTRYPOINT ["java", "-jar", "/app/demo-resource-server.jar"]
