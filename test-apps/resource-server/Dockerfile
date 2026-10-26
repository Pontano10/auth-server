# Example resource server for the e2e stack. The JAR is built beforehand with the
# auth-rs-lib version under test (scripts/stack.sh), so this build only adds layers.
FROM eclipse-temurin:25-jre-noble@sha256:3f2223fe04b750aa5a8179e29b5c9a1ddf7665fc9bb08bfe11ad01d143bc13a5
RUN useradd --system --uid 10001 --home-dir /app --shell /usr/sbin/nologin demo
COPY target/demo-resource-server.jar /app/demo-resource-server.jar
USER 10001
WORKDIR /app
ENV JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=70 -XX:+ExitOnOutOfMemoryError -XX:TieredStopAtLevel=1"
ENTRYPOINT ["java", "-jar", "/app/demo-resource-server.jar"]
