# Example resource server for the e2e stack. The JAR is built beforehand with the
# auth-rs-lib version under test (scripts/stack.sh), so this build only adds layers.
FROM eclipse-temurin:21-jre-noble@sha256:435763596c3be2b929e8bb4282520849804715c3483cfffaa323a7433f2caf71
RUN useradd --system --uid 10001 --home-dir /app --shell /usr/sbin/nologin demo
COPY target/demo-resource-server.jar /app/demo-resource-server.jar
USER 10001
WORKDIR /app
ENV JAVA_TOOL_OPTIONS="-XX:MaxRAMPercentage=70 -XX:+ExitOnOutOfMemoryError -XX:TieredStopAtLevel=1"
ENTRYPOINT ["java", "-jar", "/app/demo-resource-server.jar"]
