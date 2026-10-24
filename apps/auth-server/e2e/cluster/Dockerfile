FROM eclipse-temurin:25-jre-noble@sha256:3f2223fe04b750aa5a8179e29b5c9a1ddf7665fc9bb08bfe11ad01d143bc13a5

WORKDIR /app
COPY target/classes /app/classes
COPY target/test-classes /app/test-classes
COPY target/cluster-e2e-deps /app/deps
COPY e2e/cluster/start-node.sh /app/start-node.sh
RUN chmod 0555 /app/start-node.sh \
 && useradd --system --uid 10001 --no-create-home cluster-e2e
USER 10001:10001
ENTRYPOINT ["/app/start-node.sh"]
CMD ["8080"]
