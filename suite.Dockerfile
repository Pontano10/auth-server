# Carrier image for the e2e suite: callers in other private repositories cannot clone
# auth-e2e with their GITHUB_TOKEN, so the reusable workflow extracts /suite from here.
FROM scratch
ARG REVISION=unknown
LABEL org.opencontainers.image.title="auth-e2e suite" \
      org.opencontainers.image.source="https://github.com/construk/auth-e2e" \
      org.opencontainers.image.revision="${REVISION}"
COPY . /suite/
# Never run: the image is only created and copied from.
CMD ["/none"]
