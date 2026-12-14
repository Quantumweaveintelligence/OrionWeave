FROM projectdiscovery/httpx:v1.6.10@sha256:2d5b7a7d8bb4e590da4ad1a1674f9b95db5ab6f69b605d123df7e210ea91a64b  # source-tag: v1.6.10

# Non-root user and read-only friendly paths; public CA cert mounted at runtime
RUN adduser -D -u 10001 orion && mkdir -p /etc/orionweave /work && chown -R orion:orion /work
ENV SSL_CERT_FILE=/etc/orionweave/ca.crt

USER 10001:10001
WORKDIR /work
ENTRYPOINT ["httpx"]
