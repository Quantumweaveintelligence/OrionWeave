# source-tag: v1.13.1
FROM projectdiscovery/httpx:v1.13.1@sha256:2dece1996bc88c191c0ec179c9fb4c8d04e3df5abb69584ee13a907ff0200360

# Non-root user and read-only friendly paths; public CA cert mounted at runtime
RUN adduser -D -u 10001 orion && mkdir -p /etc/orionweave /work && chown -R orion:orion /work
ENV SSL_CERT_FILE=/etc/orionweave/ca.crt

USER 10001:10001
WORKDIR /work
ENTRYPOINT ["httpx"]
