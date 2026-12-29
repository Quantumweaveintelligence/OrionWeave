# source-tag: v2.8.0
FROM projectdiscovery/naabu:v2.8.0@sha256:03f64a9708841df1faa84d91644836212df54f17fa684c6362dbb87a6fb4128a

# Non-root user. Naabu connect scan needs no special capabilities.
# No CA cert needed: speaks_http=false, no TLS interception.
RUN adduser -D -u 10001 orion && mkdir -p /work && chown -R orion:orion /work

USER 10001:10001
WORKDIR /work
ENTRYPOINT ["naabu"]
