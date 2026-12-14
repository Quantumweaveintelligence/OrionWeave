FROM projectdiscovery/naabu:v2.3.3@sha256:75783ea37aa6b78addf29eaab3af8be048a677c3fe644407e7abd3eb373bae2c  # source-tag: v2.3.3

# Non-root user. Naabu connect scan needs no special capabilities.
# No CA cert needed: speaks_http=false, no TLS interception.
RUN adduser -D -u 10001 orion && mkdir -p /work && chown -R orion:orion /work

USER 10001:10001
WORKDIR /work
ENTRYPOINT ["naabu"]
