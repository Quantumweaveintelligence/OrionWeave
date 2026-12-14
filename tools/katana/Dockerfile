# Unpinned base image: run .github/workflows/pin-images.yml (workflow_dispatch) to resolve real sha256 digest.
FROM projectdiscovery/katana:v1.8.0@sha256:20c42a63b71f0c2e95cb02d973e8887e70ad65ea9cb818183f163143275e746c  # source-tag: v1.8.0

RUN adduser -D -u 10001 orion && mkdir -p /etc/orionweave /work && chown -R orion:orion /work
ENV SSL_CERT_FILE=/etc/orionweave/ca.crt

USER 10001:10001
WORKDIR /work
ENTRYPOINT ["katana"]
