# Unpinned base image: run .github/workflows/pin-images.yml (workflow_dispatch) to resolve real sha256 digest.
FROM projectdiscovery/subfinder:v2.17.0@sha256:2f5ddea311db2a8b848e40f1b669fc655d0eb78b74a74ead93d3850e372b12bf  # source-tag: v2.17.0

RUN adduser -D -u 10001 orion && mkdir -p /work && chown -R orion:orion /work

USER 10001:10001
WORKDIR /work
ENTRYPOINT ["subfinder"]
