# Unpinned base image: run .github/workflows/pin-images.yml (workflow_dispatch) to resolve real sha256 digest.
FROM projectdiscovery/cdncheck:v1.4.0@sha256:2488aed7fa8bceb8893f193a9a3c1b7e7bf8209618ebc9bc1b64c292b92aaf60  # source-tag: v1.4.0

RUN adduser -D -u 10001 orion && mkdir -p /work && chown -R orion:orion /work

USER 10001:10001
WORKDIR /work
ENTRYPOINT ["cdncheck"]
