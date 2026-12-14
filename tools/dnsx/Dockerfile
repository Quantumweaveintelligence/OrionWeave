# Unpinned base image: run .github/workflows/pin-images.yml (workflow_dispatch) to resolve real sha256 digest.
FROM projectdiscovery/dnsx:v1.2.1  # source-tag: v1.2.1

RUN adduser -D -u 10001 orion && mkdir -p /work && chown -R orion:orion /work

USER 10001:10001
WORKDIR /work
ENTRYPOINT ["dnsx"]
