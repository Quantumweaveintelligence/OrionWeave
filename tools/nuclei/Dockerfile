# syntax=docker/dockerfile:1.7
# source-tag: v3.11.1
# templates-commit: e7a2f7f0267cc447568b0463bf398a85685e6793 (v10.5.4)

FROM python:3.12-alpine@sha256:7e8fa302a22b218fe786f6ec9eb7c04398282d58c6b95cc43147aad869d295b5 AS template-curator

ARG TEMPLATES_COMMIT=e7a2f7f0267cc447568b0463bf398a85685e6793
RUN apk add --no-cache git && pip install --no-cache-dir PyYAML==6.0.2

WORKDIR /build
COPY curate_templates.py /build/curate_templates.py

# Fetch pinned commit with git and verify exact commit hash (GitHub tarballs
# are not guaranteed byte-stable).
RUN git init /build/src \
 && git -C /build/src remote add origin https://github.com/projectdiscovery/nuclei-templates.git \
 && git -C /build/src fetch --depth 1 origin "${TEMPLATES_COMMIT}" \
 && git -C /build/src checkout --detach FETCH_HEAD \
 && test "$(git -C /build/src rev-parse HEAD)" = "${TEMPLATES_COMMIT}" \
 && python3 /build/curate_templates.py --src /build/src --dst /build/curated \
 && python3 /build/curate_templates.py --audit-dir /build/curated --verify-sha256 /build/curated/sha256sums.txt

FROM projectdiscovery/nuclei:v3.11.1@sha256:9fd705284ac4b5f721fa1e23bf366f26e985cd4ec65927fe9a53cb3fcb0417a6

RUN adduser -D -u 10001 orion \
 && mkdir -p /etc/orionweave /home/orion/nuclei-templates /home/orion/.config/nuclei /work \
 && chown -R orion:orion /work

COPY --from=template-curator --chown=root:root /build/curated /home/orion/nuclei-templates
COPY --chown=root:root .nuclei-ignore /etc/orionweave/nuclei/.nuclei-ignore
RUN mkdir -p /etc/orionweave/nuclei \
 && printf '%s\n' \
    'disable-update-check: true' \
    'templates-directory: /home/orion/nuclei-templates' \
    > /etc/orionweave/nuclei/config.yaml \
 && chmod 0444 /etc/orionweave/nuclei/config.yaml /etc/orionweave/nuclei/.nuclei-ignore

ENV HOME=/home/orion
ENV XDG_CONFIG_HOME=/tmp/config
ENV XDG_CACHE_HOME=/tmp/cache
ENV SSL_CERT_FILE=/etc/orionweave/ca.pem

USER 10001:10001
WORKDIR /home/orion
ENTRYPOINT ["nuclei"]
