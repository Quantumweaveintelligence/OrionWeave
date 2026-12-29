# syntax=docker/dockerfile:1.7
# source-tag: v3.11.1
# templates-commit: e7a2f7f0267cc447568b0463bf398a85685e6793 (v10.5.4)

# source-tag: 3.12-alpine
FROM python:3.12-alpine@sha256:3ed2b2d6f92e4b4fce1ae0ea0e6759f05799626387ec288962e947565ab7d3dc AS template-curator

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

# source-tag: v3.11.1
FROM projectdiscovery/nuclei:v3.11.1@sha256:582d5546902e67052097cb2d07296c642d50a1afc5e44623cb038845df9a32eb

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
