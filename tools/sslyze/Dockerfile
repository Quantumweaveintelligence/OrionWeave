# source-tag: 3.12-slim
FROM python:3.12-slim@sha256:df5f432ededef71dda688441d1e57f631b2427541ac6cce5cf65da41745d3f76

COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir --require-hashes --only-binary=:all: -r /tmp/requirements.txt \
    && rm -f /tmp/requirements.txt \
    && useradd -u 10001 -m -s /usr/sbin/nologin orion \
    && mkdir -p /work && chown -R orion:orion /work

USER 10001:10001
WORKDIR /work
ENTRYPOINT ["sslyze"]
