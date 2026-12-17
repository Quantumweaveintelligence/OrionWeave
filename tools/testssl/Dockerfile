# source-tag: 3.21
FROM alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab

ARG TESTSSL_COMMIT=4f17be931a9d60f3f987975aea8221f1a8eaf7aa
ARG TESTSSL_TAR_SHA256=e1daa4b9136825d32e77a70cfc08faf95852a1862732e52b7bc1f6dd6d6f6c30

RUN apk add --no-cache bash ca-certificates coreutils curl procps openssl \
    && curl -fsSL "https://codeload.github.com/testssl/testssl.sh/tar.gz/${TESTSSL_COMMIT}" -o /tmp/testssl.tar.gz \
    && echo "${TESTSSL_TAR_SHA256}  /tmp/testssl.tar.gz" | sha256sum -c - \
    && mkdir -p /opt/testssl \
    && tar -xzf /tmp/testssl.tar.gz -C /opt/testssl --strip-components=1 \
    && rm -f /tmp/testssl.tar.gz \
    && adduser -D -u 10001 orion \
    && mkdir -p /work && chown -R orion:orion /work

COPY run_testssl.sh /usr/local/bin/run_testssl.sh
RUN chmod 0755 /usr/local/bin/run_testssl.sh

USER 10001:10001
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/run_testssl.sh"]
