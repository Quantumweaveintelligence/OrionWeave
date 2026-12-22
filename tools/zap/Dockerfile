# syntax=docker/dockerfile:1.7
# source-tag: stable

FROM ghcr.io/zaproxy/zaproxy@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c

USER root

RUN mkdir -p /etc/orionweave /zap/wrk /home/zap/.ZAP \
 && printf '%s\n' '-Xmx768m' > /home/zap/.ZAP/.ZAP_JVM.properties \
 && chown -R 1000:1000 /zap/wrk /home/zap/.ZAP \
 && chmod 0700 /zap/wrk

COPY --chown=root:root ca-wrapper.sh /usr/local/bin/ca-wrapper.sh
RUN chmod 0555 /usr/local/bin/ca-wrapper.sh

USER 1000:1000
WORKDIR /zap
ENTRYPOINT ["/usr/local/bin/ca-wrapper.sh"]
