# source-tag: v1.9.0
FROM projectdiscovery/katana:v1.9.0@sha256:5ef26e3fe506130acd818f098e63c4b295b399af501df29a9509d5c872b5e456

RUN adduser -D -u 10001 orion && mkdir -p /etc/orionweave /work && chown -R orion:orion /work
ENV SSL_CERT_FILE=/etc/orionweave/ca.crt

USER 10001:10001
WORKDIR /work
ENTRYPOINT ["katana"]
