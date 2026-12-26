FROM python:3.12-slim-bookworm@sha256:632b142d1919e68b62ff253ce73cec78dc0ea7ae7809f096f50e36311ac3d0b2

ENV DEBIAN_FRONTEND=noninteractive \
    PLAYWRIGHT_BROWSERS_PATH=/opt/pw-browsers

RUN apt-get update && apt-get install -y --no-install-recommends \
    libnss3-tools \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir playwright==1.51.0 \
    && playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/*

RUN useradd -m -u 10001 -s /usr/sbin/nologin orion \
    && chmod -R a+rX /opt/pw-browsers

COPY capture.py /usr/local/bin/capture.py
RUN chmod 0755 /usr/local/bin/capture.py

USER orion
ENV HOME=/tmp
ENTRYPOINT ["python3", "/usr/local/bin/capture.py"]
