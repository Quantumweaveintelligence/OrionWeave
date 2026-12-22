#!/bin/sh
set -eu

# Enforce passive-only execution: reject standalone -a (alpha/active rules).
# Whole-token match so -api / -config api.* inside -z values are not rejected.
for arg in "$@"; do
  case "$arg" in
    -a|-j|--ajax|--ajax-spider)
      echo "error: forbidden flag $arg (alpha/active/ajax scan rules disabled)" >&2
      exit 2
      ;;
  esac
done

CA_PEM="/etc/orionweave/ca.pem"
if [ ! -r "$CA_PEM" ]; then
  echo "error: missing or unreadable ephemeral CA at $CA_PEM" >&2
  exit 2
fi

if [ -z "${ORIONWEAVE_REPORT_NONCE:-}" ]; then
  echo "error: ORIONWEAVE_REPORT_NONCE is required" >&2
  exit 2
fi

CACERTS_SRC="${JAVA_HOME:-/usr/lib/jvm/java-17-openjdk-amd64}/lib/security/cacerts"
if [ ! -r "$CACERTS_SRC" ]; then
  echo "error: missing base JVM cacerts at $CACERTS_SRC" >&2
  exit 2
fi

CACERTS_TMP="/tmp/orionweave-cacerts"
cp "$CACERTS_SRC" "$CACERTS_TMP"
chmod 0600 "$CACERTS_TMP"

keytool -importcert -noprompt -trustcacerts \
  -alias orionweave-proxy-ca \
  -file "$CA_PEM" \
  -keystore "$CACERTS_TMP" \
  -storepass changeit >/dev/null

# Also append ephemeral CA to a temporary OpenSSL bundle for Python/curl clients inside ZAP.
SSL_BUNDLE_TMP="/tmp/orionweave-ca-bundle.crt"
if [ -r /etc/ssl/certs/ca-certificates.crt ]; then
  cat /etc/ssl/certs/ca-certificates.crt "$CA_PEM" > "$SSL_BUNDLE_TMP"
else
  cp "$CA_PEM" "$SSL_BUNDLE_TMP"
fi
chmod 0600 "$SSL_BUNDLE_TMP"

export SSL_CERT_FILE="$SSL_BUNDLE_TMP"
export REQUESTS_CA_BUNDLE="$SSL_BUNDLE_TMP"

# zap-baseline.py writes ~/zap.yaml and zap.sh writes ~/.ZAP under --read-only.
ZAP_HOME_TMP="/tmp/zap-home"
mkdir -p "$ZAP_HOME_TMP/.ZAP"
if [ -d /home/zap/.ZAP ]; then
  cp -a /home/zap/.ZAP/. "$ZAP_HOME_TMP/.ZAP/" 2>/dev/null || true
fi
if [ -d /home/zap/.ZAP_D ]; then
  cp -a /home/zap/.ZAP_D "$ZAP_HOME_TMP/.ZAP_D" 2>/dev/null || true
fi
export HOME="$ZAP_HOME_TMP"
export JAVA_TOOL_OPTIONS="-Duser.home=${ZAP_HOME_TMP} -Djavax.net.ssl.trustStore=${CACERTS_TMP} -Djavax.net.ssl.trustStorePassword=changeit"

set +e
/zap/zap-baseline.py "$@"
rc=$?
set -e

REPORT_PATH="/zap/wrk/report.json"
if [ -f "$REPORT_PATH" ]; then
  printf '@@ORIONWEAVE_REPORT_%s_BEGIN@@\n' "$ORIONWEAVE_REPORT_NONCE"
  cat "$REPORT_PATH"
  printf '\n@@ORIONWEAVE_REPORT_%s_END@@\n' "$ORIONWEAVE_REPORT_NONCE"
fi

exit "$rc"
