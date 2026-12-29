#!/bin/sh
set -eu

validate_zap_z_arg() {
  zval="$1"
  if [ -z "$zval" ]; then
    echo "error: empty ZAP -z value" >&2
    exit 2
  fi
  case "$zval" in
    *\"*|*\'*|*\`*|*\;*|*\$*|*\|*|*\&*)
      echo "error: forbidden character in ZAP -z value" >&2
      exit 2
      ;;
  esac
  old_ifs="$IFS"
  IFS=$(printf ' \t\nx')
  IFS="${IFS%x}"
  set -f
  # Word-split on whitespace only (globbing disabled by set -f).
  set -- $zval
  set +f
  IFS="$old_ifs"
  if [ "$#" -lt 2 ] || [ $(($# % 2)) -ne 0 ]; then
    echo "error: ZAP -z must contain -config key=value pairs" >&2
    exit 2
  fi
  seen_keys=" "
  while [ "$#" -ge 2 ]; do
    flag="$1"
    kv="$2"
    shift 2
    if [ "$flag" != "-config" ]; then
      echo "error: forbidden ZAP -z token $flag (only -config allowed)" >&2
      exit 2
    fi
    case "$kv" in
      *=*)
        key="${kv%%=*}"
        val="${kv#*=}"
        ;;
      *)
        echo "error: invalid ZAP -z -config entry $kv" >&2
        exit 2
        ;;
    esac
    if [ -z "$key" ] || [ -z "$val" ]; then
      echo "error: invalid ZAP -z -config entry $kv" >&2
      exit 2
    fi
    case "$seen_keys" in
      *" $key "*)
        echo "error: duplicate ZAP -z -config key $key" >&2
        exit 2
        ;;
    esac
    seen_keys="${seen_keys}${key} "
    case "$key=$val" in
      ajaxSpider.enabled=false|api.addrs.addr.name=127.0.0.1|api.addrs.addr.regex=false|api.disablekey=true)
        ;;
      spider.maxChildren=*)
        case "$val" in
          ''|*[!0-9]*|????*)
            echo "error: forbidden ZAP -z -config option $key=$val" >&2
            exit 2
            ;;
        esac
        if [ "$val" -lt 1 ] || [ "$val" -gt 500 ]; then
          echo "error: forbidden ZAP -z -config option $key=$val" >&2
          exit 2
        fi
        ;;
      spider.maxDepth=*)
        case "$val" in
          ''|*[!0-9]*|????*)
            echo "error: forbidden ZAP -z -config option $key=$val" >&2
            exit 2
            ;;
        esac
        if [ "$val" -lt 1 ] || [ "$val" -gt 5 ]; then
          echo "error: forbidden ZAP -z -config option $key=$val" >&2
          exit 2
        fi
        ;;
      *)
        echo "error: forbidden ZAP -z -config option $key=$val" >&2
        exit 2
        ;;
    esac
  done
}

# Enforce passive-only execution: reject standalone -a (alpha/active rules),
# clustered short flags (getopt -dz / -da / -dj), duplicate -z, and validate -z values.
expect_z=0
seen_z=0
for arg in "$@"; do
  if [ "$expect_z" -eq 1 ]; then
    validate_zap_z_arg "$arg"
    expect_z=0
    continue
  fi
  case "$arg" in
    -a|-j|--ajax|--ajax-spider)
      echo "error: forbidden flag $arg (alpha/active/ajax scan rules disabled)" >&2
      exit 2
      ;;
    -z)
      if [ "$seen_z" -eq 1 ]; then
        echo "error: duplicate ZAP -z flag" >&2
        exit 2
      fi
      seen_z=1
      expect_z=1
      ;;
    -z=*)
      if [ "$seen_z" -eq 1 ]; then
        echo "error: duplicate ZAP -z flag" >&2
        exit 2
      fi
      seen_z=1
      validate_zap_z_arg "${arg#-z=}"
      ;;
    -z?*)
      if [ "$seen_z" -eq 1 ]; then
        echo "error: duplicate ZAP -z flag" >&2
        exit 2
      fi
      seen_z=1
      validate_zap_z_arg "${arg#-z}"
      ;;
    --)
      ;;
    --?*)
      echo "error: forbidden long flag $arg" >&2
      exit 2
      ;;
    -??*)
      echo "error: forbidden clustered short flag $arg" >&2
      exit 2
      ;;
  esac
done
if [ "$expect_z" -eq 1 ]; then
  echo "error: missing value for -z" >&2
  exit 2
fi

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
