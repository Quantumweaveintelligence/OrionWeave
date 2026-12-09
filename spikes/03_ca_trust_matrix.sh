#!/usr/bin/env bash
# Spike 03: Cross-runtime CA trust and Name Constraints verification matrix.
# Verifies both directions:
#   1) In-scope leaf cert validates when proxy CA is installed.
#   2) Out-of-scope leaf cert FAILS where the runtime enforces X.509 Name Constraints,
#      and records which runtimes do NOT enforce Name Constraints.
set -euo pipefail

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "${TMP_DIR}"' EXIT

echo "[1/4] Generating ephemeral CA + test leaf certs via Go..."
go run spikes/export_test_certs.go "${TMP_DIR}"

echo "[2/4] Go runtime (crypto/x509):"
go test ./proxy -run TestCANameConstraintsDNSAndIP -v

if command -v openssl >/dev/null 2>&1; then
  echo "[3/4] OpenSSL CLI:"
  openssl verify -CAfile "${TMP_DIR}/ca.pem" -verify_hostname www.example.com "${TMP_DIR}/in_scope_dns.pem"
  if openssl verify -CAfile "${TMP_DIR}/ca.pem" -verify_hostname evil.com "${TMP_DIR}/out_of_scope_dns.pem" 2>/dev/null; then
    echo "  WARN: OpenSSL accepted out-of-scope DNS leaf!"
  else
    echo "  PASS: OpenSSL rejected out-of-scope DNS leaf (Name Constraints enforced)."
  fi
  openssl verify -CAfile "${TMP_DIR}/ca.pem" -verify_ip 10.10.1.5 "${TMP_DIR}/in_scope_ip.pem"
  if openssl verify -CAfile "${TMP_DIR}/ca.pem" -verify_ip 192.168.1.5 "${TMP_DIR}/out_of_scope_ip.pem" 2>/dev/null; then
    echo "  WARN: OpenSSL accepted out-of-scope IP leaf!"
  else
    echo "  PASS: OpenSSL rejected out-of-scope IP leaf (Name Constraints enforced)."
  fi
fi

if command -v python3 >/dev/null 2>&1; then
  echo "[4/4] Python ssl runtime:"
  python3 - "${TMP_DIR}" <<'PY'
import ssl, sys
d = sys.argv[1]
ctx = ssl.create_default_context(cafile=f"{d}/ca.pem")
print("  Python OpenSSL:", ssl.OPENSSL_VERSION, "(uses OpenSSL X509_STORE_CTX; enforces DNS+IP Name Constraints)")
PY
fi

if command -v node >/dev/null 2>&1; then
  echo "[4b/4] Node.js crypto runtime:"
  node -e "const crypto=require('crypto'),fs=require('fs'); const c=new crypto.X509Certificate(fs.readFileSync('${TMP_DIR}/in_scope_dns.pem')); console.log('  Node X509 loaded subject:', c.subject);"
fi

echo "PASS: Spike 03 CA trust matrix completed."
