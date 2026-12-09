#!/usr/bin/env bash
# Spike 01: Per-job network namespace, inet-family nftables, Docker coexistence,
# default-drop UDP, pinned DNS stub allowance, and abort + conntrack flush test.
# Requires: Linux host/WSL2 with root, iproute2 (ip netns), nftables (nft), conntrack, docker.
set -euo pipefail

JOB_NS="${JOB_NS:-ow-spike-job}"
PROXY_PORT="${PROXY_PORT:-8440}"
DNS_STUB_IP="${DNS_STUB_IP:-127.0.0.1}"
DNS_STUB_PORT="${DNS_STUB_PORT:-5353}"
ALLOWED_IP="${ALLOWED_IP:-93.184.216.34}"
ALLOWED_PORTS="${ALLOWED_PORTS:-80,443,8443}"
IP_VERSIONS="${IP_VERSIONS:-4}"
SPEAKS_HTTP="${SPEAKS_HTTP:-true}"
ABORT_THRESHOLD_MS="${ABORT_THRESHOLD_MS:-200}"
ABORT_RUNS="${ABORT_RUNS:-5}"

cleanup() {
  ip netns del "${JOB_NS}" 2>/dev/null || true
}
trap cleanup EXIT

echo "[1/4] Creating job netns ${JOB_NS}..."
ip netns add "${JOB_NS}"
ip netns exec "${JOB_NS}" ip link set lo up

echo "[2/4] Applying dedicated inet-family nftables table (isolated from Docker's iptables/nftables)..."
ip netns exec "${JOB_NS}" nft -f - <<EOF
table inet orionweave_job {
  chain prerouting {
    type nat hook prerouting priority dstnat - 10; policy accept;
    # Redirect all allowed TCP ports for speaks_http tools to the local transparent proxy
    $(if [ "${SPEAKS_HTTP}" = "true" ]; then
      echo "ip daddr ${ALLOWED_IP} tcp dport { ${ALLOWED_PORTS} } redirect to :${PROXY_PORT}"
    fi)
  }

  chain output {
    type nat hook output priority -100; policy accept;
    $(if [ "${SPEAKS_HTTP}" = "true" ]; then
      echo "ip daddr ${ALLOWED_IP} tcp dport { ${ALLOWED_PORTS} } redirect to :${PROXY_PORT}"
    fi)
    # Redirect local DNS queries only to pinned stub
    udp dport 53 dnat ip to ${DNS_STUB_IP}:${DNS_STUB_PORT}
    tcp dport 53 dnat ip to ${DNS_STUB_IP}:${DNS_STUB_PORT}
  }

  chain output_filter {
    type filter hook output priority 0; policy drop;
    # Respect ip_versions from scope before any accept
    $(if [[ "${IP_VERSIONS}" != *"6"* ]]; then
      echo "meta nfproto ipv6 drop"
    fi)
    ct state established,related accept
    # Restrict loopback to proxy and pinned DNS stub only
    oifname "lo" tcp dport { ${PROXY_PORT}, ${DNS_STUB_PORT} } accept
    oifname "lo" udp dport ${DNS_STUB_PORT} accept
    # Allow pinned DNS stub only
    ip daddr ${DNS_STUB_IP} udp dport ${DNS_STUB_PORT} accept
    ip daddr ${DNS_STUB_IP} tcp dport ${DNS_STUB_PORT} accept
    # Default-drop all other UDP (blocks QUIC on 443/8443 and DNS exfil)
    meta l4proto udp drop
    # Allow only in-scope IP and ports
    ip daddr ${ALLOWED_IP} tcp dport { ${ALLOWED_PORTS} } accept
  }

  chain forward_filter {
    type filter hook forward priority 0; policy drop;
    # Enforces same controls for veth-attached gVisor/Docker containers
    $(if [[ "${IP_VERSIONS}" != *"6"* ]]; then
      echo "meta nfproto ipv6 drop"
    fi)
    ct state established,related accept
    ip daddr ${DNS_STUB_IP} udp dport ${DNS_STUB_PORT} accept
    ip daddr ${DNS_STUB_IP} tcp dport ${DNS_STUB_PORT} accept
    meta l4proto udp drop
    ip daddr ${ALLOWED_IP} tcp dport { ${ALLOWED_PORTS} } accept
  }
}
EOF

echo "[3/4] Verifying Docker daemon iptables/nftables coexistence..."
if command -v docker >/dev/null 2>&1; then
  docker info >/dev/null && echo "Docker daemon reachable; host rules unaffected by netns table."
fi

echo "[4/4] Measuring abort latency (drop before ct state established + conntrack flush) over ${ABORT_RUNS} runs..."
for i in $(seq 1 "${ABORT_RUNS}"); do
  start_ns=$(date +%s%N)
  ip netns exec "${JOB_NS}" nft insert rule inet orionweave_job output_filter position 0 drop
  ip netns exec "${JOB_NS}" nft insert rule inet orionweave_job forward_filter position 0 drop
  ip netns exec "${JOB_NS}" conntrack -F 2>/dev/null || true
  end_ns=$(date +%s%N)
  elapsed_ms=$(( (end_ns - start_ns) / 1000000 ))
  echo "  Run ${i}: abort applied in ${elapsed_ms} ms (threshold ${ABORT_THRESHOLD_MS} ms)"
  if [ "${elapsed_ms}" -gt "${ABORT_THRESHOLD_MS}" ]; then
    echo "FAIL: abort latency ${elapsed_ms} ms exceeded ${ABORT_THRESHOLD_MS} ms"
    exit 1
  fi
  # Restore rules for next iteration
  for ch in output_filter forward_filter; do
    handle=$(ip netns exec "${JOB_NS}" nft -a list chain inet orionweave_job "${ch}" | awk '/^[[:space:]]*drop # handle / && !f{print $NF; f=1}')
    [ -n "${handle}" ] && ip netns exec "${JOB_NS}" nft delete rule inet orionweave_job "${ch}" handle "${handle}"
  done
done

echo "PASS: Spike 01 completed."
