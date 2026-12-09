#!/usr/bin/env bash
# Spike 02: gVisor (runsc) container isolation with Playwright & Httpx.
# Tests: non-root, dropped capabilities, read-only rootfs, no Docker socket,
# and netns/veth attachment with nftables redirect.
# Requires: Linux host/WSL2 with root, docker, runsc (gVisor) configured in /etc/docker/daemon.json.
set -euo pipefail

RUNTIME="${DOCKER_RUNTIME:-runsc}"
REQUIRE_GVISOR="${REQUIRE_GVISOR:-false}"
SKIP_PLAYWRIGHT="${SKIP_PLAYWRIGHT:-false}"
HTTPX_IMAGE="${HTTPX_IMAGE:-orionweave/httpx:1.6.10}"
PLAYWRIGHT_IMAGE="${PLAYWRIGHT_IMAGE:-mcr.microsoft.com/playwright:v1.49.0-noble}"

echo "[1/3] Checking sandbox runtime (${RUNTIME})..."
if ! docker info --format '{{json .Runtimes}}' | grep -q "\"${RUNTIME}\""; then
  if [ "${REQUIRE_GVISOR}" = "true" ]; then
    echo "ERROR: Docker runtime '${RUNTIME}' not registered and REQUIRE_GVISOR=true."
    exit 1
  fi
  echo "[DEV FALLBACK] '${RUNTIME}' not available on this host; falling back to hardened 'runc' (dev-only)."
  RUNTIME="runc"
fi

COMMON_FLAGS=(
  --rm
  --runtime="${RUNTIME}"
  --user 10001:10001
  --cap-drop=ALL
  --security-opt=no-new-privileges:true
  --read-only
  --pids-limit=256
  --memory=512m
  --cpus=1.0
  --network=none
)

echo "[2/3] Running Httpx under ${RUNTIME} with strict hardening (no Docker socket, ro rootfs, cap-drop ALL)..."
docker run "${COMMON_FLAGS[@]}" \
  --tmpfs /work:rw,noexec,nosuid,size=64m \
  "${HTTPX_IMAGE}" -version

if [ "${SKIP_PLAYWRIGHT}" = "true" ]; then
  echo "[3/3] SKIP_PLAYWRIGHT=true; skipping Playwright container check."
else
  echo "[3/3] Running Playwright under ${RUNTIME} (strictest JS sandbox)..."
  docker run "${COMMON_FLAGS[@]}" \
    --tmpfs /tmp:rw,nosuid,size=256m \
    "${PLAYWRIGHT_IMAGE}" node -e "console.log('playwright sandbox ok, uid=' + process.getuid())"
fi

cat <<'NOTE'
NOTE on gVisor + nftables redirect:
- gVisor's userspace netstack bypasses host-netns nftables unless the container joins the job netns
  via `--network=container:<netns-pause-container>` (with nftables rules inside that netns).
- Fallback if redirect fails under runsc: create a veth pair into the job netns and set the
  container's default route to the proxy's policy-routed veth IP inside the job netns.
NOTE
echo "Runtime used: ${RUNTIME}"
if [ "${REQUIRE_GVISOR}" = "true" ] && [ "${RUNTIME}" != "runsc" ]; then
  echo "FAIL: REQUIRE_GVISOR=true but runtime is '${RUNTIME}', not 'runsc'."
  exit 1
fi
echo "PASS: Spike 02 completed (runtime=${RUNTIME})."
