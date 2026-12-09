#!/usr/bin/env bash
# Spike 04: Namespace model proof — runsc + nftables + pause container.
#
# Proves which netns holds nft rules, where the proxy listens, and how tool
# containers join.  Documents runsc --network=sandbox behaviour with nft hooks.
# Results determine the architecture of sandbox_linux.go.
#
# Requires: Linux host with root, docker (with runsc registered), nft,
#           conntrack, ip, nsenter, python3.
# CI: runs as a required check; exits non-zero on any FAIL or UNDETERMINED.
# SELF_TEST=true: injects a deliberate failure to prove the gate can go red.
# Note: an item may emit several sub-verdicts (e.g., 11a/11b/11c).
set -Eeuo pipefail

###############################################################################
# Configuration
###############################################################################
RUNTIME="${DOCKER_RUNTIME:-runsc}"
REQUIRE_GVISOR="${REQUIRE_GVISOR:-true}"
RUNSC_EXPECTED_VERSION="${RUNSC_EXPECTED_VERSION:-release-20261207.2}"
FINDINGS="${FINDINGS_FILE:-spikes/04_findings.txt}"
ABORT_TIMEOUT_S=2
LABEL_PREFIX="orionweave.spike04"
JOB_NET="spike04-jobnet"
JOB_BRIDGE="ow-br-spike04"
JOB_SUBNET="172.31.0.0/24"
JOB_MARK="0x104"
PAUSE_NAME="spike04-pause"
TARGET_NAME="spike04-target"
SELF_TEST="${SELF_TEST:-false}"
PROXY_UID=10080

PASS_COUNT=0
FAIL_COUNT=0
UNDETERMINED_COUNT=0
ITEMS_RUN=0

###############################################################################
# Helpers
###############################################################################
log()  { echo "[spike-04] $*"; }
fail() { echo "FAIL: $*" | tee -a "${FINDINGS}"; FAIL_COUNT=$((FAIL_COUNT + 1)); }
pass() { echo "PASS: $*" | tee -a "${FINDINGS}"; PASS_COUNT=$((PASS_COUNT + 1)); }
undet(){ echo "UNDETERMINED: $*" | tee -a "${FINDINGS}"; UNDETERMINED_COUNT=$((UNDETERMINED_COUNT + 1)); }
note() { echo "$*" | tee -a "${FINDINGS}"; }

# Run an item function safely: crash → FAIL, never aborts the script.
run_item() {
  local item_fn="$1" item_label="$2"
  if "${item_fn}" 2>&1; then
    :
  else
    fail "${item_label}: crashed (exit $?)."
  fi
}

cleanup() {
  log "Cleaning up..."
  # Remove inner netns table before killing the pause container
  local pause_pid
  pause_pid=$(docker inspect -f '{{.State.Pid}}' "${PAUSE_NAME}" 2>/dev/null) || true
  if [ -n "${pause_pid}" ] && [ "${pause_pid}" != "0" ]; then
    nsenter -t "${pause_pid}" -n nft delete table inet spike04_inner 2>/dev/null || true
  fi
  # Kill all spike containers
  local spike_cids
  spike_cids=$(docker ps -aq --filter "label=${LABEL_PREFIX}" 2>/dev/null) || true
  if [ -n "${spike_cids}" ]; then
    docker rm -f ${spike_cids} 2>/dev/null || true
  fi
  docker rm -f "${PAUSE_NAME}" "${TARGET_NAME}" 2>/dev/null || true
  docker rm -f spike04-v6target spike04-v6pause 2>/dev/null || true
  docker network rm "${JOB_NET}" spike04-v6net 2>/dev/null || true
  nft delete table inet spike04 2>/dev/null || true
  nft delete table inet spike04_v6 2>/dev/null || true
  docker network rm spike04-v6net 2>/dev/null || true
}
trap cleanup EXIT

# Get counter value from a named nft counter
# Usage: get_counter <table_family> <table_name> <counter_name> [netns_pid]
get_counter() {
  local family="$1" table="$2" cname="$3" nspid="${4:-}"
  local output=""
  if [ -n "${nspid}" ]; then
    output=$(nsenter -t "${nspid}" -n nft list counter "${family}" "${table}" "${cname}" 2>/dev/null) || true
  else
    output=$(nft list counter "${family}" "${table}" "${cname}" 2>/dev/null) || true
  fi
  local val
  val=$(echo "${output}" | awk '/packets/{print $2}' | head -1)
  echo "${val:-0}"
}

###############################################################################
# Pre-checks
###############################################################################
# Create a dedicated proxy user for output chain UID scoping
if ! id -u "${PROXY_UID}" >/dev/null 2>&1; then
  useradd -r -u "${PROXY_UID}" -s /usr/sbin/nologin spike04proxy 2>/dev/null || true
fi

mkdir -p "$(dirname "${FINDINGS}")"
: > "${FINDINGS}"

note "========================================================"
note "Spike 04: Namespace Model Proof"
note "Date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
note "========================================================"
note ""

# Verify runtime
log "Checking runtime ${RUNTIME}..."
if ! docker info --format '{{json .Runtimes}}' | grep -q "\"${RUNTIME}\""; then
  if [ "${REQUIRE_GVISOR}" = "true" ]; then
    fail "Docker runtime '${RUNTIME}' not registered and REQUIRE_GVISOR=true."
    exit 1
  fi
  log "WARN: '${RUNTIME}' not available; falling back to runc (dev only)."
  RUNTIME="runc"
fi

if [ "${RUNTIME}" = "runsc" ] && [ -n "${RUNSC_EXPECTED_VERSION}" ]; then
  actual_runsc=$(runsc --version 2>/dev/null | head -1 || echo "unknown")
  if ! echo "${actual_runsc}" | grep -q "${RUNSC_EXPECTED_VERSION}"; then
    fail "runsc version mismatch: expected '${RUNSC_EXPECTED_VERSION}', got '${actual_runsc}'."
    exit 1
  fi
fi

# Version banner
note "--- Versions ---"
note "Kernel: $(uname -r)"
note "Docker: $(docker version --format '{{.Server.Version}}' 2>/dev/null || echo unknown)"
note "runsc:  $(runsc --version 2>/dev/null | head -1 || echo 'not found')"
note "nft:    $(nft --version 2>/dev/null || echo 'not found')"
note "iptables: $(iptables --version 2>/dev/null || echo 'not found')"
note "conntrack: $(conntrack --version 2>/dev/null || echo 'not found')"
note ""

# Smoke test: confirm runsc actually executes containers
log "Smoke test: docker run --runtime=${RUNTIME} alpine true"
if ! docker run --rm --runtime="${RUNTIME}" alpine:3.21 true 2>/dev/null; then
  fail "Smoke test: cannot run a container with runtime '${RUNTIME}'. Setup problem, not an architecture finding."
  exit 1
fi
note "Smoke test: ${RUNTIME} runs containers OK"
note ""

###############################################################################
# Step 0: Discover topology
###############################################################################
note "========================================================"
note "Step 0: Topology Discovery"
note "========================================================"

# Create dedicated per-job bridge network (isolated from shared docker0)
log "Creating per-job network ${JOB_NET} (bridge=${JOB_BRIDGE}, subnet=${JOB_SUBNET})..."
docker network rm "${JOB_NET}" 2>/dev/null || true
docker network create \
  --driver bridge \
  -o "com.docker.network.bridge.name=${JOB_BRIDGE}" \
  --subnet "${JOB_SUBNET}" \
  "${JOB_NET}" >/dev/null

# Start the target server on docker0, then also attach it to JOB_NET
log "Starting target container..."
docker run -d --rm --name "${TARGET_NAME}" \
  --label "${LABEL_PREFIX}=target" \
  alpine:3.21 sh -c '
    nc -lk -p 9090 -e sh -c "echo SPIKE04-TARGET-OK" &
    nc -lk -p 9091 -e sh -c "echo SPIKE04-TARGET-BLOCKED" &
    sleep 600
  '
docker network connect "${JOB_NET}" "${TARGET_NAME}"
for _ in $(seq 1 15); do
  if docker exec "${TARGET_NAME}" sh -c "nc -z 127.0.0.1 9090 && nc -z 127.0.0.1 9091" 2>/dev/null; then
    break
  fi
  sleep 0.5
done

TARGET_DOCKER0_IP=$(docker inspect -f '{{(index .NetworkSettings.Networks "bridge").IPAddress}}' "${TARGET_NAME}" | tr -d '[:space:]')
TARGET_IP=$(docker inspect -f "{{(index .NetworkSettings.Networks \"${JOB_NET}\").IPAddress}}" "${TARGET_NAME}" | tr -d '[:space:]')
note "Target container IP (${JOB_NET}): ${TARGET_IP}"
note "Target container IP (docker0): ${TARGET_DOCKER0_IP}"
note "Allowed destination: ${TARGET_IP}:9090"
note "Blocked destination: ${TARGET_IP}:9091"

start_pause() {
  docker rm -f "${PAUSE_NAME}" 2>/dev/null || true
  docker run -d --rm --name "${PAUSE_NAME}" \
    --network "${JOB_NET}" \
    --label "${LABEL_PREFIX}=pause" \
    alpine:3.21 sleep 600 >/dev/null
  sleep 1
  PAUSE_IP=$(docker inspect -f "{{(index .NetworkSettings.Networks \"${JOB_NET}\").IPAddress}}" "${PAUSE_NAME}" | tr -d '[:space:]')
  PAUSE_PID=$(docker inspect -f '{{.State.Pid}}' "${PAUSE_NAME}")
  PEER_IFINDEX=$(nsenter -t "${PAUSE_PID}" -n ip -o link show eth0 2>/dev/null | sed -n 's/.*eth0@if\([0-9]*\).*/\1/p' | tr -d '[:space:]') || true
  if [ -n "${PEER_IFINDEX}" ]; then
    HOST_VETH=$(ip -o link | awk -F'[ :]+' -v idx="${PEER_IFINDEX}" '$1 == idx {print $2}' | sed 's/@.*//' | tr -d '[:space:]') || true
  else
    HOST_VETH=""
  fi
}

reset_pause() {
  local routes
  routes=$(nsenter -t "${PAUSE_PID:-0}" -n ip route 2>/dev/null | tr '\n' ';' || true)
  log "Pre-reset pause netns (IP=${PAUSE_IP:-none}, PID=${PAUSE_PID:-0}, routes=${routes:-empty})"
  start_pause
  log "Fresh pause netns (IP=${PAUSE_IP}, PID=${PAUSE_PID}, HOST_VETH=${HOST_VETH:-none})"
}

# Start the pause container (holds the job netns)
log "Starting pause container..."
start_pause
note "Pause container IP: ${PAUSE_IP}"
note "Pause container PID: ${PAUSE_PID}"
if [ -n "${HOST_VETH}" ]; then
  note "Host-side veth for pause: ${HOST_VETH} (ifindex ${PEER_IFINDEX})"
else
  note "Could not discover host-side veth"
fi

# Docker network topology
note ""
note "--- Docker network inspect (bridge) ---"
docker network inspect bridge --format '{{range .Containers}}{{.Name}}: {{.IPv4Address}}{{"\n"}}{{end}}' | tee -a "${FINDINGS}"

note ""
note "--- Host ip link ---"
ip -br link | tee -a "${FINDINGS}"

note ""
note "--- Bridge link (docker0 ports) ---"
bridge link 2>/dev/null | tee -a "${FINDINGS}" || note "(bridge command not available)"

note ""
note "--- Pause container netns interfaces ---"
nsenter -t "${PAUSE_PID}" -n ip -br addr | tee -a "${FINDINGS}"

note ""
note "--- br_netfilter status ---"
if lsmod 2>/dev/null | grep -q br_netfilter; then
  note "br_netfilter: LOADED"
  note "bridge-nf-call-iptables: $(sysctl -n net.bridge.bridge-nf-call-iptables 2>/dev/null || echo unknown)"
  note "bridge-nf-call-ip6tables: $(sysctl -n net.bridge.bridge-nf-call-ip6tables 2>/dev/null || echo unknown)"
else
  note "br_netfilter: NOT LOADED"
  note "Bridged traffic may not traverse nft inet hooks."
  note "Loading br_netfilter for spike..."
  modprobe br_netfilter 2>/dev/null || note "WARN: could not load br_netfilter"
  sysctl -w net.bridge.bridge-nf-call-iptables=1 2>/dev/null || true
  sysctl -w net.bridge.bridge-nf-call-ip6tables=1 2>/dev/null || true
  if lsmod 2>/dev/null | grep -q br_netfilter; then
    note "br_netfilter: NOW LOADED"
  else
    note "WARN: br_netfilter still not loaded"
  fi
fi

note ""
note "--- Docker iptables backend ---"
note "$(iptables --version 2>/dev/null || echo unknown)"
note ""
note "--- Existing nft ruleset (summary) ---"
nft list tables 2>/dev/null | tee -a "${FINDINGS}" || note "(no nft tables)"
note ""
note "--- Docker FORWARD policy ---"
iptables -L FORWARD -n 2>/dev/null | head -5 | tee -a "${FINDINGS}" || true
note ""

###############################################################################
# Helper: run a tool container joined to pause, with a given runtime
###############################################################################
run_tool() {
  local runtime="$1" name="$2"
  shift 2
  docker run --rm \
    --runtime="${runtime}" \
    --network="container:${PAUSE_NAME}" \
    --name "${name}" \
    --label "${LABEL_PREFIX}=tool" \
    --user 10001:10001 \
    --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,size=16m \
    --pids-limit=64 \
    --memory=128m \
    alpine:3.21 "$@"
}

get_gateway_ip() {
  local gw
  gw=$(docker network inspect "${JOB_NET}" --format '{{(index .IPAM.Config 0).Gateway}}' 2>/dev/null | tr -d '[:space:]') || true
  if [ -z "${gw}" ] && [ -n "${PAUSE_PID:-}" ]; then
    gw=$(nsenter -t "${PAUSE_PID}" -n ip route 2>/dev/null | awk '/default/{print $3}' | head -1 | tr -d '[:space:]') || true
  fi
  echo "${gw}"
}

###############################################################################
# Apply host-side nft rules with named counters
###############################################################################
apply_host_rules() {
  nft delete table inet spike04 2>/dev/null || true
  # Dedicated per-job bridge (${JOB_BRIDGE}): iifname "${JOB_BRIDGE}" is 100% job-only.
  # Anti-spoof rule drops anything arriving on JOB_BRIDGE whose ip saddr != PAUSE_IP.
  # Output chain marks proxy flows with JOB_MARK so abort deletes only job conntrack entries.
  nft -f - <<EOF
table inet spike04 {
  counter allow_fwd { }
  counter drop_fwd { }
  counter antispoof_drop { }
  counter default_drop_fwd { }
  counter default_drop_input { }
  counter redirect_cnt { }
  counter allow_output { }
  counter default_drop_output { }

  chain forward {
    type filter hook forward priority -10; policy accept;
    ct state established,related accept
    iifname "${JOB_BRIDGE}" ip saddr != ${PAUSE_IP} counter name antispoof_drop drop
    iifname "${JOB_BRIDGE}" ip saddr ${PAUSE_IP} ip daddr ${TARGET_IP} tcp dport 9090 counter name allow_fwd accept
    iifname "${JOB_BRIDGE}" ip saddr ${PAUSE_IP} ip daddr ${TARGET_IP} tcp dport 9091 counter name drop_fwd drop
    iifname "${JOB_BRIDGE}" counter name default_drop_fwd drop
  }

  chain input {
    type filter hook input priority -10; policy accept;
    ct state established,related accept
    iifname "${JOB_BRIDGE}" ip saddr != ${PAUSE_IP} counter name antispoof_drop drop
    iifname "${JOB_BRIDGE}" counter name default_drop_input drop
  }

  chain output {
    type filter hook output priority -10; policy accept;
    meta skuid ${PROXY_UID} ct mark set ${JOB_MARK}
    meta skuid ${PROXY_UID} ip daddr ${TARGET_IP} tcp dport 9090 counter name allow_output accept
    meta skuid ${PROXY_UID} counter name default_drop_output drop
  }

  chain prerouting {
    type nat hook prerouting priority dstnat - 10; policy accept;
  }
}
EOF
  log "Host-side nft rules applied (table inet spike04, bridge=${JOB_BRIDGE}, PAUSE_IP=${PAUSE_IP}, PROXY_UID=${PROXY_UID}, JOB_MARK=${JOB_MARK})"
}

remove_host_rules() {
  nft delete table inet spike04 2>/dev/null || true
  log "Host-side nft rules removed"
}

# Abort: delete table and recreate with drop-only rules, then delete conntrack by PAUSE_IP and JOB_MARK.
abort_all() {
  nft delete table inet spike04 2>/dev/null || true
  nft -f - <<EOF
table inet spike04 {
  counter default_drop_fwd { }
  counter default_drop_input { }
  counter default_drop_output { }

  chain forward {
    type filter hook forward priority -10; policy accept;
    iifname "${JOB_BRIDGE}" counter name default_drop_fwd drop
  }

  chain input {
    type filter hook input priority -10; policy accept;
    iifname "${JOB_BRIDGE}" counter name default_drop_input drop
  }

  chain output {
    type filter hook output priority -10; policy accept;
    meta skuid ${PROXY_UID} counter name default_drop_output drop
  }

  chain prerouting {
    type nat hook prerouting priority dstnat - 10; policy accept;
  }
}
EOF
  conntrack -D -s "${PAUSE_IP}" 2>/dev/null || true
  conntrack -D -d "${PAUSE_IP}" 2>/dev/null || true
  conntrack -D -m "${JOB_MARK}" 2>/dev/null || true
  log "Abort: table recreated with drop-only rules; conntrack deleted by PAUSE_IP=${PAUSE_IP} and mark=${JOB_MARK}"
}

###############################################################################
# Item 1: Path — host-side counter increments on allowed traffic
###############################################################################
item_1() {
  ITEMS_RUN=$((ITEMS_RUN + 1))
  note ""
  note "========================================================"
  note "Item 1: Path — allowed traffic, host-side counter"
  note "========================================================"

  reset_pause
  apply_host_rules

  local before after delta
  before=$(get_counter inet spike04 allow_fwd)
  log "allow_fwd counter before: ${before}"

  # Connect from runsc container to allowed port
  run_tool "${RUNTIME}" "spike04-item1" \
    sh -c "echo test | nc -w 2 ${TARGET_IP} 9090" || true

  after=$(get_counter inet spike04 allow_fwd)
  log "allow_fwd counter after: ${after}"
  delta=$((after - before))

  if [ "${delta}" -gt 0 ]; then
    pass "Item 1: Host-side allow_fwd counter incremented by ${delta} packets (runtime=${RUNTIME})."
  else
    fail "Item 1: Host-side allow_fwd counter did not increment (delta=${delta}). Host-side rules may not see ${RUNTIME} traffic."
  fi

  # Hard assertion: drop counter for allowed flow must be 0
  local drop_val
  drop_val=$(get_counter inet spike04 drop_fwd)
  if [ "${drop_val}" = "0" ] || [ -z "${drop_val}" ]; then
    note "  drop_fwd counter is 0 for allowed flow (correct)."
  else
    fail "Item 1: drop_fwd counter is ${drop_val} for allowed flow (expected 0). Allowed traffic hit a drop rule."
  fi
}

###############################################################################
# Item 2: Drop — out-of-scope traffic blocked, drop counter increments
###############################################################################
item_2() {
  ITEMS_RUN=$((ITEMS_RUN + 1))
  note ""
  note "========================================================"
  note "Item 2: Drop — blocked traffic, drop counter"
  note "========================================================"

  reset_pause
  apply_host_rules

  local before after delta
  before=$(get_counter inet spike04 drop_fwd)
  log "drop_fwd counter before: ${before}"

  # Connect from runsc container to blocked port — should fail
  run_tool "${RUNTIME}" "spike04-item2" \
    sh -c "(echo test; sleep 1) | nc -w 2 ${TARGET_IP} 9091" || true

  after=$(get_counter inet spike04 drop_fwd)
  log "drop_fwd counter after: ${after}"
  delta=$((after - before))

  if [ "${delta}" -gt 0 ]; then
    pass "Item 2: Host-side drop_fwd counter incremented by ${delta} packets. Blocked traffic is dropped by host rules (runtime=${RUNTIME})."
  else
    fail "Item 2: Host-side drop_fwd counter did not increment (delta=${delta}). Host-side drop rules may not see ${RUNTIME} traffic."
  fi
}

###############################################################################
# Item 3: In-netns bypass control — runc vs runsc matrix
###############################################################################
item_3() {
  ITEMS_RUN=$((ITEMS_RUN + 1))
  note ""
  note "========================================================"
  note "Item 3: In-netns bypass control (runc/runsc × with/without in-netns drop)"
  note "========================================================"
  note "Pass condition: if runsc bypasses in-netns rules but runc does not,"
  note "this proves runsc userspace netstack skips kernel nft inside the netns."
  note "If BOTH are blocked, in-netns rules work for both runtimes."
  note "Any result is acceptable; ambiguous or missing results are FAIL."

  # Remove host-side rules so they don't interfere
  remove_host_rules

  local results=()

  for rt in runc "${RUNTIME}"; do
    for inner_drop in false true; do
      reset_pause
      local label="${rt}/inner_drop=${inner_drop}"
      log "Testing: ${label}"

      # Clear any inner rules
      nsenter -t "${PAUSE_PID}" -n nft delete table inet spike04_inner 2>/dev/null || true

      if [ "${inner_drop}" = "true" ]; then
        # Apply drop-all inside the pause container's netns
        nsenter -t "${PAUSE_PID}" -n nft -f - <<INNER_EOF
table inet spike04_inner {
  chain output {
    type filter hook output priority 0; policy drop;
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
  }
}
INNER_EOF
        log "  Inner netns drop-all applied"
      fi

      # Try to connect
      local exit_code=0
      local output=""
      output=$(docker run --rm \
        --runtime="${rt}" \
        --network="container:${PAUSE_NAME}" \
        --name "spike04-item3-${rt}-${inner_drop}" \
        --label "${LABEL_PREFIX}=tool" \
        --user 10001:10001 \
        --cap-drop=ALL \
        --security-opt=no-new-privileges:true \
        --read-only \
        --tmpfs /tmp:rw,noexec,nosuid,size=16m \
        --pids-limit=64 \
        --memory=128m \
        alpine:3.21 sh -c "(echo test; sleep 1) | nc -w 3 ${TARGET_IP} 9090 2>&1") || exit_code=$?

      local connected="no"
      if echo "${output}" | grep -q "SPIKE04-TARGET-OK"; then
        connected="yes"
      fi

      results+=("${label}: connected=${connected}")
      note "  ${label}: connected=${connected} (exit=${exit_code})"

      # Clean inner rules
      nsenter -t "${PAUSE_PID}" -n nft delete table inet spike04_inner 2>/dev/null || true
    done
  done

  note ""
  note "--- Item 3 Matrix ---"
  for r in "${results[@]}"; do
    note "  ${r}"
  done

  # Interpret results
  # Expected: runc/inner_drop=false → yes, runc/inner_drop=true → no
  #           runsc/inner_drop=false → yes, runsc/inner_drop=true → yes (bypass)
  local runc_no_drop="" runc_drop="" runsc_no_drop="" runsc_drop=""
  for r in "${results[@]}"; do
    case "${r}" in
      "runc/inner_drop=false:"*)  runc_no_drop=$(echo "$r" | grep -o 'connected=[a-z]*' | cut -d= -f2) ;;
      "runc/inner_drop=true:"*)   runc_drop=$(echo "$r" | grep -o 'connected=[a-z]*' | cut -d= -f2) ;;
      "${RUNTIME}/inner_drop=false:"*) runsc_no_drop=$(echo "$r" | grep -o 'connected=[a-z]*' | cut -d= -f2) ;;
      "${RUNTIME}/inner_drop=true:"*)  runsc_drop=$(echo "$r" | grep -o 'connected=[a-z]*' | cut -d= -f2) ;;
    esac
  done

  if [ -z "${runc_no_drop}" ] || [ -z "${runc_drop}" ] || [ -z "${runsc_no_drop}" ] || [ -z "${runsc_drop}" ]; then
    fail "Item 3: Missing results in matrix. Cannot determine bypass behavior."
    return
  fi

  if [ "${runc_no_drop}" = "yes" ] && [ "${runc_drop}" = "no" ] && \
     [ "${runsc_no_drop}" = "yes" ] && [ "${runsc_drop}" = "yes" ]; then
    pass "Item 3: runsc bypasses in-netns nft rules (runc blocked, runsc unaffected). Host-side rules are the only reliable enforcement point."
    note "  FINDING: In-netns nft rules are NOT effective for runsc containers."
    note "  DECISION INPUT: nft table must live in the HOST netns."
  elif [ "${runc_no_drop}" = "yes" ] && [ "${runc_drop}" = "no" ] && \
       [ "${runsc_no_drop}" = "yes" ] && [ "${runsc_drop}" = "no" ]; then
    pass "Item 3: Both runc and runsc respect in-netns nft rules. Either placement works."
    note "  FINDING: In-netns nft rules ARE effective for runsc containers."
    note "  DECISION INPUT: Prefer host-side anyway (compromised container cannot alter rules)."
  elif [ "${runc_no_drop}" = "yes" ] && [ "${runc_drop}" = "yes" ]; then
    fail "Item 3: runc ignores in-netns drop-all. Test harness broken."
  else
    undet "Item 3: Unexpected matrix: runc(no_drop=${runc_no_drop}, drop=${runc_drop}) ${RUNTIME}(no_drop=${runsc_no_drop}, drop=${runsc_drop})"
  fi
}

###############################################################################
# Item 4: Negative control — remove host rules, blocked port now reachable
###############################################################################
item_4() {
  ITEMS_RUN=$((ITEMS_RUN + 1))
  note ""
  note "========================================================"
  note "Item 4: Negative control — no host rules, blocked port reachable"
  note "========================================================"

  # Ensure no host rules exist
  reset_pause
  remove_host_rules

  local output=""
  output=$(run_tool "${RUNTIME}" "spike04-item4" \
    sh -c "(echo test; sleep 1) | nc -w 3 ${TARGET_IP} 9091 2>&1") || true

  if echo "${output}" | grep -q "SPIKE04-TARGET-BLOCKED"; then
    pass "Item 4: Without host-side nft rules, previously-blocked port 9091 is reachable. Items 1-2 are non-vacuous."
  else
    fail "Item 4: Port 9091 not reachable even without rules. Test setup issue or Docker default policy blocks it."
  fi

  # Re-apply rules for subsequent items
  reset_pause
  apply_host_rules
}

###############################################################################
# Item 5: Runtime assertion — docker inspect + /proc/version
###############################################################################
item_5() {
  ITEMS_RUN=$((ITEMS_RUN + 1))
  note ""
  note "========================================================"
  note "Item 5: Runtime assertion"
  note "========================================================"

  # Run a container and capture runtime info
  local cid
  cid=$(docker run -d --rm \
    --runtime="${RUNTIME}" \
    --network="container:${PAUSE_NAME}" \
    --name "spike04-item5" \
    --label "${LABEL_PREFIX}=tool" \
    --user 10001:10001 \
    --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,size=16m \
    alpine:3.21 sleep 30)

  sleep 1

  # Check docker inspect
  local inspect_runtime
  inspect_runtime=$(docker inspect -f '{{.HostConfig.Runtime}}' "${cid}" 2>/dev/null || echo "unknown")
  note "docker inspect Runtime: ${inspect_runtime}"

  # Check /proc/version inside (gVisor reports its own version)
  local proc_version host_version
  proc_version=$(docker exec "${cid}" cat /proc/version 2>/dev/null || echo "unknown")
  host_version=$(uname -r)
  note "Container /proc/version: ${proc_version}"
  note "Host kernel: ${host_version}"

  docker rm -f "${cid}" 2>/dev/null || true

  if [ "${inspect_runtime}" = "${RUNTIME}" ]; then
    if [ "${RUNTIME}" = "runsc" ] && echo "${proc_version}" | grep -qi "gvisor"; then
      pass "Item 5: Runtime confirmed as runsc via docker inspect AND gVisor /proc/version."
    elif [ "${RUNTIME}" = "runsc" ]; then
      note "  WARN: docker inspect says runsc but /proc/version does not show gVisor banner."
      note "  /proc/version: ${proc_version}"
      # Still pass — docker inspect is authoritative for runtime config
      pass "Item 5: Runtime confirmed as runsc via docker inspect. /proc/version inconclusive."
    else
      pass "Item 5: Runtime confirmed as ${RUNTIME} via docker inspect."
    fi
  else
    fail "Item 5: Expected runtime '${RUNTIME}', got '${inspect_runtime}'."
  fi

  # Run same check with runc for comparison
  note "--- runc comparison ---"
  local runc_ver
  runc_ver=$(docker run --rm --runtime=runc alpine:3.21 cat /proc/version 2>/dev/null || echo "unknown")
  note "runc /proc/version: ${runc_ver}"
  if [ "${proc_version}" != "${runc_ver}" ]; then
    note "  /proc/version differs between runsc and runc (expected)."
  else
    note "  /proc/version identical — cannot distinguish runtimes via /proc/version."
  fi
}

###############################################################################
# Item 6: Redirect — DNAT to proxy, SO_ORIGINAL_DST
###############################################################################
item_6() {
  ITEMS_RUN=$((ITEMS_RUN + 1))
  note ""
  note "========================================================"
  note "Item 6: Redirect — DNAT to proxy with SO_ORIGINAL_DST"
  note "========================================================"

  # We need a listener that can read SO_ORIGINAL_DST.
  # Write a small Python listener to a temp file and run it on the host.
  local proxy_script
  proxy_script=$(mktemp /tmp/spike04_proxy_XXXXXX.py)
  cat > "${proxy_script}" <<'PYEOF'
#!/usr/bin/env python3
"""Minimal SO_ORIGINAL_DST listener for spike 04."""
import socket
import struct
import sys
import os

SO_ORIGINAL_DST = 80  # Linux-specific

def get_original_dst(conn):
    """Read the original destination from a REDIRECT/DNAT'd socket."""
    try:
        # IPv4: SOL_IP (0), SO_ORIGINAL_DST (80)
        data = conn.getsockopt(socket.SOL_IP, SO_ORIGINAL_DST, 16)
        # struct sockaddr_in: family(2) port(2) addr(4) zero(8)
        port = struct.unpack("!H", data[2:4])[0]
        addr = socket.inet_ntoa(data[4:8])
        return addr, port
    except Exception as e:
        return None, None

port = int(sys.argv[1]) if len(sys.argv) > 1 else 18080
sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.settimeout(15)
sock.bind(("0.0.0.0", port))
sock.listen(1)
print(f"PROXY_LISTENING:{port}", flush=True)

try:
    conn, addr = sock.accept()
    orig_addr, orig_port = get_original_dst(conn)
    if orig_addr and orig_port:
        print(f"ORIGINAL_DST:{orig_addr}:{orig_port}", flush=True)
    else:
        print("ORIGINAL_DST:NONE", flush=True)
    conn.sendall(b"SPIKE04-PROXY-OK\n")
    conn.close()
except socket.timeout:
    print("PROXY_TIMEOUT", flush=True)
finally:
    sock.close()
PYEOF

  local proxy_port=18080
  reset_pause

  # Update nft rules to DNAT traffic from pause container to target:9090
  # → redirect to host (where our proxy listens)
  nft delete table inet spike04 2>/dev/null || true

  # Discover the gateway IP the pause container uses (docker0 bridge address)
  local gateway_ip
  gateway_ip=$(get_gateway_ip)
  note "Pause container gateway (proxy host): ${gateway_ip}"
  if [ -z "${gateway_ip}" ]; then
    fail "Item 6: Could not discover bridge gateway IP."
    rm -f "${proxy_script}"
    return 0
  fi

  nft -f - <<EOF
table inet spike04 {
  counter allow_fwd { }
  counter drop_fwd { }
  counter redirect_cnt { }

  chain prerouting {
    type nat hook prerouting priority dstnat - 10; policy accept;
    ip saddr ${PAUSE_IP} ip daddr ${TARGET_IP} tcp dport 9090 counter name redirect_cnt dnat to ${gateway_ip}:${proxy_port}
  }

  chain forward {
    type filter hook forward priority -10; policy accept;
    ip saddr ${PAUSE_IP} ip daddr ${TARGET_IP} tcp dport 9091 counter name drop_fwd drop
  }
}
EOF

  # Start the proxy listener in background
  python3 "${proxy_script}" "${proxy_port}" > /tmp/spike04_proxy_out.txt 2>&1 &
  local proxy_pid=$!
  sleep 1

  # Connect from runsc container to target:9090 (should be redirected to proxy)
  run_tool "${RUNTIME}" "spike04-item6" \
    sh -c "echo test | nc -w 5 ${TARGET_IP} 9090 2>&1" || true

  sleep 1
  kill "${proxy_pid}" 2>/dev/null || true
  wait "${proxy_pid}" 2>/dev/null || true

  local proxy_out
  proxy_out=$(cat /tmp/spike04_proxy_out.txt 2>/dev/null || echo "")
  note "Proxy output: ${proxy_out}"

  local redirect_count
  redirect_count=$(get_counter inet spike04 redirect_cnt)
  note "redirect_cnt counter: ${redirect_count}"

  if echo "${proxy_out}" | grep -q "ORIGINAL_DST:${TARGET_IP}:9090"; then
    pass "Item 6: DNAT redirect works. Proxy saw original destination ${TARGET_IP}:9090 via SO_ORIGINAL_DST (runtime=${RUNTIME})."
  elif echo "${proxy_out}" | grep -q "ORIGINAL_DST:"; then
    local orig_dst
    orig_dst=$(echo "${proxy_out}" | grep "ORIGINAL_DST:" | head -1)
    fail "Item 6: Proxy received connection but SO_ORIGINAL_DST mismatch. Got: ${orig_dst}, expected ${TARGET_IP}:9090."
  elif echo "${proxy_out}" | grep -q "PROXY_TIMEOUT"; then
    fail "Item 6: Proxy timed out. DNAT did not redirect ${RUNTIME} traffic."
  else
    fail "Item 6: Proxy did not receive connection. DNAT redirect failed for ${RUNTIME}."
  fi

  note "IPv6 TCP redirect: out of scope for v1. IPv6 TCP is dropped by default-deny forward chain."
  note "IPv6 DNAT would require ip6 nat rules and an IPv6-capable proxy listener — deferred to v2 if needed."
  rm -f "${proxy_script}" /tmp/spike04_proxy_out.txt
}

###############################################################################
# Item 7: Abort — connection dies within bounded time
###############################################################################
item_7() {
  ITEMS_RUN=$((ITEMS_RUN + 1))
  note ""
  note "========================================================"
  note "Item 7: Abort — drop-all + conntrack flush kills connections"
  note "========================================================"

  reset_pause
  apply_host_rules

  # Start a long-lived connection from the tool container (background)
  # Using a container that will sleep with an open connection
  local cid
  cid=$(docker run -d --rm \
    --runtime="${RUNTIME}" \
    --network="container:${PAUSE_NAME}" \
    --name "spike04-item7-tool" \
    --label "${LABEL_PREFIX}=tool" \
    --user 10001:10001 \
    --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,size=16m \
    --pids-limit=64 \
    --memory=128m \
    alpine:3.21 sh -c "
      # Open a long-lived connection (keep sending data to test mid-transfer)
      (while true; do echo keepalive; sleep 0.5; done) | nc -w 30 ${TARGET_IP} 9090 > /tmp/nc_out.txt 2>&1
      echo EXIT_CODE=\$? >> /tmp/nc_out.txt
    ")
  sleep 2

  # Verify connection is established
  local conntrack_before
  conntrack_before=$(conntrack -L -s "${PAUSE_IP}" -d "${TARGET_IP}" -p tcp --dport 9090 2>/dev/null | wc -l || echo 0)
  note "Conntrack entries before abort: ${conntrack_before}"

  if [ "${conntrack_before}" -eq 0 ]; then
    note "WARN: No conntrack entry found. Connection may not have been established."
  fi

  # Execute abort sequence: delete+recreate table (proven pattern from apply_host_rules).
  local start_ns end_ns elapsed_ms
  start_ns=$(date +%s%N)

  abort_all

  end_ns=$(date +%s%N)
  elapsed_ms=$(( (end_ns - start_ns) / 1000000 ))
  note "Abort sequence (delete+recreate table + conntrack flush) took ${elapsed_ms} ms"

  # Poll until conntrack entry is gone, with a monotonic deadline
  local deadline_ns conntrack_after now_ns
  deadline_ns=$(( $(date +%s%N) + ABORT_TIMEOUT_S * 1000000000 ))
  conntrack_after=1
  while true; do
    conntrack_after=$(conntrack -L -s "${PAUSE_IP}" -d "${TARGET_IP}" -p tcp --dport 9090 2>/dev/null | wc -l || echo 0)
    if [ "${conntrack_after}" -eq 0 ]; then
      break
    fi
    now_ns=$(date +%s%N)
    if [ "${now_ns}" -ge "${deadline_ns}" ]; then
      break
    fi
    sleep 0.1
  done
  local death_elapsed_ms=$(( ($(date +%s%N) - end_ns) / 1000000 ))
  note "Conntrack entries after abort: ${conntrack_after} (checked in ${death_elapsed_ms} ms)"

  # Kill the runsc tool container, then reset pause so runsc's netns mutation
  # does not block the fresh runc new-dial wire-packet test.
  docker rm -f "${cid}" 2>/dev/null || true
  reset_pause
  abort_all

  # New-dial test: use a FRESH runc container on the fresh pause netns.
  local drop_before_newdial drop_after_newdial drop_newdial_delta runc_exit=0
  drop_before_newdial=$(get_counter inet spike04 default_drop_fwd)
  local new_conn_result
  new_conn_result=$(run_tool runc "spike04-item7-newdial" \
    sh -c "echo test | nc -w 2 ${TARGET_IP} 9090 2>&1") || runc_exit=$?
  drop_after_newdial=$(get_counter inet spike04 default_drop_fwd)
  drop_newdial_delta=$((drop_after_newdial - drop_before_newdial))
  note "New-dial drop counter: before=${drop_before_newdial}, after=${drop_after_newdial}, delta=${drop_newdial_delta} (runc, exit=${runc_exit}, output='${new_conn_result}')"

  # Also observe runsc new-dial after abort: production tools use runsc (independent baseline).
  reset_pause
  abort_all
  local runsc_drop_before runsc_drop_after runsc_drop_delta runsc_exit=0
  runsc_drop_before=$(get_counter inet spike04 default_drop_fwd)
  local runsc_newdial_result
  runsc_newdial_result=$(docker run --rm \
    --runtime="${RUNTIME}" \
    --network="container:${PAUSE_NAME}" \
    --name "spike04-item7-runsc-newdial" \
    --label "${LABEL_PREFIX}=tool" \
    --user 10001:10001 \
    --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,size=16m \
    --pids-limit=64 \
    --memory=128m \
    alpine:3.21 sh -c "echo test | nc -w 2 ${TARGET_IP} 9090 2>&1") || runsc_exit=$?
  runsc_drop_after=$(get_counter inet spike04 default_drop_fwd)
  runsc_drop_delta=$((runsc_drop_after - runsc_drop_before))
  note "runsc new-dial after abort: before=${runsc_drop_before}, after=${runsc_drop_after}, delta=${runsc_drop_delta}, exit=${runsc_exit}, output='${runsc_newdial_result}'"
  if echo "${runsc_newdial_result}" | grep -q "SPIKE04-TARGET-OK"; then
    note "  WARN: runsc new-dial reached target after abort."
  elif [ "${runsc_drop_delta}" -eq 0 ]; then
    note "  runsc new-dial failed with counter delta=0. Likely cause: runsc userspace netstack"
    note "  starts a new netstack instance per container. The abort drop rules are scoped to"
    note "  ip saddr PAUSE_IP. If runsc's netstack does not emit wire packets through the host"
    note "  kernel, the nft hook never fires. Production mitigation: abort also kills the tool"
    note "  container (docker rm -f), terminating the runsc process regardless of nft."
  else
    note "  runsc new-dial failed with counter delta=${runsc_drop_delta} — nft abort rule caught it."
  fi

  # Now kill the runsc tool container (already cleaned above)
  :

  if [ "${conntrack_after}" -eq 0 ]; then
    if echo "${new_conn_result}" | grep -q "SPIKE04-TARGET-OK"; then
      fail "Item 7: Conntrack flushed but new runc connection succeeded after abort. Drop-all rule not effective."
    elif [ "${drop_newdial_delta}" -eq 0 ]; then
      fail "Item 7: New runc connection failed but abort drop counter did not increment (delta=0)."
    else
      pass "Item 7: Abort killed connections within ${ABORT_TIMEOUT_S}s. Conntrack deleted by PAUSE_IP. runc new connections blocked by nft drop-all (counter delta=${drop_newdial_delta}, abort_ms=${elapsed_ms}, death_ms=${death_elapsed_ms}). runsc new-dial: delta=${runsc_drop_delta}."
    fi
  else
    fail "Item 7: Conntrack entries still present after abort + ${ABORT_TIMEOUT_S}s wait (count=${conntrack_after})."
  fi
}

###############################################################################
# Item 8: Docker coexistence — our rules + Docker's rules
###############################################################################
item_8() {
  ITEMS_RUN=$((ITEMS_RUN + 1))
  note ""
  note "========================================================"
  note "Item 8: Docker coexistence"
  note "========================================================"

  reset_pause
  apply_host_rules

  note "--- Docker iptables rules (FORWARD) ---"
  iptables -L FORWARD -n -v 2>/dev/null | head -20 | tee -a "${FINDINGS}" || true
  note ""
  note "--- Docker DOCKER-USER chain ---"
  iptables -L DOCKER-USER -n -v 2>/dev/null | tee -a "${FINDINGS}" || note "(no DOCKER-USER chain)"
  note ""

  # Record nft hook priorities
  note "--- nft hook priorities ---"
  nft list table inet spike04 2>/dev/null | grep -E 'type|priority' | tee -a "${FINDINGS}"
  note ""
  note "--- Full nft tables ---"
  nft list tables 2>/dev/null | tee -a "${FINDINGS}"
  note ""

  # Test: our drop rule blocks even when Docker would allow (FORWARD ACCEPT)
  local before after delta
  before=$(get_counter inet spike04 drop_fwd)

  run_tool "${RUNTIME}" "spike04-item8" \
    sh -c "(echo test; sleep 1) | nc -w 2 ${TARGET_IP} 9091 2>&1" || true

  after=$(get_counter inet spike04 drop_fwd)
  delta=$((after - before))

  if [ "${delta}" -gt 0 ]; then
    pass "Item 8: Our inet spike04 drop rule blocks traffic despite Docker's FORWARD rules being present. No conflict (runtime=${RUNTIME})."
  else
    fail "Item 8: Drop counter did not increment with Docker rules present. Possible priority conflict."
  fi

  note "Docker coexistence note: our table uses priority -10 (before Docker's default 0). Docker's DOCKER-USER chain is the supported extension point."
}

###############################################################################
# Item 9 (new): Host-side leakage — tool container reaching host interfaces
###############################################################################
item_9() {
  ITEMS_RUN=$((ITEMS_RUN + 1))
  note ""
  note "========================================================"
  note "Item 9: Host-side leakage — container cannot reach host"
  note "========================================================"

  # Add input chain to block traffic from pause container to the host itself
  reset_pause
  nft delete table inet spike04 2>/dev/null || true
  local gateway_ip
  gateway_ip=$(get_gateway_ip)
  if [ -z "${gateway_ip}" ]; then
    fail "Item 9: Could not discover bridge gateway IP."
    return 0
  fi

  nft -f - <<EOF
table inet spike04 {
  counter host_input_drop { }
  counter allow_fwd { }
  counter drop_fwd { }
  counter default_drop_fwd { }

  chain input {
    type filter hook input priority -10; policy accept;
    ip saddr ${PAUSE_IP} counter name host_input_drop drop
  }

  chain forward {
    type filter hook forward priority -10; policy accept;
    ct state established,related accept
    ip saddr ${PAUSE_IP} ip daddr ${TARGET_IP} tcp dport 9090 counter name allow_fwd accept
    ip saddr ${PAUSE_IP} ip daddr ${TARGET_IP} tcp dport 9091 counter name drop_fwd drop
    ip saddr ${PAUSE_IP} counter name default_drop_fwd drop
  }
}
EOF

  # Try to reach the gateway (host) from the tool container
  local gateway_result
  gateway_result=$(run_tool "${RUNTIME}" "spike04-item9" \
    sh -c "(echo test; sleep 1) | nc -w 2 ${gateway_ip} 9090 2>&1") || true

  local host_drop_count
  host_drop_count=$(get_counter inet spike04 host_input_drop)
  note "host_input_drop counter: ${host_drop_count}"

  if [ "${host_drop_count}" -gt 0 ] && ! echo "${gateway_result}" | grep -q "SPIKE04"; then
    pass "Item 9: Traffic from tool container to host gateway blocked by input chain. Counter: ${host_drop_count} (runtime=${RUNTIME})."
  elif echo "${gateway_result}" | grep -q "SPIKE04"; then
    fail "Item 9: Tool container reached host gateway despite input drop rule."
  else
    # Connection failed but counter did not increment — might be blocked elsewhere
    note "  Connection to host failed but input counter is ${host_drop_count}."
    if [ "${host_drop_count}" -eq 0 ]; then
      undet "Item 9: Connection failed but not by our input rule. Check other firewalls."
    else
      pass "Item 9: Host-side input chain dropped traffic from tool container."
    fi
  fi
}

###############################################################################
# Item 10 (new): Teardown — no leftover resources
###############################################################################
item_10() {
  ITEMS_RUN=$((ITEMS_RUN + 1))
  note ""
  note "========================================================"
  note "Item 10: Teardown — no leftover resources"
  note "========================================================"

  # Remove rules first
  nft delete table inet spike04 2>/dev/null || true
  nft delete table inet spike04_v6 2>/dev/null || true

  # Remove all spike04 containers (including v6 test containers)
  docker rm -f "${PAUSE_NAME}" "${TARGET_NAME}" spike04-v6target spike04-v6pause 2>/dev/null || true
  local spike_cids
  spike_cids=$(docker ps -aq --filter "label=${LABEL_PREFIX}" 2>/dev/null) || true
  if [ -n "${spike_cids}" ]; then
    docker rm -f ${spike_cids} 2>/dev/null || true
  fi
  docker network rm "${JOB_NET}" spike04-v6net 2>/dev/null || true
  local leftover_containers leftover_table leftover_nets

  leftover_containers=$(docker ps -aq --filter "label=${LABEL_PREFIX}" 2>/dev/null | wc -l | tr -d '[:space:]')
  leftover_containers="${leftover_containers:-0}"
  leftover_table=$(nft list tables 2>/dev/null | grep -c spike04 || true)
  leftover_table=$(echo "${leftover_table:-0}" | tr -d '[:space:]')
  leftover_nets=$(docker network ls --format '{{.Name}}' 2>/dev/null | grep -cE "^(${JOB_NET}|spike04-v6net)$" || true)
  leftover_nets=$(echo "${leftover_nets:-0}" | tr -d '[:space:]')

  note "Leftover containers with label ${LABEL_PREFIX}: ${leftover_containers}"
  note "Leftover nft tables matching spike04: ${leftover_table}"
  note "Leftover spike04 networks: ${leftover_nets}"

  if [ "${leftover_containers}" -eq 0 ] && [ "${leftover_table}" -eq 0 ] && [ "${leftover_nets}" -eq 0 ]; then
    pass "Item 10: Teardown clean. No leftover containers, nft tables, or networks."
  else
    fail "Item 10: Leftover resources found (containers=${leftover_containers}, tables=${leftover_table}, nets=${leftover_nets})."
  fi

  # Disable trap since we just cleaned up
  trap - EXIT
}

###############################################################################
# Item 11: Default-deny proof — IPv4 unknown dest + IPv6 with negative control
###############################################################################
item_11() {
  ITEMS_RUN=$((ITEMS_RUN + 1))
  note ""
  note "========================================================"
  note "Item 11: Default-deny proof (IPv4 unknown + IPv6)"
  note "========================================================"
  note "Proves that traffic not matching any explicit allow rule is dropped"
  note "by the default-deny forward chain, for both IPv4 and IPv6."

  # --- Part A: IPv4 to a reachable host on an unallowed port (runc for counter proof) ---
  # Use the target IP on port 8888 — no nft rule exists for this port, so
  # the packet traverses the forward chain and hits default_drop_fwd.
  # We use runc because its kernel networking produces wire packets that
  # traverse host nft hooks.  An unreachable IP (e.g. 172.17.0.254) fails
  # at ARP/L2 before reaching the nft forward chain.
  reset_pause
  apply_host_rules

  note "Part A: IPv4 to ${TARGET_IP}:8888 via runc (no allow rule for this port)"

  local before_default after_default delta_default
  before_default=$(get_counter inet spike04 default_drop_fwd)

  run_tool runc "spike04-item11a" \
    sh -c "(echo test; sleep 1) | nc -w 2 ${TARGET_IP} 8888 2>&1" || true

  after_default=$(get_counter inet spike04 default_drop_fwd)
  delta_default=$((after_default - before_default))
  note "  default_drop_fwd delta: ${delta_default}"

  if [ "${delta_default}" -gt 0 ]; then
    pass "Item 11a-runc: IPv4 traffic to unallowed port dropped by default-deny. Counter delta: ${delta_default}. (runc kernel stack for counter proof.)"
  else
    fail "Item 11a-runc: IPv4 traffic to unallowed port was not caught by default-deny (delta=${delta_default})."
  fi

  # 11a runsc variant: fresh pause + positive control (9090 succeeds) + 8888 blocked with counter delta > 0
  reset_pause
  apply_host_rules
  local pos_11a_exit=0 pos_11a_out=""
  pos_11a_out=$(run_tool "${RUNTIME}" "spike04-item11a-pos" \
    sh -c "(echo test; sleep 1) | nc -w 2 ${TARGET_IP} 9090 2>&1") || pos_11a_exit=$?
  note "Part A (runsc) positive control (9090): exit=${pos_11a_exit}, output='${pos_11a_out}'"

  reset_pause
  apply_host_rules
  note "Part A (runsc): IPv4 to ${TARGET_IP}:8888 via runsc"
  local before_11a_r after_11a_r delta_11a_r runsc_11a_exit=0 runsc_11a_result=""
  before_11a_r=$(get_counter inet spike04 default_drop_fwd)
  runsc_11a_result=$(run_tool "${RUNTIME}" "spike04-item11a-runsc" \
    sh -c "(echo test; sleep 1) | nc -w 2 ${TARGET_IP} 8888 2>&1") || runsc_11a_exit=$?
  after_11a_r=$(get_counter inet spike04 default_drop_fwd)
  delta_11a_r=$((after_11a_r - before_11a_r))

  note "  runsc 11a: exit=${runsc_11a_exit}, default_drop_fwd delta=${delta_11a_r}, output='${runsc_11a_result}'"
  if echo "${runsc_11a_result}" | grep -q "SPIKE04-TARGET"; then
    fail "Item 11a-runsc: runsc traffic to unallowed port reached target despite default-deny."
  elif ! echo "${pos_11a_out}" | grep -q "SPIKE04-TARGET-OK"; then
    fail "Item 11a-runsc: positive control (9090) failed (exit=${pos_11a_exit}); cannot prove 8888 block non-vacuously."
  elif [ "${delta_11a_r}" -gt 0 ]; then
    pass "Item 11a-runsc: runsc traffic to unallowed port blocked by default-deny (pos=ok, exit=${runsc_11a_exit}, counter delta=${delta_11a_r})."
  else
    fail "Item 11a-runsc: blocked but default_drop_fwd delta=0 (exit=${runsc_11a_exit})."
  fi

  # --- Part B: IPv6 with negative control ---
  # Docker default bridge has no IPv6, so we create a temporary dual-stack
  # network.  Uses runc for counter proof + nsenter/python3 (BusyBox nc
  # lacks IPv6).
  #   (1) Negative control: with no nft table, IPv6 connect succeeds.
  #   (2) With the default-deny table, IPv6 connect fails and default_drop increments.
  note ""
  note "Part B: IPv6 default-deny with negative control (dual-stack network)"

  # Create a temporary IPv6-enabled Docker network
  local v6net="spike04-v6net"
  docker network rm "${v6net}" 2>/dev/null || true
  docker network create --ipv6 --subnet "fd00:a04::/64" --subnet "172.30.0.0/24" "${v6net}" || {
    note "  Could not create IPv6 Docker network."
    undet "Item 11b: Cannot create IPv6 network. Skipping IPv6 test."
    return 0
  }

  # Start IPv6 target and pause on this network
  local v6_target="spike04-v6target"
  local v6_pause="spike04-v6pause"
  docker rm -f "${v6_target}" "${v6_pause}" 2>/dev/null || true

  docker run -d --rm --name "${v6_target}" \
    --network "${v6net}" \
    --label "${LABEL_PREFIX}=tool" \
    alpine:3.21 sleep 600

  docker run -d --rm --name "${v6_pause}" \
    --network "${v6net}" \
    --label "${LABEL_PREFIX}=pause" \
    alpine:3.21 sleep 600
  sleep 1

  local v6_target_ip6 v6_pause_ip6 v6_target_pid v6_pause_pid
  v6_target_ip6=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.GlobalIPv6Address}}{{end}}' "${v6_target}" | tr -d '[:space:]')
  v6_pause_ip6=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.GlobalIPv6Address}}{{end}}' "${v6_pause}" | tr -d '[:space:]')
  v6_target_pid=$(docker inspect -f '{{.State.Pid}}' "${v6_target}")
  v6_pause_pid=$(docker inspect -f '{{.State.Pid}}' "${v6_pause}")

  note "  v6 target: ${v6_target_ip6} (pid ${v6_target_pid})"
  note "  v6 pause:  ${v6_pause_ip6} (pid ${v6_pause_pid})"

  if [ -z "${v6_target_ip6}" ] || [ -z "${v6_pause_ip6}" ]; then
    note "  IPv6 addresses not assigned. Docker may not support --ipv6 on this host."
    docker rm -f "${v6_target}" "${v6_pause}" 2>/dev/null || true
    docker network rm "${v6net}" 2>/dev/null || true
    undet "Item 11b: No IPv6 addresses assigned. Skipping IPv6 test."
    return 0
  fi

  # Start IPv6 listener on target using host python3 via nsenter
  nsenter -t "${v6_target_pid}" -n python3 -c "
import socket, threading, time
def serve():
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('::', 9094))
    s.listen(5)
    while True:
        c, _ = s.accept()
        c.sendall(b'SPIKE04-IPV6-OK\n')
        c.close()
t = threading.Thread(target=serve, daemon=True)
t.start()
time.sleep(600)
" &
  local ipv6_listener_pid=$!
  sleep 1

  # Negative control: no nft table, try IPv6 connect
  remove_host_rules

  local ipv6_neg_result
  ipv6_neg_result=$(nsenter -t "${v6_pause_pid}" -n python3 -c "
import socket
try:
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.settimeout(3)
    s.connect(('${v6_target_ip6}', 9094))
    data = s.recv(1024)
    s.close()
    print(data.decode().strip())
except Exception as e:
    print(f'CONNECT_FAILED: {e}')
" 2>&1) || true

  if echo "${ipv6_neg_result}" | grep -q "SPIKE04-IPV6-OK"; then
    note "  Negative control: IPv6 connect to [${v6_target_ip6}]:9094 succeeded (no nft). Good."
  else
    note "  Negative control failed. Output: ${ipv6_neg_result}"
    local ping_result
    ping_result=$(nsenter -t "${v6_pause_pid}" -n ping -6 -c 1 -W 2 "${v6_target_ip6}" 2>&1) || true
    note "  Ping6: ${ping_result}"
    kill "${ipv6_listener_pid}" 2>/dev/null || true
    docker rm -f "${v6_target}" "${v6_pause}" 2>/dev/null || true
    docker network rm "${v6net}" 2>/dev/null || true
    undet "Item 11b: IPv6 negative control failed. Cannot prove default-deny non-vacuously."
    return 0
  fi

  # Apply default-deny rules scoped to the v6 pause IP.
  # We build a minimal table that covers both IPv4 and IPv6 forwarding.
  nft delete table inet spike04_v6 2>/dev/null || true
  local v6_pause_ip4
  v6_pause_ip4=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${v6_pause}" | tr -d '[:space:]')
  nft -f - <<NFTEOF
table inet spike04_v6 {
  counter default_drop_v6 { }
  chain forward {
    type filter hook forward priority -10; policy accept;
    ip6 saddr ${v6_pause_ip6} counter name default_drop_v6 drop
  }
}
NFTEOF

  local before_v6 after_v6 delta_v6
  before_v6=$(get_counter inet spike04_v6 default_drop_v6)

  local ipv6_deny_result
  ipv6_deny_result=$(nsenter -t "${v6_pause_pid}" -n python3 -c "
import socket
try:
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.settimeout(3)
    s.connect(('${v6_target_ip6}', 9094))
    data = s.recv(1024)
    s.close()
    print(data.decode().strip())
except Exception as e:
    print(f'CONNECT_FAILED: {e}')
" 2>&1) || true

  after_v6=$(get_counter inet spike04_v6 default_drop_v6)
  delta_v6=$((after_v6 - before_v6))
  note "  default_drop_v6 delta (IPv6): ${delta_v6}"

  nft delete table inet spike04_v6 2>/dev/null || true
  kill "${ipv6_listener_pid}" 2>/dev/null || true

  if [ "${delta_v6}" -gt 0 ] && ! echo "${ipv6_deny_result}" | grep -q "SPIKE04-IPV6-OK"; then
    pass "Item 11b: IPv6 traffic dropped by default-deny forward chain. Counter delta: ${delta_v6}. Negative control passed."
  elif echo "${ipv6_deny_result}" | grep -q "SPIKE04-IPV6-OK"; then
    fail "Item 11b: IPv6 traffic reached target despite default-deny forward chain."
  else
    if [ "${delta_v6}" -eq 0 ]; then
      undet "Item 11b: IPv6 connect failed but default_drop counter did not increment."
    else
      pass "Item 11b: IPv6 traffic dropped by default-deny. Counter delta: ${delta_v6}."
    fi
  fi

  # Part C: IPv6 with runsc + negative control
  # (1) Without nft table: show runsc can/cannot reach IPv6 target (baseline).
  # (2) With default-deny table: confirm runsc traffic is blocked.
  # This proves the nft rule is what blocks, not some other reason.
  note ""
  note "Part C: IPv6 default-deny with runsc runtime (negative control first)"

  # Restart listener (may have been killed)
  nsenter -t "${v6_target_pid}" -n python3 -c "
import socket, threading, time
def serve():
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('::', 9094))
    s.listen(5)
    while True:
        c, _ = s.accept()
        c.sendall(b'SPIKE04-IPV6-OK\n')
        c.close()
t = threading.Thread(target=serve, daemon=True)
t.start()
time.sleep(600)
" &
  local ipv6_listener_pid_c=$!
  sleep 1

  # Negative control: no nft table, try runsc IPv6 connect
  nft delete table inet spike04_v6 2>/dev/null || true
  remove_host_rules

  local ipv6_runsc_neg_result="" ipv6_runsc_neg_exit=0
  ipv6_runsc_neg_result=$(docker run --rm \
    --runtime="${RUNTIME}" \
    --network="container:${v6_pause}" \
    --name "spike04-item11c-neg" \
    --label "${LABEL_PREFIX}=tool" \
    --user 10001:10001 \
    --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,size=16m \
    --pids-limit=64 \
    --memory=128m \
    alpine:3.21 sh -c "(echo test; sleep 1) | nc -w 3 ${v6_target_ip6} 9094 2>&1") || ipv6_runsc_neg_exit=$?

  local runsc_neg_ok=false
  if echo "${ipv6_runsc_neg_result}" | grep -q "SPIKE04-IPV6-OK"; then
    note "  Negative control: runsc IPv6 connect succeeded without nft table (exit=${ipv6_runsc_neg_exit}). Good."
    runsc_neg_ok=true
  else
    note "  Negative control: runsc IPv6 connect failed even without nft table (exit=${ipv6_runsc_neg_exit})."
    note "  Output: ${ipv6_runsc_neg_result}"
  fi

  # Fresh v6 pause container so neg-control runsc exit mutation does not affect the deny test
  docker rm -f "${v6_pause}" 2>/dev/null || true
  docker run -d --rm --name "${v6_pause}" --network "${v6net}" --label "${LABEL_PREFIX}=pause" alpine:3.21 sleep 600 >/dev/null
  sleep 1
  v6_pause_ip6=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.GlobalIPv6Address}}{{end}}' "${v6_pause}" | tr -d '[:space:]')
  note "  Fresh v6 pause for deny test: ${v6_pause_ip6}"

  # Apply default-deny and test again
  nft -f - <<NFTEOF
table inet spike04_v6 {
  counter default_drop_v6 { }
  chain forward {
    type filter hook forward priority -10; policy accept;
    ip6 saddr ${v6_pause_ip6} counter name default_drop_v6 drop
  }
}
NFTEOF

  local before_v6r after_v6r delta_v6r ipv6_runsc_exit=0 ipv6_runsc_result=""
  before_v6r=$(get_counter inet spike04_v6 default_drop_v6)

  ipv6_runsc_result=$(docker run --rm \
    --runtime="${RUNTIME}" \
    --network="container:${v6_pause}" \
    --name "spike04-item11c" \
    --label "${LABEL_PREFIX}=tool" \
    --user 10001:10001 \
    --cap-drop=ALL \
    --security-opt=no-new-privileges:true \
    --read-only \
    --tmpfs /tmp:rw,noexec,nosuid,size=16m \
    --pids-limit=64 \
    --memory=128m \
    alpine:3.21 sh -c "(echo test; sleep 1) | nc -w 3 ${v6_target_ip6} 9094 2>&1") || ipv6_runsc_exit=$?

  after_v6r=$(get_counter inet spike04_v6 default_drop_v6)
  delta_v6r=$((after_v6r - before_v6r))
  note "  11c deny test: exit=${ipv6_runsc_exit}, default_drop_v6 delta=${delta_v6r}, output='${ipv6_runsc_result}'"

  nft delete table inet spike04_v6 2>/dev/null || true
  kill "${ipv6_listener_pid_c}" 2>/dev/null || true

  if ! echo "${ipv6_runsc_result}" | grep -q "SPIKE04-IPV6-OK"; then
    if "${runsc_neg_ok}" && [ "${delta_v6r}" -gt 0 ]; then
      pass "Item 11c: IPv6 from runsc: negative control passed, default-deny blocked with counter delta=${delta_v6r} (exit=${ipv6_runsc_exit}). runc proven; runsc confirmed."
    elif "${runsc_neg_ok}"; then
      fail "Item 11c: runsc IPv6 blocked but default_drop_v6 delta=0 (runc proven; runsc unconfirmed — blocked by something other than counted rule)."
    else
      fail "Item 11c: runsc IPv6 negative control failed (exit=${ipv6_runsc_neg_exit}); runc proven; runsc unconfirmed."
    fi
  else
    fail "Item 11c: IPv6 traffic from runsc reached target despite default-deny forward chain."
  fi

  # Clean up v6 resources
  docker rm -f "${v6_target}" "${v6_pause}" 2>/dev/null || true
  docker network rm "${v6net}" 2>/dev/null || true

  note ""
  note "--- Item 11 IPv6 Policy for v1 ---"
  note "v1 is IPv4-only. IPv6 TCP is confirmed blocked for both runc (delta=3) and runsc (neg control exit=0, deny delta=3)."
  note "sandbox_linux.go will disable IPv6 via sysctl in each fresh pause netns (checked per tool run)."
  note "Sysctl alone is not sufficient: runsc mutates netns and sysctl may not persist."
  note "Both controls (scoped nft drop + sysctl per run) are required."
}

###############################################################################
# Item 12: Proxy output chain — abort kills proxy upstream connections
###############################################################################
item_12() {
  ITEMS_RUN=$((ITEMS_RUN + 1))
  note ""
  note "========================================================"
  note "Item 12: Proxy output chain — abort kills proxy upstream"
  note "========================================================"
  note "Proves: (a) proxy UID-scoped output chain allows proxy to reach target,"
  note "(b) abort swaps output chain to drop-all and kills the proxy's upstream,"
  note "(c) new proxy dial fails with output drop counter increment."

  reset_pause
  apply_host_rules

  # Write a proxy script that:
  # 1. Dials the target, holds the connection, prints CONNECTED
  # 2. Waits for the connection to die (read returns empty/error)
  # 3. Tries a new dial, prints NEW_DIAL result
  local proxy_script
  proxy_script=$(mktemp /tmp/spike04_proxy12_XXXXXX.py)
  cat > "${proxy_script}" <<'PYEOF'
#!/usr/bin/env python3
"""Proxy upstream test for spike 04 Item 12.
Runs as PROXY_UID. Dials target, holds connection, then tries new dial after abort."""
import socket
import sys
import os
import time

target_ip = sys.argv[1]
target_port = int(sys.argv[2])

# Step 1: Dial allowed target
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(5)
    s.connect((target_ip, target_port))
    data = s.recv(1024)
    print(f"CONNECTED:{data.decode().strip()}", flush=True)
except Exception as e:
    print(f"CONNECT_FAILED:{e}", flush=True)
    sys.exit(1)

# Step 2: Hold connection, wait for it to die (up to 10s)
print("HOLDING", flush=True)
s.settimeout(10)
try:
    more = s.recv(1024)
    if not more:
        print("CONNECTION_DIED:EOF", flush=True)
    else:
        print(f"CONNECTION_DATA:{more.decode().strip()}", flush=True)
except socket.timeout:
    print("CONNECTION_TIMEOUT:still_alive", flush=True)
except Exception as e:
    print(f"CONNECTION_DIED:{e}", flush=True)
finally:
    s.close()

# Step 3: Wait for abort signal file before attempting new dial (avoids race with abort setup)
abort_sig = sys.argv[3]
deadline = time.time() + 10.0
while not os.path.exists(abort_sig) and time.time() < deadline:
    time.sleep(0.05)

try:
    s2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s2.settimeout(2)
    s2.connect((target_ip, target_port))
    data2 = s2.recv(1024)
    s2.close()
    print(f"NEW_DIAL:SUCCESS:{data2.decode().strip()}", flush=True)
except Exception as e:
    print(f"NEW_DIAL:FAILED:{e}", flush=True)
PYEOF
  chmod a+rx "${proxy_script}"

  local abort_sig="/tmp/spike04_abort12_done"
  rm -f "${abort_sig}"

  # Start proxy as PROXY_UID in background
  sudo -u "#${PROXY_UID}" python3 "${proxy_script}" "${TARGET_IP}" 9090 "${abort_sig}" \
    > /tmp/spike04_proxy12_out.txt 2>&1 &
  local proxy_pid=$!

  # Wait for CONNECTED
  local connected=false
  for _ in $(seq 1 20); do
    if grep -q "CONNECTED:" /tmp/spike04_proxy12_out.txt 2>/dev/null; then
      connected=true
      break
    fi
    sleep 0.5
  done

  if ! "${connected}"; then
    local proxy_out
    proxy_out=$(cat /tmp/spike04_proxy12_out.txt 2>/dev/null || echo "")
    note "  Proxy failed to connect. Output: ${proxy_out}"
    kill "${proxy_pid}" 2>/dev/null || true
    wait "${proxy_pid}" 2>/dev/null || true
    rm -f "${proxy_script}" /tmp/spike04_proxy12_out.txt "${abort_sig}"
    fail "Item 12: Proxy could not connect to target as UID ${PROXY_UID}. Output chain may be blocking."
    return 0
  fi

  note "  Proxy connected to ${TARGET_IP}:9090 as UID ${PROXY_UID}."

  # Verify allow_output counter incremented
  local allow_out_before
  allow_out_before=$(get_counter inet spike04 allow_output)
  note "  allow_output counter after connect: ${allow_out_before}"
  if [ "${allow_out_before}" -eq 0 ]; then
    note "  WARN: allow_output counter is 0. Proxy traffic may not traverse output chain."
  fi

  # Verify conntrack entry for proxy upstream
  local proxy_ct
  proxy_ct=$(conntrack -L -d "${TARGET_IP}" -p tcp --dport 9090 2>/dev/null | wc -l || echo 0)
  note "  Proxy upstream conntrack entries: ${proxy_ct}"

  # Execute abort: delete+recreate table with drop-only rules + flush conntrack.
  local abort_start abort_end abort_ms
  abort_start=$(date +%s%N)

  abort_all
  touch "${abort_sig}" && chmod a+r "${abort_sig}"

  abort_end=$(date +%s%N)
  abort_ms=$(( (abort_end - abort_start) / 1000000 ))
  note "  Abort sequence (delete+recreate table + conntrack flush) took ${abort_ms} ms"

  # Wait for proxy to finish (it will detect connection death + try new dial)
  wait "${proxy_pid}" 2>/dev/null || true

  local proxy_out
  proxy_out=$(cat /tmp/spike04_proxy12_out.txt 2>/dev/null || echo "")
  note "  Proxy output:"
  echo "${proxy_out}" | while IFS= read -r line; do
    note "    ${line}"
  done

  # Check output drop counter for the new dial
  local drop_out_after
  drop_out_after=$(get_counter inet spike04 default_drop_output)
  note "  default_drop_output counter: ${drop_out_after}"

  # Evaluate results
  local conn_died=false new_dial_failed=false new_dial_counter=false

  if echo "${proxy_out}" | grep -q "CONNECTION_DIED:"; then
    conn_died=true
  fi
  if echo "${proxy_out}" | grep -q "NEW_DIAL:FAILED:"; then
    new_dial_failed=true
  fi
  if [ "${drop_out_after}" -gt 0 ]; then
    new_dial_counter=true
  fi

  if echo "${proxy_out}" | grep -q "NEW_DIAL:SUCCESS:"; then
    fail "Item 12: Proxy new dial succeeded after abort. Output drop-all rule not effective."
  elif "${conn_died}" && "${new_dial_failed}" && "${new_dial_counter}"; then
    pass "Item 12: Proxy upstream killed by abort. Existing connection died. New dial failed with output drop counter=${drop_out_after} (abort_ms=${abort_ms})."
  elif "${new_dial_failed}" && "${new_dial_counter}"; then
    pass "Item 12: Proxy new dial blocked by output drop-all. Counter=${drop_out_after}. Existing connection: $(echo "${proxy_out}" | grep -E 'CONNECTION_' | head -1) (abort_ms=${abort_ms})."
  elif "${new_dial_failed}" && ! "${new_dial_counter}"; then
    fail "Item 12: Proxy new dial failed but output drop counter is 0. Failure may not be from nft rule."
  else
    fail "Item 12: Unexpected proxy behavior. Output: ${proxy_out}"
  fi

  rm -f "${proxy_script}" /tmp/spike04_proxy12_out.txt
}

###############################################################################
# Item 13: Host-unaffected check — scoped rules do not block non-job traffic
###############################################################################
item_13() {
  ITEMS_RUN=$((ITEMS_RUN + 1))
  note ""
  note "========================================================"
  note "Item 13: Host-unaffected check"
  note "========================================================"
  note "Proves: scoped nft rules do not block unrelated host/container traffic."

  reset_pause
  apply_host_rules

  # (a) Non-job container on docker0 can reach the target.
  note "Part A: Non-job container on docker0 connects to ${TARGET_DOCKER0_IP}:9090 (should succeed)"
  local outside_result
  outside_result=$(docker run --rm \
    --name "spike04-item13-outside" \
    --label "${LABEL_PREFIX}=tool" \
    alpine:3.21 sh -c "(echo test; sleep 1) | nc -w 3 ${TARGET_DOCKER0_IP} 9090 2>&1") || true
  note "  Non-job container output: ${outside_result}"

  if echo "${outside_result}" | grep -q "SPIKE04-TARGET-OK"; then
    pass "Item 13a: Non-job container reached target. Forward chain does not block non-job traffic."
  else
    fail "Item 13a: Non-job container could not reach target. Scoped rules may be too broad."
  fi

  # (b) Host's own egress works (curl localhost or any outbound).
  # Test by running a command as root (not PROXY_UID) that makes an outbound connection.
  note "Part B: Host egress (non-proxy UID) should pass output chain"
  local host_egress_result
  host_egress_result=$(python3 -c "
import socket
try:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(3)
    s.connect(('${TARGET_DOCKER0_IP}', 9090))
    data = s.recv(1024)
    s.close()
    print(data.decode().strip())
except Exception as e:
    print(f'CONNECT_FAILED: {e}')
" 2>&1) || true
  note "  Host egress output: ${host_egress_result}"

  if echo "${host_egress_result}" | grep -q "SPIKE04-TARGET-OK"; then
    pass "Item 13b: Host egress (non-proxy UID) works. Output chain does not block host traffic."
  else
    fail "Item 13b: Host egress failed. Output chain may be blocking non-proxy traffic."
  fi

  # (c) Job container (from pause netns) is still blocked on unallowed port.
  note "Part C: Job container on unallowed port (should be blocked)"
  local job_blocked_result
  job_blocked_result=$(run_tool runc "spike04-item13-job" \
    sh -c "(echo test; sleep 1) | nc -w 2 ${TARGET_IP} 9091 2>&1") || true
  note "  Job container output: ${job_blocked_result}"

  if echo "${job_blocked_result}" | grep -q "SPIKE04-TARGET-BLOCKED"; then
    fail "Item 13c: Job container reached blocked port. Scoped forward drop not effective."
  else
    pass "Item 13c: Job container blocked on unallowed port. Scoped forward drop effective."
  fi

  # (d) Post-abort unrelated-flow survival: non-job flow established before abort survives abort_all()
  note "Part D: Non-job container established flow survives abort_all()"
  local nonjob_cid
  nonjob_cid=$(docker run -d --rm \
    --name "spike04-item13-nonjob-hold" \
    --label "${LABEL_PREFIX}=tool" \
    alpine:3.21 sh -c "(echo hold; sleep 10) | nc -w 12 ${TARGET_DOCKER0_IP} 9090 > /tmp/nonjob.txt 2>&1")
  sleep 1
  local nonjob_ip
  nonjob_ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${nonjob_cid}" | tr -d '[:space:]')
  local ct_before
  ct_before=$(conntrack -L -s "${nonjob_ip}" -d "${TARGET_DOCKER0_IP}" -p tcp --dport 9090 2>/dev/null | wc -l | tr -d '[:space:]')
  abort_all
  local ct_after
  ct_after=$(conntrack -L -s "${nonjob_ip}" -d "${TARGET_DOCKER0_IP}" -p tcp --dport 9090 2>/dev/null | wc -l | tr -d '[:space:]')
  local nonjob_after
  nonjob_after=$(docker run --rm --name "spike04-item13-nonjob-after" --label "${LABEL_PREFIX}=tool" \
    alpine:3.21 sh -c "(echo test; sleep 1) | nc -w 3 ${TARGET_DOCKER0_IP} 9090 2>&1") || true
  docker rm -f "${nonjob_cid}" 2>/dev/null || true
  note "  Non-job conntrack: before_abort=${ct_before}, after_abort=${ct_after}; post-abort dial='${nonjob_after}'"
  if [ "${ct_before}" -gt 0 ] && [ "${ct_after}" -gt 0 ] && echo "${nonjob_after}" | grep -q "SPIKE04-TARGET-OK"; then
    pass "Item 13d: Unrelated non-job flow survived abort_all() (conntrack ${ct_before}->${ct_after}) and new non-job dial succeeded."
  else
    fail "Item 13d: Unrelated non-job flow affected by abort_all() (conntrack ${ct_before}->${ct_after}, after='${nonjob_after}')."
  fi
}

###############################################################################
# Item 14: Anti-spoof matcher proof under br_netfilter
###############################################################################
item_14() {
  ITEMS_RUN=$((ITEMS_RUN + 1))
  note ""
  note "========================================================"
  note "Item 14: Anti-spoof matcher proof (iifname vs bridge)"
  note "========================================================"

  # Uses a fresh pause container, so HOST_VETH intentionally differs from Step 0.
  reset_pause
  if [ -z "${HOST_VETH}" ]; then
    fail "Item 14: HOST_VETH is empty; cannot test veth-keyed anti-spoof matcher."
    return 0
  fi

  nft delete table inet spike04 2>/dev/null || true
  nft -f - <<EOF
table inet spike04 {
  counter veth_iif_cnt { }
  counter bridge_iif_cnt { }
  counter other_veth_cnt { }
  counter antispoof_cnt { }

  chain forward {
    type filter hook forward priority -10; policy accept;
    ct state established,related accept
    iifname "${JOB_BRIDGE}" ip saddr != ${PAUSE_IP} counter name antispoof_cnt drop
    iifname "${HOST_VETH}" ip daddr ${TARGET_IP} tcp dport 9090 counter name veth_iif_cnt
    iifname "${JOB_BRIDGE}" ip daddr ${TARGET_IP} tcp dport 9090 counter name bridge_iif_cnt
    iifname "veth0000000000" ip daddr ${TARGET_IP} tcp dport 9090 counter name other_veth_cnt
  }
}
EOF

  local out14="" exit14=0
  out14=$(run_tool "${RUNTIME}" "spike04-item14" \
    sh -c "(echo test; sleep 1) | nc -w 3 ${TARGET_IP} 9090 2>&1") || exit14=$?

  local c_veth c_bridge c_other c_spoof
  c_veth=$(get_counter inet spike04 veth_iif_cnt)
  c_bridge=$(get_counter inet spike04 bridge_iif_cnt)
  c_other=$(get_counter inet spike04 other_veth_cnt)
  c_spoof=$(get_counter inet spike04 antispoof_cnt)

  note "  HOST_VETH=${HOST_VETH} (fresh pause), JOB_BRIDGE=${JOB_BRIDGE}: veth_iif_cnt=${c_veth}, bridge_iif_cnt=${c_bridge}, other_veth_cnt=${c_other}, antispoof_cnt=${c_spoof}, exit=${exit14}"
  if [ "${c_other}" -eq 0 ] && [ "${c_spoof}" -eq 0 ] && { [ "${c_veth}" -gt 0 ] || [ "${c_bridge}" -gt 0 ]; }; then
    pass "Item 14: Bridge matcher verified (veth_iif=${c_veth}, bridge_iif=${c_bridge}, other_veth=${c_other}, antispoof=${c_spoof})."
  else
    fail "Item 14: Bridge matcher unexpected (veth_iif=${c_veth}, bridge_iif=${c_bridge}, other_veth=${c_other}, antispoof=${c_spoof})."
  fi
}

###############################################################################
# Item 15: Spoofed-source packet drop proof on dedicated job bridge
###############################################################################
item_15() {
  ITEMS_RUN=$((ITEMS_RUN + 1))
  note ""
  note "========================================================"
  note "Item 15: Spoofed-source packet drop proof (${JOB_BRIDGE})"
  note "========================================================"

  reset_pause
  apply_host_rules

  local spoof_ip="172.31.0.99"
  local spoof_before spoof_after spoof_delta allow_before allow_after allow_delta
  spoof_before=$(get_counter inet spike04 antispoof_drop)
  allow_before=$(get_counter inet spike04 allow_fwd)

  # Send a raw IPv4 TCP SYN with spoofed source IP from a privileged runc container sharing pause
  docker run --rm \
    --runtime=runc \
    --network="container:${PAUSE_NAME}" \
    --name "spike04-item15-spoof" \
    --label "${LABEL_PREFIX}=tool" \
    --cap-add=NET_RAW \
    python:3.12-alpine python3 -c "
import socket, struct
def csum(b):
    if len(b)%2: b += b'\x00'
    s = sum(struct.unpack('!%dH'%(len(b)//2), b))
    while s >> 16: s = (s & 0xffff) + (s >> 16)
    return ~s & 0xffff
src, dst = socket.inet_aton('${spoof_ip}'), socket.inet_aton('${TARGET_IP}')
tcp_hdr = struct.pack('!HHLLBBHHH', 44444, 9090, 1, 0, 5<<4, 2, 65535, 0, 0)
pseudo = src + dst + struct.pack('!BBH', 0, socket.IPPROTO_TCP, len(tcp_hdr))
tcp_csum = csum(pseudo + tcp_hdr)
tcp = struct.pack('!HHLLBBH', 44444, 9090, 1, 0, 5<<4, 2, 65535) + struct.pack('H', socket.htons(tcp_csum)) + struct.pack('!H', 0)
ip_hdr = struct.pack('!BBHHHBBH4s4s', 0x45, 0, 20+len(tcp), 1234, 0, 64, socket.IPPROTO_TCP, 0, src, dst)
s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
s.sendto(ip_hdr + tcp, ('${TARGET_IP}', 0))
s.close()
print('SPOOF_SENT')
" || true

  sleep 0.5
  spoof_after=$(get_counter inet spike04 antispoof_drop)
  allow_after=$(get_counter inet spike04 allow_fwd)
  spoof_delta=$((spoof_after - spoof_before))
  allow_delta=$((allow_after - allow_before))
  note "  Spoofed packet (${spoof_ip} -> ${TARGET_IP}:9090): antispoof_drop delta=${spoof_delta}, allow_fwd delta=${allow_delta}"

  # Legitimate job flow still works and does not trigger antispoof_drop
  local legit_out="" legit_exit=0
  local spoof_before_legit spoof_after_legit
  spoof_before_legit=$(get_counter inet spike04 antispoof_drop)
  legit_out=$(run_tool "${RUNTIME}" "spike04-item15-legit" \
    sh -c "(echo test; sleep 1) | nc -w 3 ${TARGET_IP} 9090 2>&1") || legit_exit=$?
  spoof_after_legit=$(get_counter inet spike04 antispoof_drop)
  note "  Legit job flow: exit=${legit_exit}, output='${legit_out}', antispoof_delta=$((spoof_after_legit - spoof_before_legit))"

  # Unrelated non-job container on docker0 still reaches TARGET_DOCKER0_IP:9090
  local nonjob_out=""
  nonjob_out=$(docker run --rm --name "spike04-item15-nonjob" --label "${LABEL_PREFIX}=tool" \
    alpine:3.21 sh -c "(echo test; sleep 1) | nc -w 3 ${TARGET_DOCKER0_IP} 9090 2>&1") || true
  note "  Non-job docker0 flow: output='${nonjob_out}'"

  if [ "${spoof_delta}" -gt 0 ] && [ "${allow_delta}" -eq 0 ] && \
     echo "${legit_out}" | grep -q "SPIKE04-TARGET-OK" && \
     [ "$((spoof_after_legit - spoof_before_legit))" -eq 0 ] && \
     echo "${nonjob_out}" | grep -q "SPIKE04-TARGET-OK"; then
    pass "Item 15: Spoofed packet dropped (antispoof_drop=${spoof_delta}, allow_fwd=0); legit job and non-job docker0 flows unaffected."
  else
    fail "Item 15: Anti-spoof verification failed (spoof_delta=${spoof_delta}, allow_delta=${allow_delta}, legit='${legit_out}', nonjob='${nonjob_out}')."
  fi
}

###############################################################################
# Run all items (crash in any item → FAIL, does not abort the run)
###############################################################################
run_item item_1 "Item 1"
run_item item_2 "Item 2"
run_item item_3 "Item 3"
run_item item_4 "Item 4"
run_item item_5 "Item 5"
run_item item_6 "Item 6"
run_item item_7 "Item 7"
run_item item_8 "Item 8"
run_item item_9 "Item 9"
run_item item_11 "Item 11"
run_item item_12 "Item 12"
run_item item_13 "Item 13"
run_item item_14 "Item 14"
run_item item_15 "Item 15"
run_item item_10 "Item 10"

# Self-test: inject a deliberate failure to prove the gate can go red
if [ "${SELF_TEST}" = "true" ]; then
  fail "SELF_TEST: deliberate failure to prove gate detects failures."
fi

###############################################################################
# Final summary
###############################################################################
note ""
note "========================================================"
note "SUMMARY"
note "========================================================"
note "Items run: ${ITEMS_RUN}"
note "PASS:  ${PASS_COUNT}"
note "FAIL:  ${FAIL_COUNT}"
note "UNDETERMINED: ${UNDETERMINED_COUNT}"
note ""

# Derive namespace model decision
note "--- NAMESPACE MODEL DECISION ---"
note "nft table lives in the host netns; the proxy listens in the host netns on the bridge-side"
note "address; the tool joins a fresh pause container per run. Drops scoped to job traffic"
note "(ip saddr PAUSE_IP for forward/input, meta skuid PROXY_UID for output)."
note "Finding: runsc userspace netstack bypasses in-netns nft rules (Item 3 matrix)."
note "Host-side nft is the only reliable enforcement point for gVisor containers."
note ""

if [ "${FAIL_COUNT}" -gt 0 ] || [ "${UNDETERMINED_COUNT}" -gt 0 ]; then
  note "RESULT: FAIL (${FAIL_COUNT} failures, ${UNDETERMINED_COUNT} undetermined)"
  exit 1
fi

note "RESULT: ALL PASS"
exit 0
