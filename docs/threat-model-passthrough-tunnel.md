# Threat Model: Passthrough TLS Tunnel

**Component:** `proxy/proxy.go` (`ServeTransparentTLS` passthrough path)
**Status:** Internal review. Independent human review pending.

## What it does

When `cfg.Passthrough = true`, the proxy peeks at the TLS ClientHello for SNI, verifies SNI against pinned DNS and the original destination IP, applies the per-job rate limiter and concurrency limit, checks OPA policy and SSRF guard, then dials the upstream at the pinned IP:port. It relays up to the configured total byte budget for that tunnel, applies deadlines at the scope-window end, and audits byte totals and the tunnel result. No TLS termination; no HTTP inspection.

## When it is used

Tools that need end-to-end TLS (e.g., scanning TLS implementations, certificate validation, protocol fingerprinting). The tool negotiates TLS directly with the target. The proxy cannot inspect content.

## Assets at risk

- Target network bandwidth and availability
- Engine host resources (memory, file descriptors, CPU)
- Scope boundary enforcement
- Audit trail completeness (tunnel content is opaque)

## Threat actors

1. **Compromised tool container** (primary): The tool binary or its dependencies are malicious or exploited at runtime. The container runs with no-new-privileges, read-only root, capped PIDs, capped memory, and in a network namespace with nft rules.
2. **Colluding target server** (secondary): An in-scope target cooperates with an attacker to exfiltrate data or tunnel unauthorized traffic.

## Attack surfaces and controls

### 1. Unrestricted connection rate

**Threat:** Tool opens burst TLS connections to in-scope targets.

**Existing controls:** Per-job `limiter.Wait()` before OPA evaluation and dialing, OPA scope policy, SSRF guard, nft destination restrictions, explicit `Passthrough = true` flag in manifest.

**Gap:** The limiter controls tunnel establishment rate, not the byte rate within an established tunnel.

**Recommendation:** Keep the limiter before OPA and dial, and monitor establishment-rate rejections. Use the byte budget below to bound transfer volume.

### 2. Unlimited data transfer per tunnel

**Threat:** A long-lived tunnel can consume bandwidth and carry opaque data until its configured limits stop it.

**Existing controls:** Each tunnel shares a configured 64 MiB default byte budget across both directions, has client and upstream deadlines at `windowEnd`, and records per-direction byte totals in the audit event. The job controller also schedules abort at the scope-window end, and `Abort()` closes tracked connections. nft destination restrictions.

**Gap:** The cap limits total bytes, not instantaneous bandwidth. Configuration can raise the limit, so deployments must keep it within an approved resource budget.

**Recommendation:** Keep the configured cap bounded and review byte totals and cap-reached audit events.

### 3. File descriptor exhaustion on engine host

**Threat:** Many concurrent tunnels consume file descriptors. Each tunnel holds 2 connections (client + upstream).

**Existing controls:** A per-proxy semaphore limits passthrough tunnels to 64 by default. Container PidsLimit, nft rules restrict destinations, and single-job flock also apply.

**Gap:** The default is configurable; an operator who raises it also raises file-descriptor and memory exposure.

**Recommendation:** Keep the concurrency limit bounded and monitor limit-rejection audit events.

### 4. Tunnel outlives scope window

**Threat:** If `Abort()` is not called (e.g., controller crash), tunnels remain open.

**Existing controls:** Each tunnel gets a context deadline and both sockets get deadlines at `windowEnd`. The job controller's scope-window timer also calls abort (immediately for hard-stop jobs, or after the configured grace period otherwise). `Abort()` closes tracked tunnel connections. If the engine process exits, the operating system closes its sockets; startup reaping handles sandbox resources on a later start.

**Gap:** A delayed scheduler can still leave a tunnel alive until its socket deadline fires. Startup reaping does not provide a live deadline for tunnel sockets.

**Recommendation:** Keep and test the socket deadlines as an independent backstop to controller abort.

### 5. Data exfiltration within scope

**Threat:** Tool sends arbitrary data to an in-scope target through the opaque tunnel (data staging, C2).

**Existing controls:** OPA policy, scope restrictions, nft rules.

**Gap:** By design, passthrough cannot inspect content. OPA and scope checks authorize the destination, while arbitrary protocol data can still be sent to that in-scope destination within the tunnel limits.

**Recommendation:** Treat content opacity as a residual design risk. Use byte caps and audit totals for after-the-fact visibility, and alert on anomalous byte volumes.

### 6. SNI mismatch / protocol confusion

**Threat:** Tool sends a ClientHello with a valid in-scope SNI but tunnels a non-TLS protocol (or TLS to a different host via ALPN tricks).

**Existing controls:** SNI is verified against pinned DNS and original destination IP before dialing; the tunnel audit event records the verified host and destination.

**Gap:** Passthrough is opaque by design. After SNI extraction, content is unverified.

**Recommendation:** Treat post-ClientHello opacity as a residual design risk. If content inspection is needed, disable passthrough (use TLS-terminating mode). Preserve SNI and destination audit records for forensic correlation.

## Summary of recommendations

| # | Control | Priority | Effort |
|---|---------|----------|--------|
| 1 | Per-job tunnel establishment rate limit | Implemented | Verified in proxy tests |
| 2 | Shared tunnel byte cap and audit totals | Implemented | Verified in proxy tests |
| 3 | Concurrent tunnel cap | Implemented | Verified in proxy tests |
| 4 | Per-tunnel deadline from windowEnd | Implemented | Verified in proxy tests |
| 5 | Record content opacity as residual risk | Documented | Review pending |
| 6 | Record verified SNI and destination in audit event | Implemented | Code reviewed |

## Limitation

This threat model was written by the same AI model that assisted with development. It may have blind spots aligned with the implementation. A human security reviewer should validate the threat model against the actual code and add attack vectors the author may have missed.
