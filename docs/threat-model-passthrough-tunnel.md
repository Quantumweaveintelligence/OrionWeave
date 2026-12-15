# Threat Model: Passthrough TLS Tunnel

**Component:** `proxy/proxy.go:417-447` (`ServeTransparentTLS` passthrough path)  
**Status:** Internal review. Independent human review pending.

## What it does

When `cfg.Passthrough = true`, the proxy peeks at the TLS ClientHello for SNI, verifies SNI against pinned DNS and the original destination IP, checks OPA policy and SSRF guard, then dials the upstream at the pinned IP:port and copies bytes bidirectionally until one side closes. No TLS termination; no HTTP inspection.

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

**Threat:** Tool opens burst TLS connections to in-scope targets. No `limiter.Wait()` in passthrough path (compare HTTP path at line 333).

**Existing controls:** OPA scope policy, SSRF guard, nft destination restrictions, explicit `Passthrough = true` flag in manifest.

**Gap:** Per-job RPS not enforced on passthrough connections.

**Recommendation:** Call `limiter.Wait()` per new passthrough connection before establishing the tunnel.

### 2. Unlimited data transfer per tunnel

**Threat:** `io.Copy` in both directions has no byte cap. A long-lived tunnel within the scope window can transfer unlimited data.

**Existing controls:** The job controller schedules abort at the scope-window end, and `Abort()` closes tracked connections. nft destination restrictions.

**Gap:** Within the scope window, bandwidth is effectively unlimited per tunnel. The tunnel itself has no byte counter or deadline derived from `windowEnd`; it depends on the controller's abort callback to close it.

**Recommendation:** Wrap tunnel `io.Copy` with `io.LimitedReader` (configurable per-tunnel byte cap). Log bytes transferred per tunnel for audit. Add per-tunnel deadline tied to `windowEnd`.

### 3. File descriptor exhaustion on engine host

**Threat:** Many concurrent tunnels consume file descriptors. Each tunnel holds 2 connections (client + upstream).

**Existing controls:** Container PidsLimit, nft rules restrict destinations, single-job flock.

**Gap:** No explicit concurrent tunnel count cap within a single job.

**Recommendation:** Add a semaphore or counter limiting concurrent passthrough tunnels (e.g., 64).

### 4. Tunnel outlives scope window

**Threat:** If `Abort()` is not called (e.g., controller crash), tunnels remain open.

**Existing controls:** The job controller's scope-window timer calls abort (immediately for hard-stop jobs, or after the configured grace period otherwise). `Abort()` closes tracked tunnel connections. If the engine process exits, the operating system closes its sockets; startup reaping handles sandbox resources on a later start.

**Gap:** There is no proxy-owned per-tunnel deadline. If the controller's timer/abort path is delayed or fails while the engine process remains alive, the tunnel can stay open past the scope window. Startup reaping does not provide a live deadline for tunnel sockets.

**Recommendation:** Each tunnel should have its own context deadline derived from `windowEnd`, independent of Abort.

### 5. Data exfiltration within scope

**Threat:** Tool sends arbitrary data to an in-scope target through the opaque tunnel (data staging, C2).

**Existing controls:** OPA policy, scope restrictions, nft rules.

**Gap:** By design, passthrough cannot inspect content. All traffic to scope targets is allowed. This is an inherent tradeoff of passthrough mode.

**Recommendation:** Document as accepted risk. Per-tunnel byte caps and audit logging provide after-the-fact visibility. Alert on anomalous byte volumes.

### 6. SNI mismatch / protocol confusion

**Threat:** Tool sends a ClientHello with a valid in-scope SNI but tunnels a non-TLS protocol (or TLS to a different host via ALPN tricks).

**Existing controls:** SNI is verified against pinned DNS and original destination IP.

**Gap:** Passthrough is opaque by design. After SNI extraction, content is unverified.

**Recommendation:** Accepted risk. If content inspection is needed, disable passthrough (use TLS-terminating mode). Log SNI per tunnel for forensic correlation.

## Summary of recommendations

| # | Control | Priority | Effort |
|---|---------|----------|--------|
| 1 | Rate limit passthrough connections | Medium | Low |
| 2 | Per-tunnel byte cap + audit logging | Medium | Medium |
| 3 | Concurrent tunnel cap (semaphore) | Medium | Low |
| 4 | Per-tunnel deadline from windowEnd | Medium | Low |
| 5 | Document data-in-scope as accepted | Low | Low |
| 6 | Log SNI per tunnel | Low | Low |

## Limitation

This threat model was written by the same AI model that assisted with development. It may have blind spots aligned with the implementation. A human security reviewer should validate the threat model against the actual code and add attack vectors the author may have missed.
