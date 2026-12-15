# Phase 2 Internal VAPT Report

**Date:** 2026-12-14  
**Scope:** Recon chain (Phase 2) — engine/command.go, engine/recon_runner.go, engine/controller.go, engine/container.go, engine/manifest.go, engine/nft_rules.go, proxy/proxy.go, proxy/ssrf.go, proxy/http_parse.go  
**Method:** 3 parallel automated review agents + manual code review  
**Limitation:** This VAPT was performed by the same AI model family that assisted with development. It is not a truly independent assessment. A human security review is recommended for production deployment.

## Findings

### VAPT-B1 (MEDIUM, FIXED)

**Image field lacked format validation**  
**CWE:** CWE-20 (Improper Input Validation)  
**OWASP:** A8:2025 Software and Data Integrity Failures  
**Location:** `engine/manifest.go` — `validateManifest`

`Image` field accepted arbitrary strings including `@`, enabling double-digest construction where `ImageRef` would produce `repo@sha256@sha256:real`. The greedy `.+` in `rePinnedImageRef` matches because it consumes everything before the last `@sha256:`.

**Fix:** Strict allowlist regex `^[a-z0-9][a-z0-9./_:-]*$` plus explicit rejection of `..` (path traversal) and `//` (empty path segment). 9 test cases: double-digest, second @, uppercase, uppercase hex in tag, whitespace, leading space, @latest, path traversal, double-slash.

**Verification:** `TestLoadImageFieldValidation` — 9/9 sub-cases pass. `TestLoadMalformedDigestRejected` — 7 cases including leading/trailing whitespace and uppercase hex.

### VAPT-B2 (MEDIUM, FIXED)

**No stdin payload size cap**  
**CWE:** CWE-770 (Allocation of Resources Without Limits)  
**OWASP:** A5:2025 Security Misconfiguration  
**Location:** `engine/controller.go:300-306`

`strings.Join(job.Targets, "\n")` had no size limit. 10M targets of 100 bytes each would produce ~1 GB string allocation in the engine process.

**Fix:** 10 MiB cap with explicit error return and `JobStateFailed` state transition. No silent truncation — the job is rejected.

**Concurrent OOM:** Not possible. Single-job flock lock prevents concurrent jobs.

**Verification:** Code inspection confirms `return nil, fmt.Errorf(...)` on exceed. All existing tests pass.

### VAPT-B3 (MEDIUM, EXISTING SECURITY-DEBT)

**limitedWriter silent truncation**  
**CWE:** CWE-222 (Truncation of Security-relevant Information)  
**OWASP:** A9:2025 Security Logging and Monitoring Failures  
**Location:** `engine/container.go` — `limitedWriter.Write`

Returns `len(p), nil` when capacity exceeded. Callers cannot detect truncation. Adapters process partial JSONL as if complete.

**Status:** Confirmed existing SECURITY-DEBT. Tracked in GitHub issue #2. Recommended fix: Option A (Truncated flag) with partial-job marking and audit event.

### VAPT-CMD-01 (LOW)

**Forbidden flags use denylist not allowlist**  
**CWE:** CWE-184 (Incomplete List of Disallowed Inputs)  
**Location:** `engine/command.go:89-103`

`checkForbiddenFlags` uses a denylist. A new manifest with an undiscovered redirect flag bypasses it.

**Mitigation:** Manifests are committed to repo and reviewed via PR. Consider allowlist per tool in future phases.

### VAPT-CMD-08 (LOW)

**Stdin built from pre-normalized targets**  
**CWE:** CWE-74 (Injection)  
**Location:** `engine/controller.go:300-301` vs `engine/controller.go:278`

Stdin uses `job.Targets` (original values). `BuildDomainArgv` validates and lowercases at line 278. Stdin targets may differ from argv targets in case. No injection — validation must pass before stdin is built.

### PROXY-VAPT-01 (LOW)

**Passthrough TLS tunnel not rate-limited**  
**CWE:** CWE-770  
**OWASP:** API4:2023 Unrestricted Resource Consumption  
**Location:** `proxy/proxy.go:417-447`

`ServeTransparentTLS` passthrough path skips `p.limiter.Wait()`. HTTP path at line 333 always calls it.

**Mitigation:** Passthrough requires explicit `cfg.Passthrough = true`. OPA + SSRF + nft rules still enforced. See `docs/threat-model-passthrough-tunnel.md`.

### PROXY-VAPT-02 (LOW)

**Passthrough tunnel has no per-tunnel deadline or transfer cap**  
**CWE:** CWE-770  
**Location:** `proxy/proxy.go:445-446`

`io.Copy` in both directions runs until connection close. No `io.LimitedReader`, no tunnel-specific timeout.

**Mitigation:** `Abort()` closes all tracked connections. Scope window backstop. See `docs/threat-model-passthrough-tunnel.md`.

### VAPT-PROXY-HBH (LOW)

**Hop-by-hop headers forwarded to upstream**  
**Location:** `proxy/proxy.go:370-373`

All request headers forwarded, including hop-by-hop (Connection, Proxy-Authorization, etc.). RFC 7230 section 6.1 violation.

**Mitigation:** Proxy connects directly to pinned IP. No intermediary connection pooling. No direct exploit path.

### VAPT-B4 (LOW)

**buildStepCommand dead code**  
**CWE:** CWE-561 (Dead Code)  
**Location:** `engine/recon_runner.go:60-88`

`buildStepCommand` exists but production `RunStep` does not call it. Command building happens in `controller.go:278-302`. Tests using `buildStepCommand` validate a different path than production.

### VAPT-B5 (LOW)

**hasTargetSlot logic duplicated**  
**CWE:** CWE-1041 (Use of Redundant Code)  
**Location:** `engine/controller.go:292-298` and `engine/recon_runner.go:77-83`

Identical detection loop in both files. The recon_runner copy is dead in production (see B4).

## LOW-finding disposition tracker

Each LOW finding requires a named owner and a disposition before the Phase 2 tag. If accepted as risk, record the rationale, Dr. Sabu's sign-off, and a review-by date. These fields remain pending until the responsible people provide them.

| Finding | Owner | Disposition | Target / review-by | Dr. Sabu sign-off |
|---------|-------|-------------|--------------------|-------------------|
| VAPT-CMD-01 | Pending | Pending | Pending | Pending |
| VAPT-CMD-08 | Pending | Pending | Pending | Pending |
| PROXY-VAPT-01 | Pending | Pending | Pending | Pending |
| PROXY-VAPT-02 | Pending | Pending | Pending | Pending |
| VAPT-PROXY-HBH | Pending | Pending | Pending | Pending |
| VAPT-B4 | Pending | Pending | Pending | Pending |
| VAPT-B5 | Pending | Pending | Pending | Pending |

## Clean areas (no bypass found)

| Area | Evidence |
|------|----------|
| SSRF guard | `TestSSRFGuardExtendedDenylist`, `TestDNSRebindingBlockedAtDial` — covers metadata, link-local, private, IPv4-mapped IPv6, EC2 IPv6 |
| nft rules | Manual review: `create table` fails on collision, default-drop all chains, anti-spoof, UDP drop, IPv6 drop unless allowed |
| Path normalization | `TestPathNormalizationAndSmuggling` — %25, %00, matrix params, traversal |
| Request smuggling | `TestVAPTRegressions` — CL+TE, duplicate Host, multiple CL, absolute-URI mismatch |
| TLS handling | H2 disabled (HTTP/1.1-only ALPN), abort check per request in keep-alive loop |
| DNS rebinding | Transport `DialContext` re-verifies SSRF at dial time. Upstream URL uses pinned IP, not hostname |
| Template slot injection | Unknown `{{...}}` slots rejected. `--` before standalone targets |
| Shell metacharacters | `exec.Command` uses execve, no shell. Metachar regex is defense-in-depth |
| Domain validation | Strict ASCII, numeric-label catch, punycode labels accepted as ASCII only |
| Digest handling | `^sha256:[a-f0-9]{64}$`, all-zero rejected, tag stripped before digest append |

## govulncheck results (Go 1.27.5)

`govulncheck ./...`: **No vulnerabilities found.** No reachable vulnerabilities were reported.
