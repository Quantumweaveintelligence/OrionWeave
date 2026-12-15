# Phase 2 Internal VAPT Report

**Date:** 2026-12-14  
**Scope:** Recon chain (Phase 2) — engine/command.go, engine/recon_runner.go, engine/controller.go, engine/container.go, engine/manifest.go, engine/nft_rules.go, proxy/proxy.go, proxy/ssrf.go, proxy/http_parse.go  
**Method:** 3 parallel automated review agents + manual code review  
**Limitation:** This VAPT was performed by the same AI model family that assisted with development. It is not a truly independent assessment. A human security review is recommended for production deployment.

## Findings

| Finding ID | Severity | Status | Fix commit | Verification |
|------------|----------|--------|------------|--------------|
| VAPT-CMD-01 | LOW | Fixed | `85b242d` | Engine unit tests and CI passed |
| VAPT-CMD-08 | LOW | Fixed | `85b242d` | Engine controller tests and CI passed |
| PROXY-VAPT-01 | LOW | Fixed | `85b242d` | Proxy rate/concurrency test and CI passed |
| PROXY-VAPT-02 | LOW | Fixed | `85b242d` | Proxy byte-cap/audit/deadline tests and CI passed |
| VAPT-PROXY-HBH | LOW | Fixed | `85b242d` | Hop-by-hop header test and CI passed |
| VAPT-B4 | LOW | Fixed | `85b242d` | Engine tests and CI passed |
| VAPT-B5 | LOW | Fixed | `85b242d` | Engine tests and CI passed |

Reviewer fields are omitted from this disposition per the team's direction.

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

**Fix:** Added a required per-tool `allowed_flags` manifest field and validate every template flag against it. Go contracts, Python contracts, JSON Schema, and all production manifests carry the allowlist; duplicate or malformed entries are rejected.

**Verification:** `TestManifestAllowedFlagsAreExplicit` and command-builder tests cover accepted flags, unexpected flags, malformed entries, and duplicates.
**Fix commit:** `85b242d`
**Verification status:** Passed locally and in CI run [49478613596](https://github.com/Quantumweaveintelligence/OrionWeave/actions/runs/49478613596).

### VAPT-CMD-08 (LOW)

**Stdin built from pre-normalized targets**  
**CWE:** CWE-74 (Injection)  
**Location:** `engine/controller.go:300-301` vs `engine/controller.go:278`

Stdin previously used `job.Targets` (original values), while argv used normalized values.

**Fix:** Added `NormalizeInputTargets`; the controller now builds stdin from the same canonical target values used by command construction.

**Verification:** Controller and normalization tests cover domain case/trailing-dot normalization and URL handling through the production path.
**Fix commit:** `85b242d`
**Verification status:** Passed locally and in CI run [49478613596](https://github.com/Quantumweaveintelligence/OrionWeave/actions/runs/49478613596).

### PROXY-VAPT-01 (LOW)

**Passthrough TLS tunnel not rate-limited**  
**CWE:** CWE-770  
**OWASP:** API4:2023 Unrestricted Resource Consumption  
**Location:** `proxy/proxy.go:417-447`

`ServeTransparentTLS` passthrough path previously skipped `p.limiter.Wait()`.

**Fix:** Passthrough now waits on the shared per-job limiter before OPA evaluation and upstream dialing. OPA, SSRF, and nft rules remain enforced.

**Verification:** `TestPassthroughRateAndConcurrentLimitsAreEnforced` verifies that rate limiting delays dialing and that the concurrent limit rejects excess tunnels. See `docs/threat-model-passthrough-tunnel.md`.
**Fix commit:** `85b242d`
**Verification status:** Passed locally and in CI run [49478613596](https://github.com/Quantumweaveintelligence/OrionWeave/actions/runs/49478613596).

### PROXY-VAPT-02 (LOW)

**Passthrough tunnel has no per-tunnel deadline or transfer cap**  
**CWE:** CWE-770  
**Location:** `proxy/proxy.go:445-446`

`io.Copy` in both directions previously ran until connection close without a byte cap or socket deadline.

**Fix:** Each tunnel has a shared total transfer cap, defaulting to 64 MiB, and client/upstream socket deadlines at the scope-window end. The audit event records per-direction byte totals and the completion or cap reason. The proxy also limits concurrent tunnels to 64 by default.

**Verification:** `TestRelayPassthroughCapsBytesAndReportsDirections` checks the shared cap and audit totals; `TestPassthroughRateAndConcurrentLimitsAreEnforced` covers concurrency and scope-window shutdown. See `docs/threat-model-passthrough-tunnel.md`.
**Fix commit:** `85b242d`
**Verification status:** Passed locally and in CI run [49478613596](https://github.com/Quantumweaveintelligence/OrionWeave/actions/runs/49478613596).

### VAPT-PROXY-HBH (LOW)

**Hop-by-hop headers forwarded to upstream**  
**Location:** `proxy/proxy.go:370-373`

Request and response forwarding previously passed hop-by-hop headers through, including names nominated by `Connection`.

**Fix:** Request and response forwarding now strips the standard hop-by-hop headers and any additional headers named by `Connection`.

**Verification:** `TestProxyStripsHopByHopHeaders` covers standard and connection-nominated headers in both directions.
**Fix commit:** `85b242d`
**Verification status:** Passed locally and in CI run [49478613596](https://github.com/Quantumweaveintelligence/OrionWeave/actions/runs/49478613596).

### VAPT-B4 (LOW)

**buildStepCommand dead code**  
**CWE:** CWE-561 (Dead Code)  
**Location:** `engine/recon_runner.go:60-88`

The unused alternate command-building helper and tests previously validated a path not used by production.

**Fix:** Removed the unused `buildStepCommand` helper and its tests.

**Fix commit:** `85b242d`
**Verification status:** Engine tests passed locally and in CI run [49478613596](https://github.com/Quantumweaveintelligence/OrionWeave/actions/runs/49478613596).

### VAPT-B5 (LOW)

**hasTargetSlot logic duplicated**  
**CWE:** CWE-1041 (Use of Redundant Code)  
**Location:** `engine/controller.go:292-298` and `engine/recon_runner.go:77-83`

Target-slot detection was duplicated between the controller and the unused command-builder path.

**Fix:** Removed the duplicate helper with the unused command-builder path.

**Fix commit:** `85b242d`
**Verification status:** Engine tests passed locally and in CI run [49478613596](https://github.com/Quantumweaveintelligence/OrionWeave/actions/runs/49478613596).

## LOW-finding remediation tracker

The seven LOW findings below are fixed in code. No individual owners or accepted-risk decisions are assigned.

| Finding | Remediation | Status |
|---------|-------------|--------|
| VAPT-CMD-01 | Required per-tool allowlist in contract, schema, and manifests; command-template validation. | Fixed; engine tests pass |
| VAPT-CMD-08 | Build stdin from canonical normalized targets shared with argv. | Fixed; engine tests pass |
| PROXY-VAPT-01 | Apply the per-job limiter before passthrough policy evaluation and dial. | Fixed; proxy integration test passes |
| PROXY-VAPT-02 | Shared byte budget, scope-window socket deadlines, concurrency cap, and transfer audit totals. | Fixed; proxy tests pass |
| VAPT-PROXY-HBH | Strip standard and `Connection`-nominated hop-by-hop headers in requests and responses. | Fixed; proxy test passes |
| VAPT-B4 | Remove the unused alternate command-builder path and its tests. | Fixed; engine tests pass |
| VAPT-B5 | Remove duplicate target-slot detection logic. | Fixed; engine tests pass |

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
