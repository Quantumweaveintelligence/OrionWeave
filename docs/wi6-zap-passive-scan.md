# WI-6: ZAP Passive Scan Integration

**Status:** Plan v8 approved 2026-12-17. Phase 2 implementation not started.

**Goal:** Add OWASP ZAP as a passive-only web scanner. ZAP runs through the transparent proxy, receives only the ephemeral CA certificate (private key never leaves proxy memory), and produces a JSON report parsed by a defensive adapter.

---

## Architecture

```
[Target site]
      ^
      | HTTPS (original cert replaced by ephemeral leaf)
      |
[Transparent proxy] ---policy check---> [OPA scope.rego]
      |  [CA: ECDSA P-256, per-job, in-memory]        |
      |  [GET/HEAD/OPTIONS only for safe-active]       |
      |  [dangerous_url_hit blocks bad URLs]           |
      |                                                |
      v                                                |
[ZAP container] (NEW)                                  |
   uid=1000, gVisor/runsc                              |
   tmpfs /zap/wrk (uid=1000,mode=0700,size=20m)        |
   ENTRYPOINT: ca-wrapper.sh                           |
   zap-baseline.py (passive only)                      |
      |                                                |
      | stdout: sentinel-wrapped JSON report           |
      | stderr: ZAP logging                            |
      v                                                |
[Controller] (CHANGED)                                 |
   CaptureStdout (12 MiB cap)                          |
   check truncation → check exit code → extract report |
   defer os.Remove(reportPath)                         |
   nft loopback-only rule for ZAP API port             |
      |                                                |
      v                                                |
[ZAP adapter] (NEW)                                    |
   parse JSON, redact evidence, emit Observations      |

--- trust boundary: ZAP container is untrusted ---
```

**Legend:** ZAP container joins the job network namespace via `--network=container:<pause>`. All traffic goes through the transparent proxy, which enforces OPA policy. The controller extracts the JSON report from stdout sentinels and passes it to the adapter. The raw report is deleted after parsing on every exit path.

---

## New Files

### `tools/zap/manifest.yaml`

- `speaks_http: true`
- `tier: safe-active`
- `output_format: json`
- `value_flags: ["-z", "-J", "-m", "-T"]`
- `command_template: "-t {{targets}} -J report.json -z \"-config spider.postForm=false -config spider.maxChildren=50 -config spider.maxDepth=5 -config connection.dnsTtlSuccessfulQueries=-1\""`

Note: `-J report.json` (not `-J /zap/wrk/report.json`). ZAP prepends `/zap/wrk/` to the `-J` value. The `-z` value must be one YAML list element with no embedded quotes — golden argv confirms unquoted token.

### `tools/zap/Dockerfile`

- Pinned `FROM ghcr.io/zaproxy/zaproxy:stable@sha256:<digest>`
- `COPY ca-wrapper.sh`
- ENTRYPOINT is `ca-wrapper.sh`

### `tools/zap/ca-wrapper.sh`

```sh
#!/bin/sh
set -e

# --- CA trust setup (fails closed) ---
if [ -z "${SSL_CERT_FILE:-}" ] || [ ! -f "$SSL_CERT_FILE" ]; then
  echo "FATAL: SSL_CERT_FILE not set or not a file." >&2
  exit 1
fi

CUSTOM_STORE="/tmp/zap-cacerts"
cp "$JAVA_HOME/lib/security/cacerts" "$CUSTOM_STORE"
keytool -importcert -noprompt -alias orionweave-ca \
  -keystore "$CUSTOM_STORE" \
  -storepass changeit \
  -file "$SSL_CERT_FILE"
keytool -list -alias orionweave-ca \
  -keystore "$CUSTOM_STORE" \
  -storepass changeit > /dev/null
export JAVA_TOOL_OPTIONS="-Djavax.net.ssl.trustStore=$CUSTOM_STORE -Xmx512m"

# --- Validate and hide sentinel nonce ---
NONCE="${ORIONWEAVE_REPORT_NONCE:-}"
if [ -z "$NONCE" ] || ! printf '%s' "$NONCE" | grep -qE '^[A-Za-z0-9-]+$'; then
  echo "FATAL: ORIONWEAVE_REPORT_NONCE missing or invalid." >&2
  exit 1
fi
unset ORIONWEAVE_REPORT_NONCE

# --- Run ZAP (exit 1 = FAIL alerts = success for us) ---
set +e
zap-baseline.py "$@" >&2
ZAP_EXIT=$?
set -e

# --- Emit report to stdout between sentinels ---
REPORT="/zap/wrk/report.json"
if [ -f "$REPORT" ]; then
  echo "@@ORIONWEAVE_REPORT_${NONCE}_BEGIN@@"
  cat "$REPORT"
  echo ""
  echo "@@ORIONWEAVE_REPORT_${NONCE}_END@@"
elif [ "$ZAP_EXIT" -eq 0 ] || [ "$ZAP_EXIT" -eq 1 ]; then
  echo "FATAL: ZAP exited $ZAP_EXIT but report missing at $REPORT" >&2
  exit 4
fi

exit $ZAP_EXIT
```

### `adapters/zap_adapter.py`

Parses ZAP JSON report. Returns `ZapParseResult`:
- `observations: list[Observation]`
- `alert_count: int`
- `skipped_malformed: int`
- `skipped_false_pos: int` (confidence=0)
- `capped_instances: int` (per-alert cap: 100)
- `truncated_by_cap: bool`

**Dedup key:** `(alertRef or pluginid, uri, method, param, evidence)`.

**Severity mapping:** riskcode "0"=info, "1"=low, "2"=medium, "3"=high. No "critical" in ZAP.

**Evidence redaction (best-effort denylist):**

Uses `urlsplit` (not `urlparse` — keeps `;jsessionid=` in path). `_redact_uri` returns `None` on any parse error (caller skips instance, increments `skipped_malformed`). Fragment dropped from URIs.

Three-tier sensitive param matching:

| Tier | Names | Match type |
|------|-------|------------|
| Exact | `sid`, `key`, `auth`, `pwd`, `csrf`, `xsrf`, `passwd`, `sig`, `otp`, `authorization` | `lower == name` |
| Suffix | `token`, `secret`, `pass`, `password`, `apikey`, `api_key`, `_key`, `-key`, `signature`, `credential` | `lower.endswith(name)` |
| Substring | `sess` | `name in lower` |

Known over-redaction (safe direction): `_key`/`-key` hit `sort_key`/`primary_key`. `pass` hits `bypass`/`compass`. Evidence regex has no left boundary, so exact-only names (`key`, `sid`) also match as suffixes in evidence (e.g. `monkey=...`). `_is_sensitive_param` and evidence regex differ on `monkey` — test asserts this difference.

Evidence regex patterns:
- `Set-Cookie: [^=\r\n]+=[^\s;]+` → redact value
- `Authorization: [^\r\n]+` → redact value
- `Bearer [A-Za-z0-9._-]+` → redact token
- Sensitive key-value pairs from same name list → redact value
- `param` field passes through evidence redaction

**Other guards:**
- `safe_text` on all string fields
- `_check_depth` (max JSON depth)
- `_no_duplicate_keys_hook` on JSON parse
- Zero-byte file raises `ValueError`
- `compute_file_sha256` on raw report, `evidence_sha256` in every Observation

**Dropped from metadata:** `otherinfo`, `attack`, `sourceid`, `reference`, `riskdesc`.

### `adapters/tests/test_zap_adapter.py`

43 test functions, all with named mutations. Test 43 is parametrized over ~25 sensitive names (both `_is_sensitive_param` and evidence regex).

### `adapters/tests/fixtures/zap_sample.json`

Minimal fixture: 2 alerts, 3 instances.

---

## Modified Files

### `engine/controller.go`

- Generalise `validateNucleiProxyRequirements` → `validateHTTPToolProxyRequirements` (checks `SpeaksHTTP`, `NeedsTLSPassthrough`, `RequiresHTTP2`, proxy monitor, CA cert, no `-insecure`/`-no-verify` flags, `-retries=0`)
- Single-target guard for ZAP (`manifest.Name == "zap"` for now; `max_targets` generalisation deferred)
- Stdout sentinel extraction with per-job nonce
- Controller checks: truncation → exit code → sentinel extraction (in that order)
- ZAP stdout cap: 12 MiB
- Raw report: `os.WriteFile(path, data, 0600)` + `defer os.Remove(path)` on every exit path
- nft loopback-only rule for ZAP API port
- Controller template guard: reject manifest whose `command_template` contains `zap-full-scan.py`, `zap-api-scan.py`, or `-a` (whole-token match, not substring)

**Exit code policy:**
- Truncated stdout → fail job immediately (report unreliable)
- Exit 0, 1 → success (extract report from sentinels)
- Exit 3 → fail job, skip extraction
- Exit 4 → fail job (wrapper: ZAP succeeded but report missing)
- Any other → fail job

### `engine/command.go`

`checkAllowedFlags` supports `ValueFlags`: when a flag is in `ValueFlags`, the next token is skipped (it is the flag's value, not an independent flag). Trailing value flag with no next token = error. Subset enforcement: every `ValueFlags` entry must also be in `AllowedFlags`.

### `engine/command_test.go`

3 new tests for `ValueFlags` (skips next, trailing errors, subset enforced).

### `contracts/go/contracts.go`

Add `ValueFlags []string` to `ToolManifest`.

### `contracts/python/orionweave_contracts/models.py`

Add `value_flags: list[str] | None = None` to `ToolManifest`.

### `proxy/ca_test.go`

Add `TestCertPEMContainsNoPrivateKey` — asserts `CertPEM()` output contains no `PRIVATE KEY` block.

### `engine/nuclei_manifest_test.go`

Rename helper calls to match generalised function names.

---

## Go Tests (24 functions)

| Group | Count | Tests |
|-------|-------|-------|
| Manifest | 3 | Golden argv (with `-J report.json`), postForm/speaks_http/tier, single-target guard |
| Exit-code | 3 | Exit 0 extracts, exit 1 extracts, exit 3 skips extraction |
| Truncation | 1 | Truncated stdout fails job |
| Sentinel parser | 6 | Valid, wrong nonce, duplicate begin, missing end, inner markers, empty |
| ValueFlags | 3 | Skips next, trailing errors, subset enforced |
| CA | 1 | CertPEM no private key |
| nft | 1 | Loopback-only rule (loopback allowed, non-loopback dropped) |
| Port | 2 | Pinned port in manifest, missing port errors |
| Report deletion | 2 | defer removes on success and failure |
| Wrapper passive-only | 1 | Wrapper source calls `zap-baseline.py`, never `zap-full-scan.py`/`zap-api-scan.py`/`-a` (whole-token) |
| Controller template guard | 1 | Rejects manifest with active-scan script names |

---

## Key Design Decisions

1. **Report retrieval:** stdout sentinels (not `docker cp`, not bind mount). Per-job nonce validated `[A-Za-z0-9-]+`, unset from env before ZAP launch.
2. **`-z` config:** static only, no dynamic injection. `ValueFlags` contract addition handles `-z` value starting with `-config`.
3. **Method restriction:** OPA scope.rego already enforces GET/HEAD/OPTIONS for safe-active tier (lines 196-199). No new proxy code needed.
4. **Dangerous URL enforcement:** proxy-only via OPA `dangerous_url_hit` and `path_excluded`.
5. **CA trust:** keytool import to tmpfs cacerts, verify with `keytool -list`, fail-closed. Private key never leaves proxy memory.
6. **Evidence redaction:** best-effort regex denylist. `urlsplit` not `urlparse`. `_redact_uri` returns `None` on error. Fragment dropped.
7. **Raw report:** 0600 permissions, `defer os.Remove` on every exit path (success, failure, panic).
8. **ZAP API port:** nft loopback-only rule (dropped api.key injection path). Port determined in WSL2, pinned in nft rule.
9. **Exit-code ordering:** truncation → exit code → sentinel extraction. Exit 3 skips extraction entirely.
10. **Memory:** `-Xmx512m`, 1024m container limit, ~274m headroom.
11. **tmpfs `/zap/wrk`:** `uid=1000,mode=0700,size=20m`. ZAP runs as uid 1000; without explicit uid, tmpfs defaults to root and report write silently fails.
12. **Dedup:** `alertRef` over `pluginid` for `check_id`. Evidence in dedup key.
13. **Confidence=0:** false positive, skipped, counted separately from malformed.
14. **Per-alert instance cap:** 100, counted in `capped_instances`.
15. **Passive-only:** wrapper hardcodes `zap-baseline.py`. Controller guard rejects active-scan template names (whole-token match).

---

## Security Controls

| OWASP | Control |
|-------|---------|
| A5 | Passive-only by wrapper hardcoding `zap-baseline.py`. Wrapper source test + controller template guard (whole-token `-a` match). |
| A5 | `postForm=false`, `maxChildren=50`, `maxDepth=5` in static `-z` config. |
| A1 | OPA GET/HEAD/OPTIONS for safe-active (scope.rego 196-199). |
| A1 | Dangerous URLs blocked by OPA `dangerous_url_hit`. |
| A3 | CA cert only, no private key. Go unit test. keytool fail-closed. |
| A3 | Input sanitization: `safe_text`, `_check_depth`, `_no_duplicate_keys_hook`. |
| CWE-532 | Evidence redaction: cookies, auth headers, JWTs, tokens, path params, userinfo, entropy backstop. Best-effort denylist. |
| A9 | `compute_file_sha256` on raw report. `evidence_sha256` in every Observation. |
| A5 | Raw report 0600, deleted after parse (`defer os.Remove`). |
| A5 | Sentinel nonce prevents collision. Validated and unset before ZAP launch. |
| A5 | ZAP API: nft loopback-only rule (no api.key injection). |

---

## WSL2 Done-Criteria (15 items)

All must pass before WI-6 is complete. Items from memory of the tool (4, 9, 12, 14, 15) — treat mismatch as a plan change, not a bug.

1. ZAP baseline completes without loopback connection errors
2. ZAP connects to HTTPS target without cert errors (CA trust works)
3. POST request through proxy returns 403 for safe-active tier
4. ZAP daemon port determined → pin in nft rule
5. `ajaxSpider.enabled` config key verified or dropped
6. Exit codes verified against actual image
7. Report appears in stdout between sentinels
8. `spider.maxChildren` and `spider.maxDepth` config keys verified
9. `JAVA_TOOL_OPTIONS -Xmx` effective (not overridden by zap.sh)
10. No OOM kill with 1024m limit and 512m heap
11. nft loopback-only rule blocks non-local access to ZAP API port
12. Report at `/zap/wrk/report.json` when `-J report.json` passed (no doubled path)
13. `grep -E` exists in ZAP image
14. `-P` flag confirmed in `zap-baseline.py` (or alternative port-pinning method identified)
15. Report file actually written to `/zap/wrk/report.json` (tmpfs writable by uid 1000, not just exit code 0)

---

## Edits to Apply During Implementation (from approval)

1. **`-a` whole-token match.** Both `TestWrapperCallsBaselineOnly` and controller template guard must match `-a` as a whole token, not a substring (substring hits `-allow`, `-api` in `-z` string). Add a test where `-z` contains `-api` and the guard still passes, plus a mutation that makes it substring again.

2. **Matcher over-reach docstring.** `_key`/`-key` over-redact `sort_key`/`primary_key` (safe direction). Evidence regex and `_is_sensitive_param` differ on `monkey` — test must assert the difference, not imply they agree.

3. **Manifest template quoting.** The `-z` value must be one YAML list element with no embedded quotes. Golden argv confirms the config string as a single unquoted token.

4. **Test counting convention.** "43 adapter tests" counts test functions, not parametrized cases. State this explicitly in test file docstring.

---

## VAPT Plan

Separate subagent reviews adapter, manifest, Dockerfile, wrapper. Hand-mutation coverage target: all caught. Limitation: same-model VAPT is not truly independent — recommend human review per issue #17.

---

## Human Review Scope (Issue #17)

- Sentinel parser (trust-boundary code)
- Wrapper script (trust-boundary code, runs in container)
- URI redactor (trust-boundary code)
- TOCTOU analysis of stdout path
- Redaction patterns (best-effort denylist — sufficient for real ZAP output?)
- Final sensitive-param exact/suffix/substring list
- Wrapper-based passive-only test (from memory, not image)
- `-J` path handling (from memory, not image — verify ZAP prepends `/zap/wrk/`)
- `-P` flag existence (from memory, not image)
- nft API port rule
- tmpfs uid/mode for `/zap/wrk`

---

## Items Deferred to Implementation

- ZAP add-on audit and `--network=none` smoke test
- `max_targets` manifest field generalisation (`manifest.Name == "zap"` guard for now)
- Timeout tuning if WSL2 shows tightness (600s with margin)

---

## Plan History

Eight review rounds (v1 through v8). Full history in `context.md` Entry 158.

- **v1→v2:** 7 must-fix (passive-only reliance on flags, CA silent failure, tmpfs lost on exit, missing file changes, CWE-532 wrong, contradictions, dedup)
- **v2→v3:** 3 blockers (docker cp fails, `-z` rejected by checkAllowedFlags, dynamic injection path)
- **v3→v4:** 3 blockers (docker cp can't read tmpfs, ValueFlags needed, injection eliminated)
- **v4→v5:** 6 must-fix (set -e kills exit capture, bash arrays under /bin/sh, API key, stdout cap, redaction bugs, report retention)
- **v5→v6:** 5 must-fix (JAVA_TOOL_OPTIONS missing, urlparse vs urlsplit, _redact_uri crashes, nonce unvalidated, report kept on failure)
- **v6→v7:** 2 must-fix (sensitive param suffix matching broken, `-J` path doubling)
- **v7→v8:** 2 must-fix (manifest template errors, passive-only test on wrong layer)
- **Approval edits:** 4 items (whole-token `-a`, matcher docstring, YAML quoting, test counting)
