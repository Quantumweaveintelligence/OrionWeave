# OrionWeave Sandbox Threat Model & Crash-Window Policy

## Trust Boundaries & Controls

| Asset | Threat / Attacker | Boundary | Control |
|---|---|---|---|
| Client target & third-party hosts | Compromised or hostile tool container / target JS | `ow-br-<job>` bridge <-> host netns | Host-netns `inet` `nftables` (`priority -10` ahead of Docker), `runsc` gVisor, `--cap-drop=ALL`, `--read-only`, no Docker socket |
| IP/port scope & anti-spoof | Raw-socket IP spoofing from tool container | `ow-br-<job>` `forward` / `input` | `iifname "ow-br-<job>" ip saddr != <PauseIP> drop` ahead of allow rules + `--cap-drop=ALL` |
| HTTP method/path/GraphQL/SSRF | Tool ignoring `HTTP_PROXY`, SSRF to metadata/private IPs | `prerouting` DNAT -> Go transparent proxy | `speaks_http` DNAT all allowed TCP ports to `172.31.0.1:<proxyPort>`; missing DNAT fails closed (`default_drop_fwd`); OPA embedded + SSRF denylist + pinned DNS |
| DNS exfiltration / rebinding | Tool querying external resolvers | `ow-br-<job>` UDP/TCP 53 | Only `172.31.0.1:5353` `PinnedDNSStub` allowed (`allow_dns_in`); out-of-scope names return `REFUSED` (`RCODE=5`); all other UDP dropped |
| Concurrent job isolation | Shared UID/bridge cross-job interference | Host lock & netns | Kernel `flock` with `O_CLOEXEC` + `LOCK_NB` single-job gate; per-job bridge `ow-br-<8hex>`; preflight checks kernel `>= 5.2`, pinned `runsc`, `br_netfilter`, and Docker `iptables` firewall backend |
| Abort / crash cleanup | Stale `ct state established,related` reuse or orphaned containers | Host `conntrack` + Docker | `Abort` atomically replaces table with drop-only chains and deletes conntrack by `PauseIP` and `JobMark`; `Reap` sweeps orphaned containers, `ow_job_*` tables, `ow-net-*` networks, stale locks, and `PauseIP` conntrack |

## Crash-Window Policy (SIGKILL / Unclean Engine Exit)

If the OrionWeave engine process is terminated with `SIGKILL`, the kernel immediately closes its `flock` file descriptor (Go's `os.OpenFile` sets `O_CLOEXEC`, and no child process receives the fd via `ExtraFiles`). Until cleanup runs, any already-running workload container retains access *only* to the job's previously allowed destinations under the existing `ow_job_*` setup ruleset.

**Policy & Targeted Bounds:**
1. **Network-Access Bound (`~5s` targeted bound, assuming supervisor restart and `Reap()` succeed):** Production deployments run the engine under `systemd` (`Restart=always`, `RestartSec=2s`, `StartLimitIntervalSec=0` so repeated crashes are not rate-limited, and startup `Start()` -> `ReapWithRetry()` inside the engine rather than an unrecoverable `ExecStartPre`). If `Start()` fails due to a broken Docker daemon or failing `Reap()` retries, the engine transitions to `EngineTainted` and calls `exitFunc(1)` so `systemd` restarts it (only a cancelled `Start()` reverts to `EngineUnstarted`). Assuming the supervisor restarts and `Reap()` succeeds, orphaned `ow_job_*` nft tables, `PauseIP` conntrack flows, and containers are swept within a **~5 second targeted bound** (`RestartSec` + `Reap()`). Host reboots clear in-memory `nftables`/conntrack automatically; an engine or supervisor failure beyond this bound is mitigated by control (2).
2. **Orphaned Container Process Fallback (`<= ToolTimeoutSeconds`, max `600s`):** `JobController.RunJob` wraps tool execution in `context.WithTimeout(jobCtx, spec.Timeout)` and removes timed-out containers (`docker rm -f`); an in-container `timeout -k 5` entrypoint wrapper will be enforced in `DockerRunner` for the `SIGKILL`-without-supervisor case.
