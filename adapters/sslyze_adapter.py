"""Defensive SSLyze JSON adapter for OrionWeave Phase 3.

Distinguishes valid scans with zero findings (returns []) from malformed JSON
or invalid schemas (raises ValueError so callers fail closed).
"""

from __future__ import annotations

import json
from pathlib import Path

from _common import compute_file_sha256, require_tool_version, safe_text
from orionweave_contracts import Observation, ScanJob

MAX_RAW_BYTES = 8 * 1024 * 1024

_PROTOCOL_KEYS = (
    ("ssl_2_0_cipher_suites", "SSL 2.0", "high"),
    ("ssl_3_0_cipher_suites", "SSL 3.0", "high"),
    ("tls_1_0_cipher_suites", "TLS 1.0", "medium"),
    ("tls_1_1_cipher_suites", "TLS 1.1", "medium"),
    ("tls_1_2_cipher_suites", "TLS 1.2", "info"),
    ("tls_1_3_cipher_suites", "TLS 1.3", "info"),
)


def parse(raw_path: Path, job: ScanJob, evidence_ref: str | None = None) -> list[Observation]:
    # Contract: malformed or unknown tool output raises ValueError so callers can fail the job closed.
    if not raw_path.exists():
        raise ValueError(f"sslyze output file not found: {raw_path}")
    size = raw_path.stat().st_size
    if size > MAX_RAW_BYTES:
        raise ValueError(f"sslyze output exceeds {MAX_RAW_BYTES} byte limit ({size} bytes)")

    raw_text = raw_path.read_text(encoding="utf-8", errors="replace").strip()
    if not raw_text:
        raise ValueError("sslyze output is empty")

    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"sslyze output is not valid JSON: {exc}") from exc

    if not isinstance(payload, dict) or not isinstance(payload.get("server_scan_results"), list):
        raise ValueError("sslyze output schema invalid: missing 'server_scan_results' list")  # noqa: TRY004 - schema errors are parse failures by contract
    if not payload["server_scan_results"]:
        raise ValueError("sslyze output incomplete: empty 'server_scan_results'")

    sha = compute_file_sha256(raw_path)
    ref = evidence_ref or f"evidence/{job.job_id}/{raw_path.name}"
    observations: list[Observation] = []
    seen_targets: set[tuple[str, int | None]] = set()
    seen_hosts: set[str] = set()

    for entry in payload["server_scan_results"]:
        if not isinstance(entry, dict):
            raise ValueError("sslyze output schema invalid: scan result entry is not an object")  # noqa: TRY004 - schema errors are parse failures by contract

        loc = entry.get("server_location") or {}
        host = safe_text(loc.get("hostname"), max_len=253) or safe_text(loc.get("ip_address"), max_len=253)
        if not host:
            raise ValueError("sslyze output schema invalid: missing server_location host/ip")
        ip_addr = safe_text(loc.get("ip_address"), max_len=253)
        port_val = loc.get("port") if isinstance(loc.get("port"), int) else None
        for h in (host, ip_addr):
            if h:
                seen_hosts.add(h.lower())
                seen_targets.add((h.lower(), port_val))

        scan_status = entry.get("scan_status")
        if scan_status != "COMPLETED":
            raise ValueError(f"sslyze scan incomplete for {host}: scan_status={scan_status!r}")
        scan_result = entry.get("scan_result")
        if not isinstance(scan_result, dict):
            raise ValueError(f"sslyze scan incomplete for {host}: missing 'scan_result'")  # noqa: TRY004

        for key, label, sev in _PROTOCOL_KEYS:
            cmd = scan_result.get(key)
            if cmd is None:
                continue
            if not isinstance(cmd, dict):
                raise ValueError(f"sslyze command {key} invalid for {host}")  # noqa: TRY004
            cmd_status = cmd.get("status")
            if cmd_status != "COMPLETED":
                raise ValueError(f"sslyze command {key} failed for {host}: status={cmd_status!r}")
            result = cmd.get("result")
            if not isinstance(result, dict):
                raise ValueError(f"sslyze command {key} missing result for {host}")  # noqa: TRY004
            if len(observations) >= job.max_observations:
                continue
            accepted = result.get("accepted_cipher_suites")
            if not isinstance(accepted, list) or not accepted:
                continue
            observations.append(
                Observation(
                    tool="sslyze",
                    tool_version=require_tool_version(job),
                    engine_family="nablac0d3-sslyze",
                    tier=job.tier,
                    category="tls",
                    target=host,
                    title=f"{label} accepted on {host} ({len(accepted)} suites)",
                    severity=sev,
                    check_id=f"sslyze:protocol:{key}",
                    metadata={
                        "protocol": label,
                        "accepted_count": len(accepted),
                    },
                    evidence_ref=ref,
                    evidence_sha256=sha,
                )
            )

        certinfo = scan_result.get("certificate_info")
        if certinfo is not None:
            if not isinstance(certinfo, dict):
                raise ValueError(f"sslyze certificate_info invalid for {host}")
            if certinfo.get("status") != "COMPLETED" or not isinstance(certinfo.get("result"), dict):
                raise ValueError(f"sslyze certificate_info incomplete for {host}: status={certinfo.get('status')!r}")
            if len(observations) < job.max_observations:
                deployments = certinfo["result"].get("certificate_deployments") or []
                if isinstance(deployments, list) and deployments:
                    dep = deployments[0] if isinstance(deployments[0], dict) else {}
                    chain = dep.get("received_certificate_chain") or []
                    subject = ""
                    if isinstance(chain, list) and chain and isinstance(chain[0], dict):
                        subject = safe_text(chain[0].get("subject"), max_len=253)
                    observations.append(
                        Observation(
                            tool="sslyze",
                            tool_version=require_tool_version(job),
                            engine_family="nablac0d3-sslyze",
                            tier=job.tier,
                            category="tls",
                            target=host,
                            title=f"TLS certificate inspected: {host}",
                            severity="info",
                            check_id="sslyze:certificate",
                            metadata={"subject": subject},
                            evidence_ref=ref,
                            evidence_sha256=sha,
                        )
                    )

    for raw_target in job.targets:
        t_clean = raw_target.strip().lower()
        if not t_clean:
            continue
        if ":" in t_clean and not t_clean.startswith("["):
            t_host, t_port_str = t_clean.rsplit(":", 1)
            if t_port_str.isdigit():
                if (t_host, int(t_port_str)) not in seen_targets:
                    raise ValueError(f"sslyze output missing requested target {raw_target}")
                continue
        if t_clean not in seen_hosts:
            raise ValueError(f"sslyze output missing requested target {raw_target}")

    return observations
