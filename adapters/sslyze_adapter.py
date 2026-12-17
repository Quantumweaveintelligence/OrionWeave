"""Defensive SSLyze JSON adapter for OrionWeave Phase 3.

Distinguishes valid scans with zero findings (returns []) from malformed JSON
or invalid schemas (raises ValueError so callers fail closed).
"""

from __future__ import annotations

import json
from pathlib import Path

from _common import compute_file_sha256, safe_text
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

    sha = compute_file_sha256(raw_path)
    ref = evidence_ref or f"evidence/{job.job_id}/{raw_path.name}"
    observations: list[Observation] = []

    for entry in payload["server_scan_results"]:
        if len(observations) >= job.max_observations:
            break
        if not isinstance(entry, dict):
            raise ValueError("sslyze output schema invalid: scan result entry is not an object")  # noqa: TRY004 - schema errors are parse failures by contract

        loc = entry.get("server_location") or {}
        host = safe_text(loc.get("hostname"), max_len=253) or safe_text(loc.get("ip_address"), max_len=253)
        if not host:
            continue
        scan_result = entry.get("scan_result")
        if not isinstance(scan_result, dict):
            # Target may have had a connectivity error; skip without crashing.
            continue

        for key, label, sev in _PROTOCOL_KEYS:
            if len(observations) >= job.max_observations:
                break
            cmd = scan_result.get(key)
            if not isinstance(cmd, dict):
                continue
            result = cmd.get("result")
            if not isinstance(result, dict):
                continue
            accepted = result.get("accepted_cipher_suites")
            if not isinstance(accepted, list) or not accepted:
                continue
            observations.append(
                Observation(
                    tool="sslyze",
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

        if len(observations) >= job.max_observations:
            break
        certinfo = scan_result.get("certificate_info")
        if isinstance(certinfo, dict) and isinstance(certinfo.get("result"), dict):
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

    return observations
