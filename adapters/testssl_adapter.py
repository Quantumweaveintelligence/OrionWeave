"""Defensive testssl.sh JSON adapter for OrionWeave Phase 3.

Distinguishes valid scans with zero findings (returns []) from malformed JSON
or unknown schemas (raises ValueError so callers fail closed).
"""

from __future__ import annotations

import json
from pathlib import Path

from _common import compute_file_sha256, safe_text
from orionweave_contracts import Observation, ScanJob

MAX_RAW_BYTES = 8 * 1024 * 1024

_SEVERITY_MAP = {
    "OK": "info",
    "INFO": "info",
    "LOW": "low",
    "WARN": "low",
    "MEDIUM": "medium",
    "HIGH": "high",
    "CRITICAL": "critical",
    "FATAL": "info",
}


def parse(raw_path: Path, job: ScanJob, evidence_ref: str | None = None) -> list[Observation]:
    # Contract: malformed or unknown tool output raises ValueError so callers can fail the job closed.
    if not raw_path.exists():
        raise ValueError(f"testssl output file not found: {raw_path}")
    size = raw_path.stat().st_size
    if size > MAX_RAW_BYTES:
        raise ValueError(f"testssl output exceeds {MAX_RAW_BYTES} byte limit ({size} bytes)")

    raw_text = raw_path.read_text(encoding="utf-8", errors="replace").strip()
    if not raw_text:
        raise ValueError("testssl output is empty")

    try:
        payload = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ValueError(f"testssl output is not valid JSON: {exc}") from exc

    if not isinstance(payload, list):
        raise ValueError(f"testssl output schema invalid: expected JSON array, got {type(payload).__name__}")  # noqa: TRY004 - schema errors are parse failures by contract

    sha = compute_file_sha256(raw_path)
    ref = evidence_ref or f"evidence/{job.job_id}/{raw_path.name}"
    observations: list[Observation] = []

    for rec in payload:
        if len(observations) >= job.max_observations:
            break
        if not isinstance(rec, dict):
            raise ValueError("testssl output schema invalid: array element is not an object")  # noqa: TRY004 - schema errors are parse failures by contract
        raw_id = rec.get("id")
        severity = rec.get("severity")
        if not isinstance(raw_id, str) or not isinstance(severity, str):
            raise ValueError("testssl output schema invalid: 'id' and 'severity' must be strings")  # noqa: TRY004 - schema errors are parse failures by contract
        finding_id = safe_text(raw_id, max_len=128)
        raw_sev = safe_text(severity, max_len=32).upper()
        if not finding_id or not raw_sev:
            raise ValueError("testssl output schema invalid: missing required 'id' or 'severity'")

        sev = _SEVERITY_MAP.get(raw_sev, "info")
        target = safe_text(rec.get("ip"), max_len=253) or safe_text(rec.get("fqdn"), max_len=253)
        if not target:
            continue
        finding_text = safe_text(rec.get("finding"), max_len=512)
        observations.append(
            Observation(
                tool="testssl",
                engine_family="testssl-sh",
                tier=job.tier,
                category="tls",
                target=target,
                title=f"testssl {finding_id}: {finding_text[:120]}" if finding_text else f"testssl {finding_id}",
                severity=sev,
                check_id=f"testssl:{finding_id}",
                metadata={
                    "id": finding_id,
                    "raw_severity": raw_sev,
                    "finding": finding_text,
                    "port": safe_text(rec.get("port"), max_len=16),
                },
                evidence_ref=ref,
                evidence_sha256=sha,
            )
        )
    return observations
