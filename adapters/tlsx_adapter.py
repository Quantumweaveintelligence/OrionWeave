"""Defensive TLSx JSONL adapter for OrionWeave Phase 2."""

from __future__ import annotations

from pathlib import Path

from _common import (
    compute_file_sha256,
    iter_jsonl_records,
    require_tool_version,
    safe_text,
)
from orionweave_contracts import Observation, ScanJob


def parse(raw_path: Path, job: ScanJob, evidence_ref: str | None = None) -> list[Observation]:
    if not raw_path.exists():
        return []
    sha = compute_file_sha256(raw_path)
    ref = evidence_ref or f"evidence/{job.job_id}/{raw_path.name}"
    observations: list[Observation] = []
    for rec in iter_jsonl_records(raw_path, job.max_observations):
        host = safe_text(rec.get("host"), max_len=253).lower()
        if not host:
            continue
        cn = safe_text(rec.get("subject_cn"), max_len=253)
        raw_san = rec.get("subject_an")
        san = [safe_text(x, 253).lower() for x in raw_san[:100]] if isinstance(raw_san, list) else []
        tls_ver = safe_text(rec.get("tls_version"), max_len=32)
        observations.append(
            Observation(
                tool="tlsx",
                tool_version=require_tool_version(job),
                engine_family="projectdiscovery-tlsx",
                tier=job.tier,
                category="tls",
                target=host,
                title=f"TLS certificate inspected: {host}",
                severity="info",
                check_id="tlsx:certificate",
                metadata={"subject_cn": cn, "subject_an": san, "tls_version": tls_ver},
                evidence_ref=ref,
                evidence_sha256=sha,
            )
        )
    return observations
