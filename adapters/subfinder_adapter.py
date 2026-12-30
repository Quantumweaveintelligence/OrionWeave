"""Defensive Subfinder JSONL adapter for OrionWeave Phase 2."""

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
        source = safe_text(rec.get("source"), max_len=64)
        observations.append(
            Observation(
                tool="subfinder",
                tool_version=require_tool_version(job),
                engine_family="projectdiscovery-subfinder",
                tier=job.tier,
                category="recon",
                target=host,
                title=f"Subdomain discovered: {host}",
                severity="info",
                check_id="subfinder:subdomain",
                metadata={"source": source} if source else None,
                evidence_ref=ref,
                evidence_sha256=sha,
            )
        )
    return observations
