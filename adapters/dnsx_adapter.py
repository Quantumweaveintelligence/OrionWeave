"""Defensive DNSx JSONL adapter for OrionWeave Phase 2."""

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
        a_recs = [safe_text(x, 64) for x in rec.get("a", [])[:50]] if isinstance(rec.get("a"), list) else []
        aaaa_recs = [safe_text(x, 64) for x in rec.get("aaaa", [])[:50]] if isinstance(rec.get("aaaa"), list) else []
        cname_recs = [safe_text(x, 253) for x in rec.get("cname", [])[:20]] if isinstance(rec.get("cname"), list) else []
        observations.append(
            Observation(
                tool="dnsx",
                tool_version=require_tool_version(job),
                engine_family="projectdiscovery-dnsx",
                tier=job.tier,
                category="recon",
                target=host,
                title=f"DNS record resolved: {host}",
                severity="info",
                check_id="dnsx:record",
                metadata={"a": a_recs, "aaaa": aaaa_recs, "cname": cname_recs},
                evidence_ref=ref,
                evidence_sha256=sha,
            )
        )
    return observations
