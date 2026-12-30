"""Defensive CDNCheck JSONL adapter for OrionWeave Phase 2."""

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
        target = safe_text(rec.get("input") or rec.get("ip"), max_len=253)
        if not target:
            continue
        is_cdn = bool(rec.get("cdn")) if isinstance(rec.get("cdn"), bool) else False
        cdn_name = safe_text(rec.get("cdn_name"), max_len=64)
        cdn_type = safe_text(rec.get("cdn_type"), max_len=64)
        observations.append(
            Observation(
                tool="cdncheck",
                tool_version=require_tool_version(job),
                engine_family="projectdiscovery-cdncheck",
                tier=job.tier,
                category="recon",
                target=target,
                title=f"CDN check: {target}" + (f" ({cdn_name})" if is_cdn and cdn_name else ""),
                severity="info",
                check_id="cdncheck:shared-cdn" if is_cdn else "cdncheck:direct",
                metadata={"cdn": is_cdn, "cdn_name": cdn_name, "cdn_type": cdn_type},
                evidence_ref=ref,
                evidence_sha256=sha,
            )
        )
    return observations
