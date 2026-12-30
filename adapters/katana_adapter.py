"""Defensive Katana JSONL adapter for OrionWeave Phase 2."""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlsplit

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
        req = rec.get("request") if isinstance(rec.get("request"), dict) else {}
        endpoint = safe_text(req.get("endpoint") or rec.get("url"), max_len=2048)
        if not endpoint:
            continue
        if urlsplit(endpoint).scheme.lower() not in {"http", "https"}:
            continue
        method = safe_text(req.get("method") or "GET", max_len=16).upper()
        source = safe_text(req.get("source"), max_len=1024)
        observations.append(
            Observation(
                tool="katana",
                tool_version=require_tool_version(job),
                engine_family="projectdiscovery-katana",
                tier=job.tier,
                category="recon",
                target=endpoint,
                title=f"URL crawled: {method} {endpoint}",
                severity="info",
                check_id="katana:endpoint",
                metadata={"method": method, "source": source},
                evidence_ref=ref,
                evidence_sha256=sha,
            )
        )
    return observations
