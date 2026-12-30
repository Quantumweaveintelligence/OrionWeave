"""Defensive Nuclei JSONL adapter for OrionWeave Phase 3.

Parses Nuclei -jsonl output into Observation models. Tracks skipped lines
and cap truncation so callers can audit data loss. Raises ValueError when
the output file is missing or every line fails to parse (all-garbage).
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from _common import (
    MAX_LINE_BYTES,
    _check_depth,
    _no_duplicate_keys_hook,
    compute_file_sha256,
    require_tool_version,
    safe_text,
)
from orionweave_contracts import Observation, ScanJob

_VALID_SEVERITIES = frozenset({"info", "low", "medium", "high", "critical"})

_TYPE_TO_CATEGORY: dict[str, str] = {
    "http": "web",
    "dns": "network",
    "tcp": "network",
    "ssl": "network",
    "network": "network",
}

_MAX_EXTRACTED_ITEMS = 10
_MAX_EXTRACTED_LEN = 512


@dataclass
class NucleiParseResult:
    observations: list[Observation] = field(default_factory=list)
    skipped_lines: int = 0
    truncated_by_cap: bool = False


def parse(
    raw_path: Path, job: ScanJob, evidence_ref: str | None = None
) -> NucleiParseResult:
    if not raw_path.exists():
        raise ValueError(f"nuclei output file not found: {raw_path}")

    file_size = raw_path.stat().st_size
    if file_size == 0:
        return NucleiParseResult()

    evidence_sha256 = compute_file_sha256(raw_path)
    ref = evidence_ref or f"evidence/{job.job_id}/{raw_path.name}"
    result = NucleiParseResult()
    seen: set[tuple[str, ...]] = set()

    with raw_path.open("rb") as fh:
        while True:
            if len(result.observations) >= job.max_observations:
                next_byte = fh.read(1)
                if next_byte:
                    result.truncated_by_cap = True
                break

            raw_line = fh.readline(MAX_LINE_BYTES + 1)
            if not raw_line:
                break

            if len(raw_line) > MAX_LINE_BYTES:
                while not raw_line.endswith(b"\n"):
                    chunk = fh.readline(MAX_LINE_BYTES)
                    if not chunk:
                        break
                    raw_line = chunk
                result.skipped_lines += 1
                continue

            try:
                line_str = raw_line.decode("utf-8", errors="strict").strip()
            except UnicodeDecodeError:
                result.skipped_lines += 1
                continue

            if not line_str:
                continue

            try:
                rec = json.loads(
                    line_str, object_pairs_hook=_no_duplicate_keys_hook
                )
                _check_depth(rec)
            except (json.JSONDecodeError, ValueError, RecursionError):
                result.skipped_lines += 1
                continue

            if not isinstance(rec, dict):
                result.skipped_lines += 1
                continue

            obs = _record_to_observation(rec, job, ref, evidence_sha256)
            if obs is None:
                result.skipped_lines += 1
                continue

            dedup_key = _make_dedup_key(obs, rec)
            if dedup_key in seen:
                continue
            seen.add(dedup_key)

            result.observations.append(obs)

    if file_size > 0 and result.skipped_lines > 0 and len(result.observations) == 0:
        raise ValueError(
            f"nuclei output: all {result.skipped_lines} lines failed to parse"
        )

    return result


def _record_to_observation(
    rec: dict[str, Any],
    job: ScanJob,
    ref: str,
    evidence_sha256: str,
) -> Observation | None:
    raw_tid = rec.get("template-id")
    if not isinstance(raw_tid, str):
        return None
    template_id = safe_text(raw_tid, max_len=128)
    if not template_id:
        return None

    info = rec.get("info")
    if not isinstance(info, dict):
        return None
    raw_sev = info.get("severity")
    if not isinstance(raw_sev, str):
        return None

    severity = raw_sev.strip().lower()
    if severity == "unknown":
        severity = "info"
    if severity not in _VALID_SEVERITIES:
        return None

    matched_at = safe_text(rec.get("matched-at"), max_len=2048)
    host = safe_text(rec.get("host"), max_len=2048)
    target = matched_at or host
    if not target:
        return None

    raw_type = rec.get("type")
    category = _TYPE_TO_CATEGORY.get(str(raw_type).lower(), "web") if raw_type else "web"

    info_name = safe_text(info.get("name"), max_len=256)
    title = f"nuclei {template_id}: {info_name}" if info_name else f"nuclei {template_id}"

    matcher_name = safe_text(rec.get("matcher-name"), max_len=128) or None
    extracted = _sanitize_extracted(rec.get("extracted-results"))
    ip_addr = safe_text(rec.get("ip"), max_len=253) or None
    port = rec.get("port") if isinstance(rec.get("port"), int) else None

    metadata: dict[str, Any] = {
        "template_id": template_id,
        "ip": ip_addr,
        "port": port,
    }
    if matcher_name:
        metadata["matcher_name"] = matcher_name
    if extracted:
        metadata["extracted_results"] = extracted

    return Observation(
        tool="nuclei",
        tool_version=require_tool_version(job),
        engine_family="projectdiscovery-nuclei",
        tier=job.tier,
        category=category,
        target=target,
        title=title,
        severity=severity,
        check_id=f"nuclei:{template_id}",
        metadata=metadata,
        evidence_ref=ref,
        evidence_sha256=evidence_sha256,
    )


def _sanitize_extracted(raw: Any) -> list[str] | None:
    if raw is None:
        return None
    if isinstance(raw, list):
        items = [safe_text(item, max_len=_MAX_EXTRACTED_LEN) for item in raw[:_MAX_EXTRACTED_ITEMS]]
        return [i for i in items if i] or None
    if isinstance(raw, str):
        val = safe_text(raw, max_len=_MAX_EXTRACTED_LEN)
        return [val] if val else None
    return None


def _make_dedup_key(obs: Observation, rec: dict[str, Any]) -> tuple[str, ...]:
    matcher = safe_text(rec.get("matcher-name"), max_len=128) or ""
    extracted = _sanitize_extracted(rec.get("extracted-results"))
    ext_str = "|".join(extracted) if extracted else ""
    return (obs.metadata["template_id"], obs.target, matcher, ext_str)
