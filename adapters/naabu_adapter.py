"""Defensive Naabu JSON adapter for OrionWeave Phase 2."""

from __future__ import annotations

import hashlib
import html
import json
from pathlib import Path
from typing import Any

from _common import require_tool_version
from orionweave_contracts import Observation, ScanJob

MAX_LINE_BYTES = 1024 * 1024  # 1 MiB per line
MAX_JSON_DEPTH = 32


class _DepthOrDupError(ValueError):
    pass


def _no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise _DepthOrDupError(f"duplicate json key: {k}")
        obj[k] = v
    return obj


def _check_depth(obj: Any, depth: int = 0) -> None:
    if depth > MAX_JSON_DEPTH:
        raise _DepthOrDupError(f"json depth exceeds {MAX_JSON_DEPTH}")
    if isinstance(obj, dict):
        for v in obj.values():
            _check_depth(v, depth + 1)
    elif isinstance(obj, list):
        for item in obj:
            _check_depth(item, depth + 1)


def _compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def parse(raw_path: Path, job: ScanJob, evidence_ref: str | None = None) -> list[Observation]:
    """Parse Naabu JSON output defensively into Observation models.

    Naabu outputs one JSON object per line with fields: host, ip, port, protocol, timestamp.

    - Computes evidence_sha256 from stored raw bytes (never trusts tool output).
    - Skips oversized lines (>1 MiB), invalid UTF-8, duplicate keys, and deeply nested JSON.
    - Caps total observations at job.max_observations.
    - Escapes target-derived text fields so hostile HTML/JS cannot execute in downstream consumers.
    """
    if not raw_path.exists():
        return []

    evidence_sha256 = _compute_file_sha256(raw_path)
    ref = evidence_ref or f"evidence/{job.job_id}/{raw_path.name}"
    observations: list[Observation] = []

    with raw_path.open("rb") as fh:
        while len(observations) < job.max_observations:
            raw_line = fh.readline(MAX_LINE_BYTES + 1)
            if not raw_line:
                break
            if len(raw_line) > MAX_LINE_BYTES:
                while not raw_line.endswith(b"\n"):
                    chunk = fh.readline(MAX_LINE_BYTES)
                    if not chunk:
                        break
                    raw_line = chunk
                continue

            try:
                line_str = raw_line.decode("utf-8", errors="strict").strip()
            except UnicodeDecodeError:
                continue

            if not line_str:
                continue

            try:
                rec = json.loads(line_str, object_pairs_hook=_no_duplicate_keys_hook)
                _check_depth(rec)
            except (json.JSONDecodeError, _DepthOrDupError, RecursionError):
                continue

            if not isinstance(rec, dict):
                continue

            host = str(rec.get("host") or rec.get("ip") or "").strip()
            if not host:
                continue

            port = rec.get("port")
            if not isinstance(port, int) or port < 1 or port > 65535:
                continue

            protocol = str(rec.get("protocol") or "tcp").strip().lower()

            safe_host = html.escape(host, quote=True)
            observations.append(
                Observation(
                    tool="naabu",
                    tool_version=require_tool_version(job),
                    engine_family="projectdiscovery-naabu",
                    tier=job.tier,
                    category="recon",
                    target=f"{safe_host}:{port}",
                    title=f"Open port: {safe_host}:{port}/{protocol}",
                    severity="info",
                    check_id="naabu:open-port",
                    metadata={
                        "port": port,
                        "protocol": html.escape(protocol, quote=True),
                        "host": safe_host,
                    },
                    evidence_ref=ref,
                    evidence_sha256=evidence_sha256,
                )
            )

    return observations
