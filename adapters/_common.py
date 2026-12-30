"""Shared defensive JSONL parsing helpers for OrionWeave recon adapters."""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterator
from pathlib import Path
from typing import Any

MAX_LINE_BYTES = 1024 * 1024  # 1 MiB per JSONL line
MAX_JSON_DEPTH = 32
MAX_OBSERVATIONS_CAP = 50000
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f]")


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


def compute_file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def safe_text(value: Any, max_len: int = 512) -> str:
    """Strip control characters and cap length; HTML escaping belongs in the UI layer."""
    return _CTRL_RE.sub("", str(value or "")).strip()[:max_len]


def require_tool_version(job: Any) -> str:
    """Return non-empty ScanJob.tool_version or fail closed."""
    tv = getattr(job, "tool_version", None)
    if not isinstance(tv, str) or not tv.strip():
        raise ValueError("ScanJob.tool_version is required")
    return tv.strip()


def iter_jsonl_records(raw_path: Path, max_records: int) -> Iterator[dict[str, Any]]:
    """Yield validated JSON objects from raw_path up to min(max_records, MAX_OBSERVATIONS_CAP)."""
    limit = max(0, min(max_records, MAX_OBSERVATIONS_CAP))
    count = 0
    with raw_path.open("rb") as fh:
        while count < limit:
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
            count += 1
            yield rec
