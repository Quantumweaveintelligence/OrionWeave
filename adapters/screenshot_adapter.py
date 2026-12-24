"""Defensive parser for OrionWeave hostile-page screenshot container output."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from adapters._common import _check_depth, _no_duplicate_keys_hook, safe_text

_URL_SECRET_RE = re.compile(
    r"([?&](?:token|key|api_key|apikey|secret|password|auth|jwt|session|code)=)[^&\s#]+",
    re.IGNORECASE,
)


def _redact_url(raw_url: str) -> str:
    cleaned = safe_text(raw_url, max_len=2048)
    return _URL_SECRET_RE.sub(r"\1[REDACTED]", cleaned)


def parse(raw_path: Path) -> dict[str, Any]:
    """Validate and sanitize container screenshot JSON without trusting container hashes."""
    text = raw_path.read_text(encoding="utf-8", errors="replace").strip()
    if not text:
        raise ValueError("screenshot output is empty")
    try:
        doc = json.loads(text, object_pairs_hook=_no_duplicate_keys_hook)
    except (json.JSONDecodeError, ValueError) as exc:
        raise ValueError(f"screenshot output is not valid JSON: {exc}") from exc
    _check_depth(doc)
    if not isinstance(doc, dict):
        raise ValueError("screenshot output schema invalid: expected JSON object")

    status = doc.get("status")
    if status not in ("captured", "blank", "failed"):
        raise ValueError(f"screenshot output invalid status: {status!r}")

    http_status = doc.get("http_status", 0)
    if not isinstance(http_status, int) or isinstance(http_status, bool):
        raise ValueError("screenshot output invalid http_status")
    if http_status >= 400:
        status = "failed"

    out: dict[str, Any] = {
        "url": _redact_url(str(doc.get("url") or "")),
        "status": status,
        "reason": safe_text(doc.get("reason") or "", max_len=300),
        "http_status": http_status,
    }
    if status == "captured":
        red_b64 = doc.get("redacted_png_b64")
        if not isinstance(red_b64, str) or not red_b64:
            raise ValueError("captured screenshot missing redacted_png_b64")
        out["redacted_png_b64"] = red_b64
        if isinstance(doc.get("raw_png_b64"), str) and doc["raw_png_b64"]:
            out["raw_png_b64"] = doc["raw_png_b64"]
    return out
