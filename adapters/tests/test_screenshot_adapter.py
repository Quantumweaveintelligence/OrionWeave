"""Tests for screenshot_adapter.py."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from adapters import screenshot_adapter


def test_screenshot_adapter_redacts_url_secrets_and_rejects_403(tmp_path: Path) -> None:
    p = tmp_path / "ok.json"
    p.write_text(
        json.dumps(
            {
                "url": "https://example.com/cb?token=supersecret123&page=1",
                "status": "captured",
                "http_status": 200,
                "redacted_png_b64": "iVBORw0KGgo=",
            }
        ),
        encoding="utf-8",
    )
    res = screenshot_adapter.parse(p)
    assert res["status"] == "captured"
    assert "supersecret123" not in res["url"]
    assert "[REDACTED]" in res["url"]

    p403 = tmp_path / "403.json"
    p403.write_text(
        json.dumps(
            {
                "url": "https://example.com/",
                "status": "captured",
                "http_status": 403,
                "redacted_png_b64": "iVBORw0KGgo=",
            }
        ),
        encoding="utf-8",
    )
    res403 = screenshot_adapter.parse(p403)
    assert res403["status"] == "failed"


def test_screenshot_adapter_rejects_invalid_json_or_missing_png(tmp_path: Path) -> None:
    bad = tmp_path / "bad.json"
    bad.write_text("{broken", encoding="utf-8")
    with pytest.raises(ValueError, match="not valid JSON"):
        screenshot_adapter.parse(bad)

    missing = tmp_path / "missing.json"
    missing.write_text(json.dumps({"url": "https://example.com", "status": "captured", "http_status": 200}), encoding="utf-8")
    with pytest.raises(ValueError, match="redacted_png_b64"):
        screenshot_adapter.parse(missing)
