"""Defensive parsing tests for adapters/httpx_adapter.py."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from orionweave_contracts import ScanJob

from adapters.httpx_adapter import parse

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "httpx_sample.jsonl"


def _job(max_obs: int = 5000) -> ScanJob:
    return ScanJob(
        job_id="job-test",
        engagement_id="eng-test",
        tool="httpx",
        tool_version="1.13.1",
        tier="safe-active",
        scope_sha256="b" * 64,
        pinned_dns={"www.example.com": ["93.184.216.34"]},
        targets=["https://www.example.com"],
        max_observations=max_obs,
    )


def test_parse_valid_fixture_escapes_xss_and_hashes_bytes() -> None:
    obs = parse(FIXTURE, _job())
    assert len(obs) == 2
    expected_sha = hashlib.sha256(FIXTURE.read_bytes()).hexdigest()
    assert obs[0].evidence_sha256 == expected_sha
    assert "<script>" not in obs[0].title
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in obs[0].title


def _write_jsonl(path: Path, *lines: bytes) -> Path:
    with path.open("wb") as f:
        for line in lines:
            f.write(line if line.endswith(b"\n") else line + b"\n")
    return path


def test_parse_rejects_oversized_line(tmp_path: Path) -> None:
    p = _write_jsonl(
        tmp_path / "oversized.jsonl",
        b'{"url":"https://www.example.com/big","title":"' + b"A" * (2 * 1024 * 1024) + b'"}',
        b'{"url":"https://www.example.com/ok","status_code":200}',
    )
    obs = parse(p, _job())
    assert len(obs) == 1
    assert obs[0].target == "https://www.example.com/ok"


def test_parse_rejects_deep_nesting(tmp_path: Path) -> None:
    nested: dict = {"a": 1}
    for _ in range(40):
        nested = {"n": nested}
    deep_line = json.dumps({"url": "https://www.example.com/deep", "extra": nested}).encode()
    p = _write_jsonl(
        tmp_path / "deep.jsonl",
        deep_line,
        b'{"url":"https://www.example.com/ok","status_code":200}',
    )
    obs = parse(p, _job())
    assert len(obs) == 1
    assert obs[0].target == "https://www.example.com/ok"


def test_parse_rejects_duplicate_keys(tmp_path: Path) -> None:
    p = _write_jsonl(
        tmp_path / "dups.jsonl",
        b'{"url":"https://www.example.com/dup","url":"https://evil.com"}',
        b'{"url":"https://www.example.com/ok","status_code":200}',
    )
    obs = parse(p, _job())
    assert len(obs) == 1
    assert obs[0].target == "https://www.example.com/ok"


def test_parse_rejects_invalid_utf8(tmp_path: Path) -> None:
    p = _write_jsonl(
        tmp_path / "utf8.jsonl",
        b'{"url":"https://www.example.com/utf8","title":"\xff\xfe"}',
        b'{"url":"https://www.example.com/ok","status_code":200}',
    )
    obs = parse(p, _job())
    assert len(obs) == 1
    assert obs[0].target == "https://www.example.com/ok"


def test_parse_caps_observations(tmp_path: Path) -> None:
    lines = [f'{{"url":"https://www.example.com/{i}","status_code":200}}'.encode() for i in range(10)]
    p = _write_jsonl(tmp_path / "cap.jsonl", *lines)
    obs = parse(p, _job(max_obs=3))
    assert len(obs) == 3
    assert obs[0].target == "https://www.example.com/0"


def test_parse_escapes_xss_in_metadata(tmp_path: Path) -> None:
    p = _write_jsonl(
        tmp_path / "xss.jsonl",
        b'{"url":"https://www.example.com/xss","title":"<script>alert(1)</script>"}',
    )
    obs = parse(p, _job())
    assert len(obs) == 1
    assert "<script>" not in obs[0].title
    assert "&lt;script&gt;" in obs[0].title
