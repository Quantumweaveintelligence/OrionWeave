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


def test_parse_rejects_oversized_line_bad_utf8_dups_deep_json_and_caps(tmp_path: Path) -> None:
    p = tmp_path / "hostile.jsonl"
    nested: dict = {"a": 1}
    for _ in range(40):
        nested = {"n": nested}

    with p.open("wb") as f:
        # 1. Oversized 2 MiB line (tests streaming cap without OOM; simulates 50MB line behavior)
        f.write(b'{"url":"https://www.example.com/big","title":"' + b"A" * (2 * 1024 * 1024) + b'"}\n')
        # 2. Invalid UTF-8
        f.write(b'{"url":"https://www.example.com/utf8","title":"\xff\xfe"}\n')
        # 3. Duplicate key
        f.write(b'{"url":"https://www.example.com/dup","url":"https://evil.com"}\n')
        # 4. Deeply nested JSON (>32)
        f.write((json.dumps({"url": "https://www.example.com/deep", "extra": nested}) + "\n").encode("utf-8"))
        # 5. Valid lines up to cap
        for i in range(10):
            f.write(f'{{"url":"https://www.example.com/{i}","status_code":200}}\n'.encode())

    obs = parse(p, _job(max_obs=3))
    assert len(obs) == 3
    assert obs[0].target == "https://www.example.com/0"
