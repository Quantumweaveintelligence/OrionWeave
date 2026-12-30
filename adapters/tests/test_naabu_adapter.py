"""Tests for the Naabu adapter defensive parsing."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

from naabu_adapter import parse
from orionweave_contracts import ScanJob


def _job(max_obs: int = 5000) -> ScanJob:
    return ScanJob(
        version="1.1.0",
        job_id="test-naabu-1",
        engagement_id="eng-1",
        tool="naabu",
        tool_version="2.8.0",
        tier="safe-active",
        scope_sha256="a" * 64,
        pinned_dns={"example.com": ["93.184.216.34"]},
        targets=["93.184.216.34"],
        max_observations=max_obs,
    )


def _write_tmp(content: bytes) -> Path:
    with tempfile.NamedTemporaryFile(delete=False, suffix=".json") as f:
        f.write(content)
    return Path(f.name)


class TestValidNaabuJson:
    def test_valid_output(self) -> None:
        path = Path(__file__).parent / "fixtures" / "naabu_sample.json"
        obs = parse(path, _job())
        assert len(obs) == 3
        assert obs[0].tool == "naabu"
        assert obs[0].target == "93.184.216.34:80"
        assert obs[0].title == "Open port: 93.184.216.34:80/tcp"
        assert obs[0].check_id == "naabu:open-port"
        assert obs[0].severity == "info"
        assert obs[0].category == "recon"
        assert obs[1].target == "93.184.216.34:443"
        assert obs[2].target == "93.184.216.34:8443"

    def test_evidence_sha256_computed(self) -> None:
        path = Path(__file__).parent / "fixtures" / "naabu_sample.json"
        obs = parse(path, _job())
        assert len(obs) > 0
        assert len(obs[0].evidence_sha256) == 64
        # All observations share the same file hash
        assert all(o.evidence_sha256 == obs[0].evidence_sha256 for o in obs)


class TestOversizedLineSkipped:
    def test_oversized_line(self) -> None:
        big = b'{"host":"' + b"x" * (1024 * 1024 + 100) + b'","port":80,"protocol":"tcp"}\n'
        good = b'{"host":"10.0.0.1","port":443,"protocol":"tcp"}\n'
        path = _write_tmp(big + good)
        obs = parse(path, _job())
        assert len(obs) == 1
        assert obs[0].target == "10.0.0.1:443"


class TestInvalidUtf8Skipped:
    def test_invalid_utf8(self) -> None:
        bad = b'{"host":"\xff\xfe","port":80,"protocol":"tcp"}\n'
        good = b'{"host":"10.0.0.1","port":80,"protocol":"tcp"}\n'
        path = _write_tmp(bad + good)
        obs = parse(path, _job())
        assert len(obs) == 1


class TestDuplicateKeysSkipped:
    def test_duplicate_keys(self) -> None:
        line = b'{"host":"10.0.0.1","port":80,"port":443,"protocol":"tcp"}\n'
        path = _write_tmp(line)
        obs = parse(path, _job())
        assert len(obs) == 0


class TestDeepNestingSkipped:
    def test_deep_nesting(self) -> None:
        nested = {"host": "10.0.0.1", "port": 80, "protocol": "tcp", "meta": {}}
        d = nested["meta"]
        for _ in range(40):
            d["a"] = {}
            d = d["a"]
        line = json.dumps(nested).encode() + b"\n"
        path = _write_tmp(line)
        obs = parse(path, _job())
        assert len(obs) == 0


class TestMaxObservationsCap:
    def test_max_observations(self) -> None:
        lines = b""
        for i in range(100):
            lines += json.dumps({"host": "10.0.0.1", "port": 80 + i, "protocol": "tcp"}).encode() + b"\n"
        path = _write_tmp(lines)
        obs = parse(path, _job(max_obs=5))
        assert len(obs) == 5


class TestHtmlEscapeHostile:
    def test_hostile_host(self) -> None:
        hostile = b'{"host":"<script>alert(1)</script>","port":80,"protocol":"tcp"}\n'
        path = _write_tmp(hostile)
        obs = parse(path, _job())
        assert len(obs) == 1
        assert "<script>" not in obs[0].target
        assert "&lt;script&gt;" in obs[0].target

    def test_hostile_protocol(self) -> None:
        hostile = b'{"host":"10.0.0.1","port":80,"protocol":"<img src=x onerror=alert(1)>"}\n'
        path = _write_tmp(hostile)
        obs = parse(path, _job())
        assert len(obs) == 1
        assert "<img" not in obs[0].metadata["protocol"]


class TestEdgeCases:
    def test_missing_host(self) -> None:
        line = b'{"port":80,"protocol":"tcp"}\n'
        path = _write_tmp(line)
        obs = parse(path, _job())
        assert len(obs) == 0

    def test_invalid_port(self) -> None:
        line = b'{"host":"10.0.0.1","port":"not-a-number","protocol":"tcp"}\n'
        path = _write_tmp(line)
        obs = parse(path, _job())
        assert len(obs) == 0

    def test_port_out_of_range(self) -> None:
        line = b'{"host":"10.0.0.1","port":99999,"protocol":"tcp"}\n'
        path = _write_tmp(line)
        obs = parse(path, _job())
        assert len(obs) == 0

    def test_empty_file(self) -> None:
        path = _write_tmp(b"")
        obs = parse(path, _job())
        assert len(obs) == 0

    def test_nonexistent_file(self) -> None:
        obs = parse(Path("/nonexistent/path.json"), _job())
        assert len(obs) == 0
