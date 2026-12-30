from __future__ import annotations

import json
import sys
from pathlib import Path

from orionweave_contracts import ScanJob

ADAPTERS_DIR = Path(__file__).resolve().parent.parent
if str(ADAPTERS_DIR) not in sys.path:
    sys.path.insert(0, str(ADAPTERS_DIR))

import cdncheck_adapter
import dnsx_adapter
import katana_adapter
import subfinder_adapter
import tlsx_adapter


def _job(tool: str, max_obs: int = 50) -> ScanJob:
    return ScanJob(
        job_id="recon-test-1",
        engagement_id="eng-1",
        tool=tool,
        tool_version="1.0.0",
        tier="passive" if tool in {"subfinder", "cdncheck"} else "safe-active",
        scope_sha256="a" * 64,
        pinned_dns={},
        targets=["example.com"],
        max_observations=max_obs,
    )


def test_subfinder_adapter_defensive(tmp_path: Path) -> None:
    p = tmp_path / "subfinder.jsonl"
    p.write_text(
        "\n".join(
            [
                json.dumps({"host": "API.example.com", "source": "crtsh"}),
                json.dumps({"host": "<script>x</script>.example.com\x07", "source": "bad"}),
                '{"host":"dup.example.com","host":"dup2.example.com"}',
                "not-json",
                "x" * (1024 * 1024 + 10),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    obs = subfinder_adapter.parse(p, _job("subfinder"))
    assert len(obs) == 2
    assert obs[0].target == "api.example.com"
    assert obs[0].check_id == "subfinder:subdomain"
    assert "\x07" not in obs[1].target


def test_dnsx_adapter_parses_records(tmp_path: Path) -> None:
    p = tmp_path / "dnsx.jsonl"
    p.write_text(
        json.dumps(
            {
                "host": "www.example.com",
                "a": ["93.184.216.34"],
                "aaaa": [],
                "cname": ["cdn.example.net"],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    obs = dnsx_adapter.parse(p, _job("dnsx"))
    assert len(obs) == 1
    assert obs[0].metadata["a"] == ["93.184.216.34"]
    assert obs[0].metadata["cname"] == ["cdn.example.net"]


def test_tlsx_adapter_parses_sans(tmp_path: Path) -> None:
    p = tmp_path / "tlsx.jsonl"
    p.write_text(
        json.dumps(
            {
                "host": "93.184.216.34",
                "subject_cn": "example.com",
                "subject_an": ["www.example.com", "api.example.com"],
                "tls_version": "tls13",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    obs = tlsx_adapter.parse(p, _job("tlsx"))
    assert len(obs) == 1
    assert obs[0].category == "tls"
    assert obs[0].metadata["subject_an"] == ["www.example.com", "api.example.com"]


def test_cdncheck_adapter_flags_shared_cdn(tmp_path: Path) -> None:
    p = tmp_path / "cdncheck.jsonl"
    p.write_text(
        "\n".join(
            [
                json.dumps({"input": "104.21.48.1", "cdn": True, "cdn_name": "cloudflare", "cdn_type": "cdn"}),
                json.dumps({"input": "93.184.216.34", "cdn": False}),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    obs = cdncheck_adapter.parse(p, _job("cdncheck"))
    assert len(obs) == 2
    assert obs[0].check_id == "cdncheck:shared-cdn"
    assert obs[1].check_id == "cdncheck:direct"


def test_katana_adapter_and_depth_cap(tmp_path: Path) -> None:
    deep = {"request": {"endpoint": "https://example.com/"}}
    cur = deep
    for _ in range(40):
        nxt: dict = {}
        cur["n"] = nxt
        cur = nxt

    p = tmp_path / "katana.jsonl"
    p.write_text(
        "\n".join(
            [
                json.dumps({"request": {"endpoint": "https://example.com/api", "method": "get", "source": "https://example.com/"}}),
                json.dumps(deep),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    obs = katana_adapter.parse(p, _job("katana"))
    assert len(obs) == 1
    assert obs[0].target == "https://example.com/api"
    assert obs[0].metadata["method"] == "GET"


def test_missing_file_returns_empty(tmp_path: Path) -> None:
    missing = tmp_path / "missing.jsonl"
    for mod, name in (
        (subfinder_adapter, "subfinder"),
        (dnsx_adapter, "dnsx"),
        (tlsx_adapter, "tlsx"),
        (cdncheck_adapter, "cdncheck"),
        (katana_adapter, "katana"),
    ):
        assert mod.parse(missing, _job(name)) == []
