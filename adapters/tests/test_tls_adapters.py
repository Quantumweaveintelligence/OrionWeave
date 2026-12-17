"""Unit tests for testssl and sslyze defensive adapters."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ADAPTERS_DIR = Path(__file__).resolve().parents[1]
if str(ADAPTERS_DIR) not in sys.path:
    sys.path.insert(0, str(ADAPTERS_DIR))

import sslyze_adapter
import testssl_adapter
from orionweave_contracts import ScanJob

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _job(tool: str, max_obs: int = 50) -> ScanJob:
    return ScanJob(
        job_id="job-tls-1",
        engagement_id="eng-1",
        tool=tool,
        tier="safe-active",
        scope_sha256="a" * 64,
        targets=["127.0.0.1"],
        pinned_dns={},
        max_observations=max_obs,
    )


def test_testssl_adapter_valid_fixture() -> None:
    obs = testssl_adapter.parse(FIXTURES / "testssl_sample.json", _job("testssl"))
    assert len(obs) == 3
    by_id = {o.check_id: o for o in obs}
    assert by_id["testssl:TLS1_2"].severity == "info"
    assert by_id["testssl:TLS1_0"].severity == "medium"
    assert by_id["testssl:cert_trust"].severity == "high"


def test_testssl_adapter_valid_empty_vs_invalid(tmp_path: Path) -> None:
    empty_valid = tmp_path / "valid_empty.json"
    empty_valid.write_text("[]", encoding="utf-8")
    assert testssl_adapter.parse(empty_valid, _job("testssl")) == []

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{truncated", encoding="utf-8")
    with pytest.raises(ValueError, match="not valid JSON"):
        testssl_adapter.parse(bad_json, _job("testssl"))

    wrong_schema = tmp_path / "wrong.json"
    wrong_schema.write_text(json.dumps({"not": "an array"}), encoding="utf-8")
    with pytest.raises(ValueError, match="schema invalid"):
        testssl_adapter.parse(wrong_schema, _job("testssl"))

    wrong_typed_field = tmp_path / "wrong_typed_field.json"
    wrong_typed_field.write_text(json.dumps([{"id": [], "severity": "INFO"}]), encoding="utf-8")
    with pytest.raises(ValueError, match="'id' and 'severity' must be strings"):
        testssl_adapter.parse(wrong_typed_field, _job("testssl"))


def test_testssl_adapter_caps_observations(tmp_path: Path) -> None:
    p = tmp_path / "many.json"
    p.write_text(
        json.dumps([{"id": f"c{i}", "ip": "127.0.0.1", "severity": "INFO", "finding": "ok"} for i in range(10)]),
        encoding="utf-8",
    )
    obs = testssl_adapter.parse(p, _job("testssl", max_obs=3))
    assert len(obs) == 3


def test_sslyze_adapter_valid_fixture() -> None:
    obs = sslyze_adapter.parse(FIXTURES / "sslyze_sample.json", _job("sslyze"))
    assert len(obs) == 3
    ids = {o.check_id for o in obs}
    assert "sslyze:protocol:tls_1_2_cipher_suites" in ids
    assert "sslyze:protocol:tls_1_3_cipher_suites" in ids
    assert "sslyze:certificate" in ids


def test_sslyze_adapter_valid_empty_vs_invalid(tmp_path: Path) -> None:
    empty_valid = tmp_path / "valid_empty.json"
    empty_valid.write_text(json.dumps({"server_scan_results": []}), encoding="utf-8")
    assert sslyze_adapter.parse(empty_valid, _job("sslyze")) == []

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("not json", encoding="utf-8")
    with pytest.raises(ValueError, match="not valid JSON"):
        sslyze_adapter.parse(bad_json, _job("sslyze"))

    wrong_schema = tmp_path / "wrong.json"
    wrong_schema.write_text(json.dumps({"other": []}), encoding="utf-8")
    with pytest.raises(ValueError, match="schema invalid"):
        sslyze_adapter.parse(wrong_schema, _job("sslyze"))

    wrong_typed_field = tmp_path / "wrong_typed_field.json"
    wrong_typed_field.write_text(json.dumps({"server_scan_results": {}}), encoding="utf-8")
    with pytest.raises(ValueError, match="'server_scan_results' list"):
        sslyze_adapter.parse(wrong_typed_field, _job("sslyze"))


def test_sslyze_adapter_sanitizes_and_caps(tmp_path: Path) -> None:
    long_subject = "CN=" + ("A" * 500) + "\x00\x07evil"
    p = tmp_path / "long.json"
    p.write_text(
        json.dumps(
            {
                "server_scan_results": [
                    {
                        "server_location": {"hostname": "127.0.0.1", "port": 443, "ip_address": "127.0.0.1"},
                        "scan_result": {
                            "tls_1_2_cipher_suites": {"result": {"accepted_cipher_suites": [{"c": 1}]}},
                            "tls_1_3_cipher_suites": {"result": {"accepted_cipher_suites": [{"c": 2}]}},
                            "certificate_info": {
                                "result": {
                                    "certificate_deployments": [
                                        {"received_certificate_chain": [{"subject": long_subject}]}
                                    ]
                                }
                            },
                        },
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    obs = sslyze_adapter.parse(p, _job("sslyze", max_obs=2))
    assert len(obs) == 2

    obs_all = sslyze_adapter.parse(p, _job("sslyze", max_obs=10))
    cert = next(o for o in obs_all if o.check_id == "sslyze:certificate")
    assert len(cert.metadata["subject"]) <= 253
    assert "\x00" not in cert.metadata["subject"]
