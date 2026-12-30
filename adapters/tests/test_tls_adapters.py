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
        tool_version="7.1.0" if tool == "sslyze" else "3.2.5",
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
    with pytest.raises(ValueError, match="empty JSON array"):
        testssl_adapter.parse(empty_valid, _job("testssl"))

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
    recs = [{"id": f"c{i}", "ip": "127.0.0.1", "severity": "INFO", "finding": "ok"} for i in range(10)]
    recs.append({"id": "scanTime", "ip": "127.0.0.1", "severity": "INFO", "finding": "5"})
    p.write_text(json.dumps(recs), encoding="utf-8")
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
    with pytest.raises(ValueError, match="empty 'server_scan_results'"):
        sslyze_adapter.parse(empty_valid, _job("sslyze"))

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
                        "scan_status": "COMPLETED",
                        "scan_result": {
                            "tls_1_2_cipher_suites": {
                                "status": "COMPLETED",
                                "result": {"accepted_cipher_suites": [{"c": 1}]},
                            },
                            "tls_1_3_cipher_suites": {
                                "status": "COMPLETED",
                                "result": {"accepted_cipher_suites": [{"c": 2}]},
                            },
                            "certificate_info": {
                                "status": "COMPLETED",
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



def test_testssl_adapter_rejects_fatal_warn_timeout_and_missing_scantime(tmp_path: Path) -> None:
    no_marker = tmp_path / "no_marker.json"
    no_marker.write_text(
        json.dumps([{"id": "TLS1_2", "ip": "127.0.0.1", "severity": "OK", "finding": "offered"}]),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="scanTime"):
        testssl_adapter.parse(no_marker, _job("testssl"))

    fatal = tmp_path / "fatal.json"
    fatal.write_text(
        json.dumps([
            {"id": "scanProblem", "ip": "127.0.0.1", "severity": "FATAL", "finding": "Connect failed"},
            {"id": "scanTime", "ip": "127.0.0.1", "severity": "INFO", "finding": "0"},
        ]),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="testssl scan failed"):
        testssl_adapter.parse(fatal, _job("testssl"))

    warn_timeout = tmp_path / "warn_timeout.json"
    warn_timeout.write_text(
        json.dumps([
            {"id": "cipher", "ip": "127.0.0.1", "severity": "WARN", "finding": "Connection timed out"},
            {"id": "scanTime", "ip": "127.0.0.1", "severity": "INFO", "finding": "12"},
        ]),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="testssl scan incomplete"):
        testssl_adapter.parse(warn_timeout, _job("testssl"))

    normal_warn = tmp_path / "normal_warn.json"
    normal_warn.write_text(
        json.dumps([
            {"id": "TLS1_1", "ip": "127.0.0.1", "severity": "WARN", "finding": "offered (deprecated)"},
            {"id": "scanTime", "ip": "127.0.0.1", "severity": "INFO", "finding": "5"},
        ]),
        encoding="utf-8",
    )
    assert len(testssl_adapter.parse(normal_warn, _job("testssl"))) == 1


def test_sslyze_adapter_rejects_connectivity_partial_and_missing_target(tmp_path: Path) -> None:
    no_conn = tmp_path / "no_conn.json"
    no_conn.write_text(
        json.dumps({
            "server_scan_results": [{
                "server_location": {"hostname": "127.0.0.1", "port": 8443, "ip_address": "127.0.0.1"},
                "scan_status": "ERROR_NO_CONNECTIVITY",
                "scan_result": None,
            }]
        }),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="ERROR_NO_CONNECTIVITY"):
        sslyze_adapter.parse(no_conn, _job("sslyze"))

    partial = tmp_path / "partial.json"
    partial.write_text(
        json.dumps({
            "server_scan_results": [{
                "server_location": {"hostname": "127.0.0.1", "port": 8443, "ip_address": "127.0.0.1"},
                "scan_status": "COMPLETED",
                "scan_result": {
                    "tls_1_2_cipher_suites": {"status": "ERROR", "result": None},
                },
            }]
        }),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="status='ERROR'"):
        sslyze_adapter.parse(partial, _job("sslyze"))

    missing_target = tmp_path / "missing_target.json"
    missing_target.write_text(
        json.dumps({
            "server_scan_results": [{
                "server_location": {"hostname": "127.0.0.1", "port": 8443, "ip_address": "127.0.0.1"},
                "scan_status": "COMPLETED",
                "scan_result": {},
            }]
        }),
        encoding="utf-8",
    )
    job_two = _job("sslyze")
    job_two.targets = ["127.0.0.1:8443", "10.0.0.5:443"]
    with pytest.raises(ValueError, match="missing requested target 10.0.0.5:443"):
        sslyze_adapter.parse(missing_target, job_two)
