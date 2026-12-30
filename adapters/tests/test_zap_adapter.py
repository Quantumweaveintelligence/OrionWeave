"""Unit tests for adapters/zap_adapter.py.

Note: The planned 43 adapter tests count test functions (43 functions below,
not counting individual parametrized cases inside test 43).
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from orionweave_contracts import ScanJob
from zap_adapter import _is_sensitive_param, _redact_evidence, _redact_uri, parse

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "zap_sample.json"


def _job(max_obs: int = 5000) -> ScanJob:
    return ScanJob(
        job_id="zap-job-1",
        engagement_id="eng-1",
        tool="zap",
        tool_version="2.17.1",
        tier="safe-active",
        scope_sha256="a" * 64,
        pinned_dns={"example.com": ["93.184.216.34"]},
        targets=["https://example.com"],
        max_observations=max_obs,
    )


def _write_report(tmp_path: Path, payload: Any) -> Path:
    p = tmp_path / "zap.json"
    p.write_text(json.dumps(payload), encoding="utf-8")
    return p


def _single_alert_report(
    uri: str = "https://example.com/path",
    riskcode: str = "1",
    confidence: str = "2",
    evidence: str = "",
    param: str = "",
    alert_ref: str = "10021",
    pluginid: str = "10021",
) -> dict[str, Any]:
    return {
        "site": [
            {
                "alerts": [
                    {
                        "pluginid": pluginid,
                        "alertRef": alert_ref,
                        "name": "Test Alert",
                        "riskcode": riskcode,
                        "confidence": confidence,
                        "instances": [
                            {"uri": uri, "method": "GET", "param": param, "evidence": evidence}
                        ],
                    }
                ]
            }
        ]
    }


def test_01_fixture_parses_three_observations() -> None:
    res = parse(FIXTURE, _job())
    assert res.alert_count == 2
    assert len(res.observations) == 3
    assert res.skipped_malformed == 0
    assert res.skipped_false_pos == 0


def test_02_evidence_sha256_matches_raw_bytes() -> None:
    res = parse(FIXTURE, _job())
    want = hashlib.sha256(FIXTURE.read_bytes()).hexdigest()
    assert all(o.evidence_sha256 == want for o in res.observations)


def test_03_missing_file_raises_value_error(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        parse(tmp_path / "missing.json", _job())


def test_04_zero_byte_file_raises_value_error(tmp_path: Path) -> None:
    p = tmp_path / "empty.json"
    p.write_bytes(b"")
    with pytest.raises(ValueError):
        parse(p, _job())


def test_05_invalid_utf8_raises_value_error(tmp_path: Path) -> None:
    p = tmp_path / "bad.json"
    p.write_bytes(b"\xff\xfe\xfd")
    with pytest.raises(ValueError):
        parse(p, _job())


def test_06_invalid_json_raises_value_error(tmp_path: Path) -> None:
    p = tmp_path / "bad.json"
    p.write_text("{not json", encoding="utf-8")
    with pytest.raises(ValueError):
        parse(p, _job())


def test_07_duplicate_keys_raise_value_error(tmp_path: Path) -> None:
    p = tmp_path / "dup.json"
    p.write_text('{"site": [], "site": []}', encoding="utf-8")
    with pytest.raises(ValueError):
        parse(p, _job())


def test_08_deep_nesting_raises_value_error(tmp_path: Path) -> None:
    nested: Any = {}
    cur = nested
    for _ in range(40):
        cur["a"] = {}
        cur = cur["a"]
    p = _write_report(tmp_path, {"site": [nested]})
    with pytest.raises(ValueError):
        parse(p, _job())


def test_09_missing_site_list_raises_value_error(tmp_path: Path) -> None:
    p = _write_report(tmp_path, {"@version": "2.15.0"})
    with pytest.raises(ValueError):
        parse(p, _job())


def test_10_empty_site_list_returns_zero_observations(tmp_path: Path) -> None:
    p = _write_report(tmp_path, {"site": []})
    res = parse(p, _job())
    assert res.observations == []
    assert res.alert_count == 0


def test_11_riskcode_mapping_info_low_medium_high(tmp_path: Path) -> None:
    for code, expected in [("0", "info"), ("1", "low"), ("2", "medium"), ("3", "high")]:
        p = _write_report(tmp_path, _single_alert_report(riskcode=code))
        res = parse(p, _job())
        assert res.observations[0].severity == expected


def test_12_unknown_riskcode_skips_malformed(tmp_path: Path) -> None:
    p = _write_report(tmp_path, _single_alert_report(riskcode="9"))
    res = parse(p, _job())
    assert res.observations == []
    assert res.skipped_malformed == 1


def test_13_confidence_zero_skipped_as_false_positive(tmp_path: Path) -> None:
    p = _write_report(tmp_path, _single_alert_report(confidence="0"))
    res = parse(p, _job())
    assert res.observations == []
    assert res.skipped_false_pos == 1
    assert res.skipped_malformed == 0


def test_14_alert_ref_preferred_over_pluginid_in_check_id(tmp_path: Path) -> None:
    p = _write_report(tmp_path, _single_alert_report(alert_ref="10038-1", pluginid="10038"))
    res = parse(p, _job())
    assert res.observations[0].check_id == "zap:10038-1"


def test_15_pluginid_fallback_when_alert_ref_empty(tmp_path: Path) -> None:
    p = _write_report(tmp_path, _single_alert_report(alert_ref="", pluginid="10038"))
    res = parse(p, _job())
    assert res.observations[0].check_id == "zap:10038"


def test_16_dedup_key_includes_evidence(tmp_path: Path) -> None:
    rep = {
        "site": [
            {
                "alerts": [
                    {
                        "pluginid": "10021",
                        "alertRef": "10021",
                        "name": "Dup Test",
                        "riskcode": "1",
                        "confidence": "2",
                        "instances": [
                            {"uri": "https://example.com/a", "method": "GET", "param": "p", "evidence": "e1"},
                            {"uri": "https://example.com/a", "method": "GET", "param": "p", "evidence": "e1"},
                            {"uri": "https://example.com/a", "method": "GET", "param": "p", "evidence": "e2"},
                        ],
                    }
                ]
            }
        ]
    }
    res = parse(_write_report(tmp_path, rep), _job())
    assert len(res.observations) == 2


def test_17_per_alert_instance_cap_100(tmp_path: Path) -> None:
    instances = [
        {"uri": f"https://example.com/p/{i}", "method": "GET", "param": "", "evidence": ""}
        for i in range(105)
    ]
    rep = {
        "site": [
            {
                "alerts": [
                    {
                        "pluginid": "10021",
                        "alertRef": "10021",
                        "name": "Many",
                        "riskcode": "1",
                        "confidence": "2",
                        "instances": instances,
                    }
                ]
            }
        ]
    }
    res = parse(_write_report(tmp_path, rep), _job())
    assert len(res.observations) == 100
    assert res.capped_instances == 5


def test_18_global_max_observations_sets_truncated_by_cap(tmp_path: Path) -> None:
    instances = [
        {"uri": f"https://example.com/p/{i}", "method": "GET", "param": "", "evidence": ""}
        for i in range(5)
    ]
    rep = {
        "site": [
            {
                "alerts": [
                    {
                        "pluginid": "10021",
                        "alertRef": "10021",
                        "name": "Cap",
                        "riskcode": "1",
                        "confidence": "2",
                        "instances": instances,
                    }
                ]
            }
        ]
    }
    res = parse(_write_report(tmp_path, rep), _job(max_obs=2))
    assert len(res.observations) == 2
    assert res.truncated_by_cap is True


def test_19_metadata_drops_otherinfo_attack_sourceid_reference_riskdesc() -> None:
    res = parse(FIXTURE, _job())
    meta = res.observations[0].metadata or {}
    for dropped in ("otherinfo", "attack", "sourceid", "reference", "riskdesc"):
        assert dropped not in meta


def test_20_uri_redaction_drops_fragment() -> None:
    assert _redact_uri("https://example.com/a#secret-fragment") == "https://example.com/a"


def test_21_uri_redaction_strips_userinfo() -> None:
    assert _redact_uri("https://admin:s3cr3t@example.com:8443/a") == "https://example.com:8443/a"


def test_22_uri_redaction_keeps_and_redacts_jsessionid_path_param() -> None:
    got = _redact_uri("https://example.com/app;jsessionid=SECRET99/view?x=1")
    assert got == "https://example.com/app;jsessionid=[REDACTED]/view?x=1"


def test_23_uri_redaction_returns_none_on_invalid_uri() -> None:
    assert _redact_uri("not-a-url") is None
    assert _redact_uri("ftp://example.com/a") is None
    assert _redact_uri("https://[::1") is None


def test_24_malformed_instance_uri_skipped_not_crashed(tmp_path: Path) -> None:
    p = _write_report(tmp_path, _single_alert_report(uri="javascript:alert(1)"))
    res = parse(p, _job())
    assert res.observations == []
    assert res.skipped_malformed == 1


def test_25_evidence_redacts_set_cookie() -> None:
    got = _redact_evidence("Set-Cookie: session=abc123; HttpOnly")
    assert "abc123" not in got
    assert "[REDACTED]" in got


def test_26_evidence_redacts_authorization_header() -> None:
    got = _redact_evidence("Authorization: Basic dXNlcjpwYXNz")
    assert "dXNlcjpwYXNz" not in got
    assert "[REDACTED]" in got


def test_27_evidence_redacts_bearer_token() -> None:
    got = _redact_evidence("X-Header: Bearer my.secret.token_1")
    assert "my.secret.token_1" not in got
    assert "[REDACTED]" in got


def test_28_evidence_redacts_jwt() -> None:
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.sig123456"
    got = _redact_evidence(f"token_blob={jwt}")
    assert jwt not in got


def test_29_evidence_redacts_high_entropy_backstop() -> None:
    secret = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"
    got = _redact_evidence(f"opaque={secret}")
    assert secret not in got


def test_30_param_field_also_redacted(tmp_path: Path) -> None:
    p = _write_report(tmp_path, _single_alert_report(param="Authorization: Bearer tok999"))
    res = parse(p, _job())
    assert "tok999" not in (res.observations[0].metadata or {}).get("param", "")


def test_31_control_chars_stripped_by_safe_text(tmp_path: Path) -> None:
    p = _write_report(tmp_path, _single_alert_report(evidence="hello\x00\x1bworld"))
    res = parse(p, _job())
    ev = (res.observations[0].metadata or {}).get("evidence", "")
    assert "\x00" not in ev and "\x1b" not in ev


def test_32_evidence_ref_defaults_to_job_id() -> None:
    res = parse(FIXTURE, _job())
    assert res.observations[0].evidence_ref == "evidence/zap-job-1/zap.json"


def test_33_custom_evidence_ref_used() -> None:
    res = parse(FIXTURE, _job(), evidence_ref="custom/ref.json")
    assert res.observations[0].evidence_ref == "custom/ref.json"


def test_34_malformed_site_entry_increments_skipped(tmp_path: Path) -> None:
    p = _write_report(tmp_path, {"site": ["not-a-dict"]})
    res = parse(p, _job())
    assert res.skipped_malformed == 1


def test_35_malformed_alert_entry_increments_skipped(tmp_path: Path) -> None:
    p = _write_report(tmp_path, {"site": [{"alerts": ["bad"]}]})
    res = parse(p, _job())
    assert res.skipped_malformed == 1


def test_36_malformed_instance_entry_increments_skipped(tmp_path: Path) -> None:
    p = _write_report(
        tmp_path,
        {"site": [{"alerts": [{"pluginid": "1", "name": "A", "riskcode": "1", "instances": ["bad"]}]}]},
    )
    res = parse(p, _job())
    assert res.skipped_malformed == 1


def test_37_empty_instances_list_increments_skipped(tmp_path: Path) -> None:
    p = _write_report(
        tmp_path,
        {"site": [{"alerts": [{"pluginid": "1", "name": "A", "riskcode": "1", "instances": []}]}]},
    )
    res = parse(p, _job())
    assert res.skipped_malformed == 1


def test_38_instance_level_confidence_zero_skipped(tmp_path: Path) -> None:
    rep = {
        "site": [
            {
                "alerts": [
                    {
                        "pluginid": "1",
                        "name": "A",
                        "riskcode": "1",
                        "confidence": "2",
                        "instances": [
                            {"uri": "https://example.com/1", "confidence": "0"},
                            {"uri": "https://example.com/2", "confidence": "2"},
                        ],
                    }
                ]
            }
        ]
    }
    res = parse(_write_report(tmp_path, rep), _job())
    assert len(res.observations) == 1
    assert res.skipped_false_pos == 1


def test_39_safe_over_redaction_documented_names() -> None:
    # Safe over-redaction: _key/-key hit sort_key/primary_key; pass hits bypass/compass.
    assert _is_sensitive_param("sort_key") is True
    assert _is_sensitive_param("primary-key") is True
    assert _is_sensitive_param("bypass") is True


def test_40_monkey_difference_between_param_and_evidence_regex() -> None:
    # _is_sensitive_param matches exact 'key' only; evidence regex lacks left boundary.
    assert _is_sensitive_param("monkey") is False
    assert "[REDACTED]" in _redact_evidence("monkey=banana123")


def test_41_non_sensitive_query_param_preserved() -> None:
    assert _redact_uri("https://example.com/search?page=2&q=hello") == "https://example.com/search?page=2&q=hello"


def test_42_tool_and_engine_family_fields() -> None:
    res = parse(FIXTURE, _job())
    assert res.observations[0].tool == "zap"
    assert res.observations[0].engine_family == "zaproxy"
    assert res.observations[0].category == "web"


@pytest.mark.parametrize(
    "name",
    [
        "sid",
        "key",
        "auth",
        "pwd",
        "csrf",
        "xsrf",
        "passwd",
        "sig",
        "otp",
        "authorization",
        "access_token",
        "client_secret",
        "db_pass",
        "user_password",
        "apikey",
        "api_key",
        "signing_key",
        "api-key",
        "hmac_signature",
        "user_credential",
        "session_id",
        "jsessionid",
        "phpsessid",
        "oauth_token",
        "refresh_secret",
    ],
)
def test_43_sensitive_names_redacted_in_uri_and_evidence(name: str) -> None:
    assert _is_sensitive_param(name) is True
    uri = _redact_uri(f"https://example.com/a?{name}=supersecret99")
    assert uri is not None and "supersecret99" not in uri and ("%5BREDACTED%5D" in uri or "[REDACTED]" in uri)
    ev = _redact_evidence(f"{name}=supersecret99")
    assert "supersecret99" not in ev and "[REDACTED]" in ev



def test_44_vapt_quoted_json_cookie_bearer_and_path_jwt_redacted() -> None:
    assert "secret123" not in _redact_evidence('{"access_token": "secret123"}')
    assert "secret123" not in _redact_evidence("api_key='secret123'")
    assert "AbCdEfGhIjKlMnOpQrStUvWxYz012345==" not in _redact_evidence(
        '{"blob": "AbCdEfGhIjKlMnOpQrStUvWxYz012345=="}'
    )
    assert "abc123" not in _redact_evidence("Cookie: user_id=abc123; custom=xyz")
    assert "abc+def/ghi==" not in _redact_evidence("Bearer abc+def/ghi==")
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.sig_value_123"
    redacted_uri = _redact_uri(f"https://example.com/reset/{jwt}/confirm")
    assert redacted_uri is not None and jwt not in redacted_uri
