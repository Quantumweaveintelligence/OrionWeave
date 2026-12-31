"""Validate Python contract models against JSON Schemas."""

import json
from pathlib import Path

import jsonschema
import pytest
from orionweave_contracts import Observation, ScanJob, ScopeRecord
from pydantic import ValidationError

SCHEMAS_DIR = Path(__file__).resolve().parents[2] / "schemas"


def _load_schema(name: str) -> dict:
    return json.loads((SCHEMAS_DIR / name).read_text(encoding="utf-8"))


def test_observation_matches_json_schema() -> None:
    obs = Observation(
        tool="httpx",
        tool_version="1.13.1",
        engine_family="projectdiscovery-httpx",
        tier="safe-active",
        category="recon",
        target="https://www.example.com/",
        title="HTTP endpoint discovered",
        severity="info",
        check_id="httpx:endpoint",
        evidence_ref="evidence/job-1/httpx.jsonl",
        evidence_sha256="a" * 64,
    )
    jsonschema.validate(obs.model_dump(exclude_none=True), _load_schema("observation.schema.json"))


def test_scan_job_rejects_bad_sha() -> None:
    with pytest.raises(ValidationError):
        ScanJob(
            job_id="job-1",
            engagement_id="eng-1",
            tool="httpx",
            tier="safe-active",
            scope_sha256="not-a-sha",
            pinned_dns={"www.example.com": ["93.184.216.34"]},
            targets=["https://www.example.com"],
        )


def test_scope_record_matches_json_schema() -> None:
    scope = ScopeRecord(
        engagement_id="eng-1",
        in_scope={
            "hosts": ["www.example.com"],
            "ports": [80, 443],
            "ip_versions": [4],
            "wildcard_policy": "queue_for_admin",
        },
        out_of_scope={
            "hosts": [],
            "paths": ["/admin*"],
            "dangerous_urls": ["/logout"],
            "methods_blocked": ["DELETE"],
        },
        tiers_allowed=["passive", "safe-active"],
        limits={
            "max_rps": 10,
            "max_queue_depth": 50,
            "max_wait_ms": 2000,
            "window": {
                "tz": "Asia/Kolkata",
                "start": "2026-12-12T22:00:00+05:30",
                "end": "2026-12-13T04:00:00+05:30",
            },
            "hard_stop": True,
        },
    )
    jsonschema.validate(scope.model_dump(exclude_none=True), _load_schema("scope_record.schema.json"))


def _base_manifest(allowed_flags: list[str], command_template: list[str] | None = None) -> dict:
    return {
        "name": "nuclei",
        "version": "3.11.1",
        "image": "orionweave/nuclei",
        "image_digest": "sha256:" + "a" * 64,
        "command_template": command_template or ["-rate-limit", "{{rate}}", "-u", "{{targets}}"],
        "allowed_flags": allowed_flags,
        "input_type": "urls",
        "timeout_sec": 300,
        "cpu_limit": "1.0",
        "mem_limit": "512m",
        "output_format": "jsonl",
        "tier": "safe-active",
        "engine_family": "projectdiscovery-nuclei",
        "speaks_http": True,
        "needs_tls_passthrough": False,
    }


@pytest.mark.parametrize(
    "flag",
    [
        "-type=http",
        "-exclude-type=code,file,headless,javascript,ssl,dns,network,websocket,whois",
        "-severity=info,low,medium,high,critical",
        "-retries=0",
        "-rate-limit",
        "-ni",
        "--tls_config=disable",
        "--json_out=-",
    ],
)
def test_tool_manifest_allowed_flags_accepts_valid_pins(flag: str) -> None:
    schema = _load_schema("tool_manifest.schema.json")
    manifest = _base_manifest([flag])
    jsonschema.validate(manifest, schema)


@pytest.mark.parametrize(
    "bad_flag",
    [
        "-t=/opt/nuclei-templates",
        "-type=http;id",
        "-type=$(id)",
        "-type=`id`",
        "-type=http ssl",
        "-type=..foo",
        "-type=http,../etc",
        "-rate-limit={{rate}}",
        "{{rate}}",
        "-flag=",
        "no-dash",
    ],
)
def test_tool_manifest_allowed_flags_rejects_unsafe_values(bad_flag: str) -> None:
    schema = _load_schema("tool_manifest.schema.json")
    manifest = _base_manifest([bad_flag])
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(manifest, schema)


def test_tool_manifest_accepts_optional_image_id() -> None:
    schema = _load_schema("tool_manifest.schema.json")
    manifest = _base_manifest(["-rate-limit", "-ni"])
    manifest["image_id"] = "sha256:" + "b" * 64
    jsonschema.validate(manifest, schema)

    manifest["image_id"] = "not-a-sha"
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(manifest, schema)


def test_scope_record_out_of_scope_cidrs_and_strict_validation() -> None:
    schema = _load_schema("scope_record.schema.json")
    base_kwargs = {
        "engagement_id": "eng-cidr",
        "in_scope": {
            "hosts": ["www.example.com"],
            "cidrs": ["198.51.100.0/24"],
            "ports": [443],
            "ip_versions": [4, 6],
            "wildcard_policy": "queue_for_admin",
        },
        "out_of_scope": {
            "hosts": [],
            "cidrs": ["198.51.100.128/25", "2001:db8:1:8000::/49"],
            "paths": [],
            "dangerous_urls": [],
            "methods_blocked": [],
        },
        "tiers_allowed": ["passive"],
        "limits": {
            "max_rps": 5,
            "max_queue_depth": 10,
            "max_wait_ms": 1000,
            "window": {"tz": "UTC", "start": "2026-12-12T00:00:00Z", "end": "2026-12-13T00:00:00Z"},
            "hard_stop": True,
        },
    }
    s110 = ScopeRecord(version="1.1.0", **base_kwargs)
    jsonschema.validate(s110.model_dump(exclude_none=True), schema)

    with pytest.raises(ValueError, match="1.1.0"):
        ScopeRecord(version="1.0.0", **base_kwargs)

    for bad in [
        "not-a-cidr",
        "198.51.100.1",
        "198.51.100.1/33",
        "198.51.100.5/24",
        "2001:db8::1/64",
        "::ffff:198.51.100.0/120",
        "::ffff:0:0/96",
    ]:
        bad_kw = {**base_kwargs, "out_of_scope": {**base_kwargs["out_of_scope"], "cidrs": [bad]}}
        with pytest.raises(ValueError):
            ScopeRecord(version="1.1.0", **bad_kw)
