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
