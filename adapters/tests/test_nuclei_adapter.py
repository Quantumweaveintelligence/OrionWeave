"""Unit tests for Nuclei JSONL defensive adapter.

Each test documents a hand-mutation that must turn it red.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ADAPTERS_DIR = Path(__file__).resolve().parents[1]
if str(ADAPTERS_DIR) not in sys.path:
    sys.path.insert(0, str(ADAPTERS_DIR))

import nuclei_adapter
from orionweave_contracts import ScanJob

FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _job(max_obs: int = 50) -> ScanJob:
    return ScanJob(
        job_id="job-nuclei-1",
        engagement_id="eng-1",
        tool="nuclei",
        tool_version="3.11.1+templates-v10.5.4",
        tier="safe-active",
        scope_sha256="a" * 64,
        targets=["https://target.example.com"],
        pinned_dns={},
        max_observations=max_obs,
    )


def _line(**overrides: object) -> str:
    rec: dict = {
        "template-id": "test-template",
        "info": {"name": "Test Finding", "severity": "high"},
        "type": "http",
        "host": "https://target.example.com",
        "matched-at": "https://target.example.com/path",
        "matcher-name": "default",
        "ip": "10.0.0.1",
        "port": 443,
    }
    rec.update(overrides)
    return json.dumps(rec)


# ---------------------------------------------------------------------------
# 1. Happy path: 3 valid lines
#    Mutation: hard-code severity to "info" → severity assertions fail
# ---------------------------------------------------------------------------
def test_happy_path_fixture() -> None:
    result = nuclei_adapter.parse(FIXTURES / "nuclei_sample.jsonl", _job())
    assert len(result.observations) == 3
    assert result.skipped_lines == 0
    assert result.truncated_by_cap is False

    by_check = {o.check_id: o for o in result.observations}
    assert by_check["nuclei:cve-2021-44228-log4j"].severity == "critical"
    assert by_check["nuclei:tech-detect-nginx"].severity == "info"
    assert by_check["nuclei:misconfig-cors"].severity == "medium"

    nginx = by_check["nuclei:tech-detect-nginx"]
    assert nginx.metadata["matcher_name"] == "header-match"
    assert nginx.metadata["extracted_results"] == ["nginx/1.21.0"]
    assert nginx.category == "web"


# ---------------------------------------------------------------------------
# 2. Truncated final line
#    Mutation: remove try/except around json.loads → crash instead of skip
# ---------------------------------------------------------------------------
def test_truncated_final_line(tmp_path: Path) -> None:
    p = tmp_path / "trunc.jsonl"
    p.write_text(
        _line() + "\n" + '{"template-id":"x","info":{"name":"cut',
        encoding="utf-8",
    )
    result = nuclei_adapter.parse(p, _job())
    assert len(result.observations) == 1
    assert result.skipped_lines == 1


# ---------------------------------------------------------------------------
# 3. Malformed middle line
#    Mutation: remove try/except around json.loads → crash on bad line
# ---------------------------------------------------------------------------
def test_malformed_middle_line(tmp_path: Path) -> None:
    p = tmp_path / "bad_middle.jsonl"
    lines = [
        _line(
            **{"template-id": "first", "matched-at": "https://t.example.com/a"}
        ),
        "{not valid json",
        _line(
            **{"template-id": "third", "matched-at": "https://t.example.com/b"}
        ),
    ]
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    result = nuclei_adapter.parse(p, _job())
    assert len(result.observations) == 2
    assert result.skipped_lines == 1


# ---------------------------------------------------------------------------
# 4. Empty file
#    Mutation: raise ValueError on empty → test fails
# ---------------------------------------------------------------------------
def test_empty_file(tmp_path: Path) -> None:
    p = tmp_path / "empty.jsonl"
    p.write_text("", encoding="utf-8")
    result = nuclei_adapter.parse(p, _job())
    assert len(result.observations) == 0
    assert result.skipped_lines == 0
    assert result.truncated_by_cap is False


# ---------------------------------------------------------------------------
# 5. Oversized line (2 MiB)
#    Mutation: remove oversized-line drain → next valid line corrupted
# ---------------------------------------------------------------------------
def test_oversized_line(tmp_path: Path) -> None:
    p = tmp_path / "big.jsonl"
    big = '{"template-id":"' + ("A" * (2 * 1024 * 1024)) + '"}\n'
    lines = [
        _line(
            **{"template-id": "before", "matched-at": "https://t.example.com/1"}
        ),
        big.rstrip("\n"),
        _line(
            **{"template-id": "after", "matched-at": "https://t.example.com/2"}
        ),
    ]
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    result = nuclei_adapter.parse(p, _job())
    assert len(result.observations) == 2
    ids = {o.check_id for o in result.observations}
    assert "nuclei:before" in ids
    assert "nuclei:after" in ids
    assert result.skipped_lines == 1


# ---------------------------------------------------------------------------
# 6a. Unknown severity → maps to info
#     Mutation: remove "unknown" → info mapping → line skipped, 0 obs
# ---------------------------------------------------------------------------
def test_unknown_severity_maps_to_info(tmp_path: Path) -> None:
    p = tmp_path / "unknown_sev.jsonl"
    p.write_text(
        _line(info={"name": "Test", "severity": "unknown"}) + "\n",
        encoding="utf-8",
    )
    result = nuclei_adapter.parse(p, _job())
    assert len(result.observations) == 1
    assert result.observations[0].severity == "info"
    assert result.skipped_lines == 0


# ---------------------------------------------------------------------------
# 6b. Case normalization: "HIGH" → "high"
#     Mutation: remove .lower() → "HIGH" not in valid set, skipped
# ---------------------------------------------------------------------------
def test_severity_case_normalized(tmp_path: Path) -> None:
    p = tmp_path / "upper_sev.jsonl"
    p.write_text(
        _line(info={"name": "Test", "severity": "HIGH"}) + "\n",
        encoding="utf-8",
    )
    result = nuclei_adapter.parse(p, _job())
    assert len(result.observations) == 1
    assert result.observations[0].severity == "high"
    assert result.skipped_lines == 0


# ---------------------------------------------------------------------------
# 6c. Truly unknown severity ("banana") → skipped
#     Mutation: map all unknowns to info → line kept instead of skipped
# ---------------------------------------------------------------------------
def test_truly_unknown_severity_skipped(tmp_path: Path) -> None:
    p = tmp_path / "banana_sev.jsonl"
    valid = _line(
        **{"template-id": "valid-one", "matched-at": "https://t.example.com/x"}
    )
    bad = _line(
        info={"name": "Bad", "severity": "banana"},
        **{"template-id": "bad-sev", "matched-at": "https://t.example.com/y"},
    )
    p.write_text(valid + "\n" + bad + "\n", encoding="utf-8")
    result = nuclei_adapter.parse(p, _job())
    assert len(result.observations) == 1
    assert result.skipped_lines == 1


# ---------------------------------------------------------------------------
# 7a. Missing required fields → skipped (with a valid line alongside)
#     Mutation: remove isinstance(raw_tid, str) check → non-string tid passes
# ---------------------------------------------------------------------------
def test_missing_required_fields_skipped(tmp_path: Path) -> None:
    p = tmp_path / "missing_fields.jsonl"
    valid = _line(
        **{"template-id": "good", "matched-at": "https://t.example.com/ok"}
    )
    no_tid = json.dumps(
        {
            "info": {"name": "No TID", "severity": "high"},
            "host": "https://t.example.com",
        }
    )
    int_tid = json.dumps(
        {
            "template-id": 123,
            "info": {"name": "Int TID", "severity": "high"},
            "host": "https://t.example.com",
            "matched-at": "https://t.example.com/int",
        }
    )
    p.write_text(
        valid + "\n" + no_tid + "\n" + int_tid + "\n", encoding="utf-8"
    )
    result = nuclei_adapter.parse(p, _job())
    assert len(result.observations) == 1
    assert result.skipped_lines == 2


# ---------------------------------------------------------------------------
# 7b. All-garbage file → raises ValueError
#     Mutation: remove all-garbage guard → returns empty instead of raising
# ---------------------------------------------------------------------------
def test_all_garbage_raises(tmp_path: Path) -> None:
    p = tmp_path / "garbage.jsonl"
    bad1 = json.dumps({"no-template-id": True})
    bad2 = json.dumps({"template-id": 123, "info": {}})
    p.write_text(bad1 + "\n" + bad2 + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="all 2 lines failed to parse"):
        nuclei_adapter.parse(p, _job())


# ---------------------------------------------------------------------------
# 8. Missing file → raises ValueError
#    Mutation: remove exists check → FileNotFoundError leaks
# ---------------------------------------------------------------------------
def test_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="not found"):
        nuclei_adapter.parse(tmp_path / "nope.jsonl", _job())


# ---------------------------------------------------------------------------
# 9. Dedup: same (template-id, target, matcher-name, extracted-results)
#    Mutation: remove dedup set → 2 obs instead of 1
# ---------------------------------------------------------------------------
def test_dedup_collapses_identical(tmp_path: Path) -> None:
    p = tmp_path / "dup.jsonl"
    line = _line()
    p.write_text(line + "\n" + line + "\n", encoding="utf-8")
    result = nuclei_adapter.parse(p, _job())
    assert len(result.observations) == 1
    assert result.skipped_lines == 0


# ---------------------------------------------------------------------------
# 9b. Dedup keeps distinct matcher-name hits on same URL
#     Mutation: drop matcher-name from dedup key → second obs lost
# ---------------------------------------------------------------------------
def test_dedup_keeps_distinct_matchers(tmp_path: Path) -> None:
    p = tmp_path / "diff_matchers.jsonl"
    l1 = _line(**{"matcher-name": "body"})
    l2 = _line(**{"matcher-name": "header"})
    p.write_text(l1 + "\n" + l2 + "\n", encoding="utf-8")
    result = nuclei_adapter.parse(p, _job())
    assert len(result.observations) == 2


# ---------------------------------------------------------------------------
# 9c. Valid duplicates don't trip all-garbage guard
#     Mutation: increment skipped_lines on dedup → skipped_lines > 0
# ---------------------------------------------------------------------------
def test_valid_duplicates_no_garbage_error(tmp_path: Path) -> None:
    p = tmp_path / "all_dups.jsonl"
    line = _line()
    p.write_text("\n".join([line] * 5) + "\n", encoding="utf-8")
    result = nuclei_adapter.parse(p, _job())
    assert len(result.observations) == 1
    assert result.skipped_lines == 0


# ---------------------------------------------------------------------------
# 10a. Cap at max_observations, truncated_by_cap=True
#      Mutation: remove truncated_by_cap flag → assertion fails
# ---------------------------------------------------------------------------
def test_cap_truncated(tmp_path: Path) -> None:
    p = tmp_path / "many.jsonl"
    lines = [
        _line(
            **{
                "template-id": f"t-{i}",
                "matched-at": f"https://t.example.com/{i}",
            }
        )
        for i in range(10)
    ]
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    result = nuclei_adapter.parse(p, _job(max_obs=3))
    assert len(result.observations) == 3
    assert result.truncated_by_cap is True


# ---------------------------------------------------------------------------
# 10b. Exact fit: lines == max_observations → truncated_by_cap=False
#      Mutation: always set truncated_by_cap when cap reached → assertion fails
# ---------------------------------------------------------------------------
def test_cap_exact_fit(tmp_path: Path) -> None:
    p = tmp_path / "exact.jsonl"
    lines = [
        _line(
            **{
                "template-id": f"t-{i}",
                "matched-at": f"https://t.example.com/{i}",
            }
        )
        for i in range(3)
    ]
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    result = nuclei_adapter.parse(p, _job(max_obs=3))
    assert len(result.observations) == 3
    assert result.truncated_by_cap is False


# ===================================================================
# Structural / security tests (each with named mutation)
# ===================================================================


# ---------------------------------------------------------------------------
# S1. Control characters stripped from fields
#     Mutation: remove safe_text calls → control chars survive
# ---------------------------------------------------------------------------
def test_control_chars_stripped(tmp_path: Path) -> None:
    p = tmp_path / "ctrl.jsonl"
    p.write_text(
        _line(
            **{
                "template-id": "ctrl\x00test",
                "matched-at": "https://t.example.com/\x07evil",
            },
            info={"name": "Name\x1b[31m", "severity": "high"},
        )
        + "\n",
        encoding="utf-8",
    )
    result = nuclei_adapter.parse(p, _job())
    assert len(result.observations) == 1
    obs = result.observations[0]
    assert "\x00" not in obs.check_id
    assert "\x07" not in obs.target
    assert "\x1b" not in obs.title


# ---------------------------------------------------------------------------
# S2. Deeply nested JSON (depth > 32) skipped
#     Mutation: remove _check_depth call → deeply nested line accepted
# ---------------------------------------------------------------------------
def test_deep_nesting_skipped(tmp_path: Path) -> None:
    deep = {"a": None}
    current = deep
    for _ in range(40):
        new = {"a": current}
        current = new
    current["template-id"] = "deep-nest"
    current["info"] = {"name": "Deep", "severity": "high"}
    current["host"] = "https://t.example.com"

    valid = _line(
        **{"template-id": "shallow", "matched-at": "https://t.example.com/s"}
    )
    p = tmp_path / "deep.jsonl"
    p.write_text(
        json.dumps(current) + "\n" + valid + "\n",
        encoding="utf-8",
    )
    result = nuclei_adapter.parse(p, _job())
    assert len(result.observations) == 1
    assert result.observations[0].check_id == "nuclei:shallow"
    assert result.skipped_lines == 1


# ---------------------------------------------------------------------------
# S3. Duplicate JSON keys rejected
#     Mutation: remove object_pairs_hook → duplicate keys silently merged
# ---------------------------------------------------------------------------
def test_duplicate_json_keys_skipped(tmp_path: Path) -> None:
    dup_line = '{"template-id":"a","template-id":"b","info":{"name":"x","severity":"high"},"host":"https://t.example.com"}'
    valid = _line(
        **{"template-id": "good", "matched-at": "https://t.example.com/g"}
    )
    p = tmp_path / "dupkeys.jsonl"
    p.write_text(dup_line + "\n" + valid + "\n", encoding="utf-8")
    result = nuclei_adapter.parse(p, _job())
    assert len(result.observations) == 1
    assert result.observations[0].check_id == "nuclei:good"
    assert result.skipped_lines == 1


# ---------------------------------------------------------------------------
# S4. curl-command not in metadata
#     Mutation: include curl-command in metadata → assertion fails
# ---------------------------------------------------------------------------
def test_curl_command_dropped(tmp_path: Path) -> None:
    p = tmp_path / "curl.jsonl"
    p.write_text(
        _line(**{"curl-command": "curl -H 'Authorization: Bearer s3cret' https://t.example.com"})
        + "\n",
        encoding="utf-8",
    )
    result = nuclei_adapter.parse(p, _job())
    assert len(result.observations) == 1
    md = result.observations[0].metadata
    assert "curl-command" not in md
    assert "curl_command" not in md


# ---------------------------------------------------------------------------
# S5. extracted-results capped at 10 items
#     Mutation: remove [:_MAX_EXTRACTED_ITEMS] cap → all 20 items kept
# ---------------------------------------------------------------------------
def test_extracted_results_capped(tmp_path: Path) -> None:
    p = tmp_path / "ext.jsonl"
    p.write_text(
        _line(**{"extracted-results": [f"item-{i}" for i in range(20)]})
        + "\n",
        encoding="utf-8",
    )
    result = nuclei_adapter.parse(p, _job())
    assert len(result.observations) == 1
    ext = result.observations[0].metadata["extracted_results"]
    assert len(ext) == 10


# ---------------------------------------------------------------------------
# S6. Non-HTTP type maps to network category
#     Mutation: remove type mapping, hardcode "web" → assertion fails
# ---------------------------------------------------------------------------
def test_non_http_type_maps_to_network(tmp_path: Path) -> None:
    p = tmp_path / "dns.jsonl"
    p.write_text(
        _line(type="dns") + "\n",
        encoding="utf-8",
    )
    result = nuclei_adapter.parse(p, _job())
    assert len(result.observations) == 1
    assert result.observations[0].category == "network"


# ---------------------------------------------------------------------------
# S7. Unrecognized type falls back to web
#     Mutation: raise on unrecognized type → crash
# ---------------------------------------------------------------------------
def test_unrecognized_type_defaults_to_web(tmp_path: Path) -> None:
    p = tmp_path / "weird_type.jsonl"
    p.write_text(
        _line(type="quantum") + "\n",
        encoding="utf-8",
    )
    result = nuclei_adapter.parse(p, _job())
    assert len(result.observations) == 1
    assert result.observations[0].category == "web"


# ---------------------------------------------------------------------------
# S8. Dedup uses matched-at over host for target
#     Mutation: use host instead of matched-at → two distinct URLs collapse
# ---------------------------------------------------------------------------
def test_dedup_uses_matched_at_priority(tmp_path: Path) -> None:
    p = tmp_path / "target_prio.jsonl"
    l1 = _line(**{"matched-at": "https://t.example.com/page1"})
    l2 = _line(**{"matched-at": "https://t.example.com/page2"})
    p.write_text(l1 + "\n" + l2 + "\n", encoding="utf-8")
    result = nuclei_adapter.parse(p, _job())
    assert len(result.observations) == 2
