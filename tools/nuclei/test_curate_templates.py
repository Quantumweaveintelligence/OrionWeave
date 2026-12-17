"""Unit tests for tools/nuclei/curate_templates.py."""

from __future__ import annotations

import json
import os
from collections import Counter
from pathlib import Path

import pytest
from curate_templates import (
    MAX_FILE_BYTES,
    TemplatePolicyError,
    audit_directory,
    check_baseline,
    curate_directory,
    validate_template_bytes,
)


def _valid_http(extra_top: str = "", extra_http: str = "", tags: str = "cve,tech", severity: str = "high") -> bytes:
    return (
        f"id: sample-http\n"
        f"info:\n"
        f"  name: Sample\n"
        f"  severity: {severity}\n"
        f"  tags: {tags}\n"
        f"{extra_top}"
        f"http:\n"
        f"  - method: GET\n"
        f"    path:\n"
        f"      - '{{{{BaseURL}}}}/'\n"
        f"{extra_http}"
    ).encode("utf-8")


def test_accepts_valid_http_and_legacy_requests() -> None:
    validate_template_bytes(_valid_http(severity="critical"))
    legacy = b"""
id: legacy-req
info:
  name: Legacy
  severity: info
  tags:
    - tech
    - exposure
requests:
  - method: GET
    path:
      - '{{BaseURL}}/'
"""
    validate_template_bytes(legacy)


@pytest.mark.parametrize(
    "excluded_key,body",
    [
        ("ssl", "ssl:\n  - address: '{{Hostname}}'\n"),
        ("code", "code:\n  - engine: [sh]\n    source: id\n"),
        ("file", "file:\n  - extensions: [all]\n"),
        ("headless", "headless:\n  - steps: []\n"),
        ("javascript", "javascript:\n  - code: '1+1'\n"),
        ("dns", "dns:\n  - name: '{{FQDN}}'\n"),
        ("network", "network:\n  - inputs: [{data: ping}]\n"),
        ("websocket", "websocket:\n  - address: 'ws://{{Hostname}}'\n"),
        ("whois", "whois:\n  - query: '{{Hostname}}'\n"),
        ("flow", "flow: http(1)\n"),
        ("workflows", "workflows: []\n"),
        ("self-contained", "self-contained: true\n"),
    ],
)
def test_rejects_excluded_protocol_and_execution_keys(excluded_key: str, body: str) -> None:
    with pytest.raises(TemplatePolicyError) as exc:
        validate_template_bytes(_valid_http(extra_top=body))
    assert exc.value.rule == f"excluded_key:{excluded_key}"


def test_rejects_uppercase_excluded_key() -> None:
    with pytest.raises(TemplatePolicyError) as exc:
        validate_template_bytes(_valid_http(extra_top="SSL:\n  - address: '{{Hostname}}'\n"))
    assert exc.value.rule == "excluded_key:ssl"


@pytest.mark.parametrize(
    "unsafe_key,snippet",
    [
        ("unsafe", "    unsafe: true\n"),
        ("self-contained", "    self-contained: true\n"),
        ("race", "    race: true\n"),
        ("fuzzing", "    fuzzing: []\n"),
        ("pipeline", "    pipeline: true\n"),
        ("connection-reuse", "    connection-reuse: true\n"),
    ],
)
def test_rejects_unsafe_http_block_keys(unsafe_key: str, snippet: str) -> None:
    with pytest.raises(TemplatePolicyError) as exc:
        validate_template_bytes(_valid_http(extra_http=snippet))
    assert exc.value.rule == f"unsafe_key:{unsafe_key}"


@pytest.mark.parametrize("bad_tags", ["dos,tech", "cve,FUZZ", "intrusive", "['tech', 'dos']"])
def test_rejects_deny_tags_string_and_list(bad_tags: str) -> None:
    with pytest.raises(TemplatePolicyError) as exc:
        validate_template_bytes(_valid_http(tags=bad_tags))
    assert exc.value.rule.startswith("deny_tag:")


@pytest.mark.parametrize("bad_sev", ["unknown", "none", ""])
def test_rejects_unknown_or_missing_severity(bad_sev: str) -> None:
    with pytest.raises(TemplatePolicyError) as exc:
        validate_template_bytes(_valid_http(severity=bad_sev))
    assert exc.value.rule == "severity"


@pytest.mark.parametrize(
    "snippet",
    [
        "    matchers: ['{{Interactsh-URL}}']\n",
        "    matchers:\n      - type: word\n        part: interactsh_protocol\n",
        "    matchers:\n      - type: word\n        part: interactsh_request\n",
        "    headers:\n      Host: test.oast.live\n",
        "    headers:\n      Host: test.interactsh.com\n",
    ],
)
def test_rejects_interactsh_url_and_oast_markers(snippet: str) -> None:
    with pytest.raises(TemplatePolicyError) as exc:
        validate_template_bytes(_valid_http(extra_http=snippet))
    assert exc.value.rule == "interactsh"


def test_check_baseline_allows_small_delta_and_flags_sharp_shift(tmp_path: Path) -> None:
    bp = tmp_path / "baseline.json"
    bp.write_text(
        json.dumps(
            {
                "kept_tolerance_abs": 50,
                "kept_tolerance_pct": 0.05,
                "drop_tolerance_abs": 5,
                "drop_tolerances_abs": {"interactsh": 5, "deny_tag:intrusive": 5, "deny_tag:dos": 2},
                "kept": 8835,
                "drops": {"interactsh": 691, "deny_tag:intrusive": 378, "deny_tag:dos": 4},
            }
        ),
        encoding="utf-8",
    )
    # Kept tolerates broader upstream drift while drop counts stay tight.
    assert check_baseline(8900, Counter({"interactsh": 695, "deny_tag:intrusive": 380, "deny_tag:dos": 5}), bp) == []
    # An interactsh swing of ~70 (like the missed-marker bug) must fail loudly.
    errs = check_baseline(8835, Counter({"interactsh": 621, "deny_tag:intrusive": 378, "deny_tag:dos": 4}), bp)
    assert len(errs) == 1
    assert "drop[interactsh]" in errs[0]
    errs_dos = check_baseline(8835, Counter({"interactsh": 691, "deny_tag:intrusive": 378, "deny_tag:dos": 7}), bp)
    assert any("drop[deny_tag:dos]" in e for e in errs_dos)


def test_rejects_duplicate_keys() -> None:
    dup = b"""
id: dup
info:
  name: Dup
  severity: low
  severity: high
http:
  - method: GET
"""
    with pytest.raises(TemplatePolicyError) as exc:
        validate_template_bytes(dup)
    assert exc.value.rule == "duplicate_key"


def test_rejects_yaml_alias_and_oversized_file() -> None:
    alias = b"""
id: alias
info: &a
  name: Alias
  severity: low
extra: *a
http:
  - method: GET
"""
    with pytest.raises(TemplatePolicyError) as exc:
        validate_template_bytes(alias)
    assert exc.value.rule == "yaml_alias"

    with pytest.raises(TemplatePolicyError) as exc:
        validate_template_bytes(b"a" * (MAX_FILE_BYTES + 1))
    assert exc.value.rule == "file_size"


def test_curate_and_audit_reject_symlinks_and_outside_dirs(tmp_path: Path) -> None:
    src = tmp_path / "src"
    (src / "http" / "cves").mkdir(parents=True)
    (src / "ssl").mkdir(parents=True)
    (src / "http" / "cves" / "ok.yaml").write_bytes(_valid_http())
    (src / "http" / "cves" / "bad.yaml").write_bytes(_valid_http(tags="cve,intrusive"))
    (src / "ssl" / "raw.yaml").write_bytes(_valid_http(extra_top="ssl:\n  - address: '{{Hostname}}'\n"))

    outside = tmp_path / "outside.yaml"
    outside.write_bytes(_valid_http())
    sym = src / "http" / "cves" / "link.yaml"
    has_symlink = True
    try:
        os.symlink(outside, sym)
    except OSError:
        has_symlink = False

    dst = tmp_path / "dst"
    kept, drops = curate_directory(src, dst)
    assert kept == 1
    assert drops["deny_tag:intrusive"] == 1
    if has_symlink:
        assert drops["symlink_file"] == 1
    assert (dst / "http" / "cves" / "ok.yaml").is_file()
    assert not (dst / "ssl").exists()
    assert (dst / "sha256sums.txt").is_file()

    audit_count, violations = audit_directory(dst)
    assert audit_count == 1
    assert violations == []

    # Injecting an excluded dir into final tree must fail audit.
    (dst / "ssl").mkdir()
    (dst / "ssl" / "sneak.yaml").write_bytes(_valid_http())
    _, violations = audit_directory(dst)
    assert any("unexpected top-level entry" in v for v in violations)


def test_curate_copies_helper_txt_only_and_audit_rejects_non_txt(tmp_path: Path) -> None:
    src = tmp_path / "src"
    (src / "http").mkdir(parents=True)
    (src / "helpers" / "wordpress" / "plugins").mkdir(parents=True)
    (src / "http" / "ok.yaml").write_bytes(_valid_http())
    (src / "helpers" / "wordpress" / "plugins" / "ok.txt").write_text("1.0\n", encoding="utf-8")
    (src / "helpers" / "wordpress" / "plugins" / "skip.yaml").write_bytes(_valid_http())

    dst = tmp_path / "dst"
    kept, _ = curate_directory(src, dst)
    assert kept == 1
    assert (dst / "helpers" / "wordpress" / "plugins" / "ok.txt").is_file()
    assert not (dst / "helpers" / "wordpress" / "plugins" / "skip.yaml").exists()

    audit_count, violations = audit_directory(dst)
    assert audit_count == 1
    assert violations == []

    (dst / "helpers" / "sneak.yaml").write_bytes(_valid_http())
    _, violations = audit_directory(dst)
    assert any("non-txt file in helpers/" in v for v in violations)
