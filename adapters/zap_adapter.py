"""Defensive OWASP ZAP JSON report adapter for OrionWeave Phase 3.

Parses ZAP passive baseline JSON output into Observation models, redacting
sensitive URI parameters, cookies, authorization headers, JWTs, and tokens.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from _common import (
    _check_depth,
    _no_duplicate_keys_hook,
    compute_file_sha256,
    require_tool_version,
    safe_text,
)
from orionweave_contracts import Observation, ScanJob

_RISKCODE_TO_SEVERITY: dict[str, str] = {
    "0": "info",
    "1": "low",
    "2": "medium",
    "3": "high",
}

_PER_ALERT_INSTANCE_CAP = 100
_MAX_REPORT_BYTES = 16 * 1024 * 1024  # 16 MiB safety bound above 12 MiB stdout cap

_SENSITIVE_EXACT = frozenset(
    {"sid", "key", "auth", "pwd", "csrf", "xsrf", "passwd", "sig", "otp", "authorization"}
)
_SENSITIVE_SUFFIX = (
    "token",
    "secret",
    "pass",
    "password",
    "apikey",
    "api_key",
    "_key",
    "-key",
    "signature",
    "credential",
)
_SENSITIVE_SUBSTRING = ("sess",)

_EVIDENCE_NAME_ALT = "|".join(
    [
        *sorted([*_SENSITIVE_EXACT, *_SENSITIVE_SUFFIX], key=len, reverse=True),
        r"[A-Za-z0-9_-]*sess[A-Za-z0-9_-]*",
    ]
)

_SET_COOKIE_RE = re.compile(r"(?i)(Set-Cookie:\s*[^=\r\n]+=)([^\s;]+)")
_COOKIE_HEADER_RE = re.compile(r"(?im)(^|\s)(Cookie:\s*)([^\r\n]+)")
_AUTH_HEADER_RE = re.compile(r"(?i)(Authorization:\s*)([^\r\n]+)")
_BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9._+/=-]+")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,}\b")
_KV_RE = re.compile(rf"(?i)([\"']?(?:{_EVIDENCE_NAME_ALT})[\"']?\s*[=:]\s*[\"']?)([^\s&;\"'\r\n]+)")
_PATH_PARAM_RE = re.compile(r"(?i)(;[a-z0-9_-]+)=([^/;?#]+)")
_HIGH_ENTROPY_RE = re.compile(r"([=:]\s*[\"']?)[A-Za-z0-9+/=_-]{32,}(?![A-Za-z0-9+/=_-])")


@dataclass
class ZapParseResult:
    observations: list[Observation] = field(default_factory=list)
    alert_count: int = 0
    skipped_malformed: int = 0
    skipped_false_pos: int = 0
    capped_instances: int = 0
    truncated_by_cap: bool = False


def _is_sensitive_param(name: str) -> bool:
    """Return True if a parameter name matches the three-tier sensitive denylist.

    Safe over-redaction: `_key` and `-key` also match `sort_key`/`primary_key`,
    and `pass` matches `bypass`/`compass`. Note that `_redact_evidence`'s regex
    has no left word boundary on exact-only names (`key`, `sid`), so evidence
    redaction also matches `monkey=...` while `_is_sensitive_param("monkey")`
    returns False.
    """
    lower = name.strip().lower()
    if not lower:
        return False
    if lower in _SENSITIVE_EXACT:
        return True
    if any(lower.endswith(sfx) for sfx in _SENSITIVE_SUFFIX):
        return True
    return any(sub in lower for sub in _SENSITIVE_SUBSTRING)


def _redact_uri(raw_uri: Any) -> str | None:
    """Redact userinfo, sensitive query/path params, and fragments from raw_uri.

    Uses urlsplit (not urlparse) so matrix/path params like `;jsessionid=...`
    stay in the path and can be redacted. Returns None on any parse error.
    """
    if not isinstance(raw_uri, str) or not raw_uri.strip():
        return None
    try:
        parts = urlsplit(raw_uri.strip())
    except ValueError:
        return None

    scheme = parts.scheme.lower()
    if scheme not in {"http", "https"} or not parts.netloc:
        return None

    # Strip userinfo (username:password@host -> host).
    host = parts.hostname or ""
    if not host:
        return None
    try:
        port = parts.port
    except ValueError:
        return None
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = f"{host}:{port}" if port is not None else host

    # Redact sensitive path matrix params (e.g. ;jsessionid=SECRET).
    def _sub_path_param(m: re.Match[str]) -> str:
        prefix, _val = m.group(1), m.group(2)
        param_name = prefix[1:]
        if _is_sensitive_param(param_name):
            return f"{prefix}=[REDACTED]"
        return m.group(0)

    path = _PATH_PARAM_RE.sub(_sub_path_param, parts.path)
    path = _JWT_RE.sub("[REDACTED]", path)

    query = parts.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        redacted_pairs = [
            (k, "[REDACTED]" if _is_sensitive_param(k) else v)
            for k, v in pairs
        ]
        query = urlencode(redacted_pairs, doseq=True)

    # Drop fragment completely.
    return urlunsplit((scheme, netloc, path, query, ""))


def _redact_evidence(text: Any) -> str:
    """Best-effort redaction of cookies, auth headers, JWTs, and sensitive KVs."""
    if text is None:
        return ""
    s = str(text)
    s = _SET_COOKIE_RE.sub(r"\1[REDACTED]", s)
    s = _COOKIE_HEADER_RE.sub(r"\1\2[REDACTED]", s)
    s = _AUTH_HEADER_RE.sub(r"\1[REDACTED]", s)
    s = _BEARER_RE.sub(r"\1[REDACTED]", s)
    s = _JWT_RE.sub("[REDACTED]", s)
    s = _KV_RE.sub(r"\1[REDACTED]", s)
    s = _HIGH_ENTROPY_RE.sub(r"\1[REDACTED]", s)
    return s


def parse(raw_path: Path, job: ScanJob, evidence_ref: str | None = None) -> ZapParseResult:
    """Parse a ZAP JSON report defensively into Observation models."""
    if not raw_path.exists():
        raise ValueError(f"ZAP output file does not exist: {raw_path}")
    size = raw_path.stat().st_size
    if size == 0:
        raise ValueError(f"ZAP output file is empty: {raw_path}")
    if size > _MAX_REPORT_BYTES:
        raise ValueError(f"ZAP output file exceeds {_MAX_REPORT_BYTES} bytes: {size}")

    raw_bytes = raw_path.read_bytes()
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"ZAP output is not valid UTF-8: {exc}") from exc

    try:
        data = json.loads(text, object_pairs_hook=_no_duplicate_keys_hook)
        _check_depth(data)
    except Exception as exc:
        raise ValueError(f"ZAP output is invalid or unsafe JSON: {exc}") from exc

    if not isinstance(data, dict):
        raise TypeError("ZAP output root must be a JSON object")
    sites = data.get("site")
    if sites is None:
        raise ValueError("ZAP output root must contain a 'site' list")
    if not isinstance(sites, list):
        raise TypeError("ZAP output 'site' field must be a list")

    sha256 = compute_file_sha256(raw_path)
    ref = evidence_ref or f"evidence/{job.job_id}/zap.json"
    result = ZapParseResult()
    seen: set[tuple[str, str, str, str, str]] = set()
    max_obs = min(job.max_observations, 50000)

    for site in data["site"]:
        if not isinstance(site, dict):
            result.skipped_malformed += 1
            continue
        alerts = site.get("alerts")
        if alerts is None:
            continue
        if not isinstance(alerts, list):
            result.skipped_malformed += 1
            continue

        for alert in alerts:
            if not isinstance(alert, dict):
                result.skipped_malformed += 1
                continue

            alert_id = safe_text(alert.get("alertRef") or alert.get("pluginid") or "", max_len=128)
            title = safe_text(alert.get("name") or alert.get("alert") or "", max_len=256)
            riskcode = str(alert.get("riskcode", "")).strip()
            severity = _RISKCODE_TO_SEVERITY.get(riskcode)
            if not alert_id or not title or severity is None:
                result.skipped_malformed += 1
                continue

            confidence = str(alert.get("confidence", "")).strip()
            if confidence == "0":
                instances = alert.get("instances")
                count = len(instances) if isinstance(instances, list) else 1
                result.skipped_false_pos += max(1, count)
                continue

            instances = alert.get("instances")
            if not isinstance(instances, list) or not instances:
                result.skipped_malformed += 1
                continue

            result.alert_count += 1
            emitted_for_alert = 0

            for inst in instances:
                if not isinstance(inst, dict):
                    result.skipped_malformed += 1
                    continue

                inst_conf = str(inst.get("confidence", confidence)).strip()
                if inst_conf == "0":
                    result.skipped_false_pos += 1
                    continue

                redacted_uri = _redact_uri(inst.get("uri"))
                if redacted_uri is None:
                    result.skipped_malformed += 1
                    continue

                method = safe_text(inst.get("method") or "GET", max_len=16).upper()
                param = safe_text(_redact_evidence(inst.get("param") or ""), max_len=256)
                evidence = safe_text(_redact_evidence(inst.get("evidence") or ""), max_len=512)

                dedup_key = (alert_id, redacted_uri, method, param, evidence)
                if dedup_key in seen:
                    continue
                seen.add(dedup_key)

                if emitted_for_alert >= _PER_ALERT_INSTANCE_CAP:
                    result.capped_instances += 1
                    continue
                if len(result.observations) >= max_obs:
                    result.truncated_by_cap = True
                    return result

                metadata: dict[str, Any] = {
                    "pluginid": safe_text(alert.get("pluginid") or "", max_len=64),
                    "alertRef": safe_text(alert.get("alertRef") or "", max_len=64),
                    "method": method,
                    "confidence": safe_text(inst_conf, max_len=32),
                }
                if param:
                    metadata["param"] = param
                if evidence:
                    metadata["evidence"] = evidence
                if alert.get("cweid"):
                    metadata["cweid"] = safe_text(alert.get("cweid"), max_len=32)
                if alert.get("wascid"):
                    metadata["wascid"] = safe_text(alert.get("wascid"), max_len=32)

                obs = Observation(
                    tool="zap",
                    tool_version=require_tool_version(job),
                    engine_family="zaproxy",
                    tier=job.tier,
                    category="web",
                    target=redacted_uri,
                    title=title,
                    severity=severity,  # type: ignore[arg-type]
                    check_id=f"zap:{alert_id}",
                    metadata=metadata,
                    evidence_ref=ref,
                    evidence_sha256=sha256,
                )
                result.observations.append(obs)
                emitted_for_alert += 1

    return result
