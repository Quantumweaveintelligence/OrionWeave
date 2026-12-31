"""Shared Python contract models matching contracts/schemas/*.schema.json."""

from __future__ import annotations

import ipaddress
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

Tier = Literal["passive", "safe-active", "intrusive"]
Severity = Literal["info", "low", "medium", "high", "critical"]


def parse_strict_cidr(raw: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """Parse CIDR strictly, rejecting bare IPs, host bits, and IPv4-mapped IPv6 prefixes."""
    s = raw.strip()
    if not s:
        raise ValueError("empty cidr")
    if "/" not in s:
        raise ValueError(f"CIDR {raw!r} must include a prefix length")
    net = ipaddress.ip_network(s, strict=True)
    if net.version == 6 and net.network_address.ipv4_mapped is not None:
        raise ValueError(f"IPv4-mapped IPv6 CIDR {raw!r} is not allowed")
    return net


class ScopeWindow(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tz: str = Field(min_length=1)
    start: str
    end: str


class ScopeLimits(BaseModel):
    model_config = ConfigDict(extra="forbid")
    max_rps: float = Field(gt=0)
    max_queue_depth: int = Field(ge=1)
    max_wait_ms: int = Field(ge=1)
    window: ScopeWindow
    hard_stop: bool


class InScope(BaseModel):
    model_config = ConfigDict(extra="forbid")
    hosts: list[str]
    wildcards: list[str] | None = None
    cidrs: list[str] | None = None
    ports: list[int]
    ip_versions: list[Literal[4, 6]] = Field(min_length=1)
    wildcard_policy: Literal["queue_for_admin", "auto_include"]
    login_endpoint: str | None = None
    graphql_endpoints: list[str] | None = None


class OutOfScope(BaseModel):
    model_config = ConfigDict(extra="forbid")
    hosts: list[str]
    cidrs: list[str] | None = None
    paths: list[str]
    dangerous_urls: list[str]
    methods_blocked: list[str]
    api_endpoints_excluded: list[str] | None = None


class ScopeRecord(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: Literal["1.0.0", "1.1.0"] = "1.0.0"
    engagement_id: str = Field(min_length=1)
    consent_sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    in_scope: InScope
    out_of_scope: OutOfScope
    tiers_allowed: list[Tier] = Field(min_length=1)
    limits: ScopeLimits
    waf: Literal["client_allowlists_our_ips", "test_waf"] | None = None
    allow_intel_egress: bool = False

    @model_validator(mode="after")
    def _validate_cidrs_and_version(self) -> ScopeRecord:
        if self.version == "1.0.0" and self.out_of_scope.cidrs:
            raise ValueError("out_of_scope.cidrs requires scope version 1.1.0 (got 1.0.0)")
        for c in self.in_scope.cidrs or []:
            parse_strict_cidr(c)
        for c in self.out_of_scope.cidrs or []:
            parse_strict_cidr(c)
        return self


class ToolManifest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1)
    version: str = Field(min_length=1)
    image: str = Field(min_length=1)
    image_digest: str = Field(pattern=r"^sha256:[a-f0-9]{64}$")
    command_template: list[str] = Field(min_length=1)
    allowed_flags: list[str] = Field(min_length=1)
    value_flags: list[str] | None = None
    input_type: Literal["urls", "hosts", "domains", "cidr", "openapi", "none"]
    timeout_sec: int = Field(ge=1)
    cpu_limit: str = Field(min_length=1)
    mem_limit: str = Field(min_length=1)
    output_format: Literal["jsonl", "json", "xml", "text"]
    tier: Tier
    engine_family: str = Field(min_length=1)
    speaks_http: bool
    needs_tls_passthrough: bool
    requires_http2: bool = False
    network_profile: Literal["target", "intel", "offline"] = "target"
    intel_hosts: list[str] | None = None
    unsupported_reason: str | None = None
    licence: str | None = None
    template_release: str | None = Field(default=None, min_length=1)
    template_commit: str | None = Field(default=None, pattern=r"^[a-f0-9]{40}$")


class ScanJob(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: Literal["1.1.0"] = "1.1.0"
    job_id: str = Field(min_length=1)
    engagement_id: str = Field(min_length=1)
    tool: str = Field(min_length=1)
    tool_version: str | None = Field(default=None, min_length=1)
    tier: Tier
    scope_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")
    pinned_dns: dict[str, list[str]]
    targets: list[str]
    max_observations: int = Field(default=5000, ge=1)


class JobStatus(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: Literal["1.1.0"] = "1.1.0"
    job_id: str = Field(min_length=1)
    tool_version: str | None = Field(default=None, min_length=1)
    state: Literal["queued", "running", "paused", "completed", "failed", "aborted"]
    updated_at: str
    checkpoint: str | None = None
    error_reason: str | None = None
    observations_count: int | None = Field(default=None, ge=0)


class Observation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: Literal["1.1.0"] = "1.1.0"
    tool: str = Field(min_length=1)
    tool_version: str = Field(min_length=1)
    engine_family: str = Field(min_length=1)
    tier: Tier
    category: Literal["recon", "web", "api", "tls", "network", "cloud", "manual"]
    target: str = Field(min_length=1)
    title: str = Field(min_length=1)
    severity: Severity
    check_id: str = Field(min_length=1)
    request: str | None = None
    response: str | None = None
    metadata: dict[str, Any] | None = None
    evidence_ref: str = Field(min_length=1)
    evidence_sha256: str = Field(pattern=r"^[a-f0-9]{64}$")


class SourceVersion(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tool: str = Field(min_length=1)
    version: str = Field(min_length=1)


class CorrelatedFinding(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: Literal["1.1.0"] = "1.1.0"
    finding_id: str = Field(min_length=1)
    fingerprint: str = Field(min_length=1)
    sources: list[str] = Field(min_length=1)
    source_versions: list[SourceVersion] = Field(min_length=1)
    corroboration_count: int = Field(ge=1)
    verification_status: Literal["none", "verified", "unverified", "not_possible"]
    review_status: Literal["pending", "confirmed", "rejected"]
    confidence: float = Field(ge=0.0, le=1.0)
    severity: Severity
    check_id: str = Field(min_length=1)
    cwe: list[str]
    owasp: list[str]
    raw_evidence_ref: str = Field(min_length=1)
    redacted_evidence_ref: str = Field(min_length=1)
    raw_evidence_sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
    redacted_evidence_sha256: str | None = Field(default=None, pattern=r"^[a-f0-9]{64}$")
