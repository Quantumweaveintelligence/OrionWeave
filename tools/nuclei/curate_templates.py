#!/usr/bin/env python3
"""Curate and strictly audit HTTP-only Nuclei templates.

Copies only regular YAML files under <src>/http that pass an allowlist policy:
- Strict YAML parsing: rejects duplicate keys, aliases/anchors, >1 MiB files.
- Rejects {{interactsh-url}} references.
- Requires at least one HTTP block (`http` or legacy `requests`).
- Rejects excluded protocols/features (`ssl`, `code`, `file`, `headless`,
  `javascript`, `dns`, `network`, `websocket`, `whois`, `flow`, `workflows`,
  `self-contained`).
- Rejects unsafe HTTP block keys (`unsafe`, `self-contained`, `race`, `fuzzing`,
  `pipeline`, `connection-reuse`).
- Rejects deny tags (`dos`, `fuzz`, `intrusive`) for both string and list forms.
- Requires `info.severity` in `{info, low, medium, high, critical}`.
- Rejects symlinks, non-regular files, and paths escaping the allowed directory.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import stat
import sys
from collections import Counter
from pathlib import Path
from typing import Any

import yaml

MAX_FILE_BYTES = 1_048_576  # 1 MiB
MAX_YAML_NODES = 10_000

HTTP_KEYS = frozenset({"http", "requests"})
EXCLUDED_TOP_KEYS = frozenset(
    {
        "ssl",
        "code",
        "file",
        "headless",
        "javascript",
        "dns",
        "network",
        "websocket",
        "whois",
        "flow",
        "workflows",
        "self-contained",
    }
)
UNSAFE_HTTP_KEYS = frozenset(
    {
        "unsafe",
        "self-contained",
        "race",
        "fuzzing",
        "pipeline",
        "connection-reuse",
    }
)
DENY_TAGS = frozenset({"dos", "fuzz", "intrusive"})
ALLOWED_SEVERITIES = frozenset({"info", "low", "medium", "high", "critical"})
INTERACTSH_MARKERS = (
    "{{interactsh-url}}",
    "interactsh_protocol",
    "interactsh_request",
    "interactsh.com",
    "oast.pro",
    "oast.live",
    "oast.site",
    "oast.online",
    "oast.fun",
    "oast.me",
)
CHECKSUM_FILENAME = "sha256sums.txt"


class TemplatePolicyError(ValueError):
    """Raised when a template violates curation policy."""

    def __init__(self, rule: str, detail: str) -> None:
        super().__init__(f"{rule}: {detail}")
        self.rule = rule


class StrictUniqueKeyLoader(yaml.SafeLoader):
    """SafeLoader that rejects duplicate keys, YAML aliases, and huge graphs."""

    def __init__(self, stream: Any) -> None:
        super().__init__(stream)
        self._node_count = 0

    def compose_node(self, parent: Any, index: Any) -> Any:
        self._node_count += 1
        if self._node_count > MAX_YAML_NODES:
            raise TemplatePolicyError("yaml_node_limit", f"exceeded {MAX_YAML_NODES} YAML nodes")
        if self.check_event(yaml.AliasEvent):
            raise TemplatePolicyError("yaml_alias", "YAML aliases are not allowed")
        return super().compose_node(parent, index)

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict[Any, Any]:
        mapping: dict[Any, Any] = {}
        seen_lower: set[str] = set()
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, (str, int, float, bool)) and key is not None:
                raise TemplatePolicyError("yaml_key_type", f"unsupported key type {type(key).__name__}")
            if isinstance(key, str):
                lower = key.lower()
                if lower in seen_lower:
                    raise TemplatePolicyError("duplicate_key", f"duplicate key {key!r}")
                seen_lower.add(lower)
            elif key in mapping:
                raise TemplatePolicyError("duplicate_key", f"duplicate key {key!r}")
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


def _find_unsafe_key(obj: Any) -> str | None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and k.lower() in UNSAFE_HTTP_KEYS:
                return k.lower()
            found = _find_unsafe_key(v)
            if found is not None:
                return found
    elif isinstance(obj, list):
        for item in obj:
            found = _find_unsafe_key(item)
            if found is not None:
                return found
    return None


def _parse_tags(raw_tags: Any) -> set[str]:
    if raw_tags is None:
        return set()
    if isinstance(raw_tags, str):
        return {t.strip().lower() for t in raw_tags.split(",") if t.strip()}
    if isinstance(raw_tags, list):
        tags: set[str] = set()
        for item in raw_tags:
            if not isinstance(item, str):
                raise TemplatePolicyError("invalid_tags", f"non-string tag item {type(item).__name__}")
            tag = item.strip().lower()
            if tag:
                tags.add(tag)
        return tags
    raise TemplatePolicyError("invalid_tags", f"unsupported tags type {type(raw_tags).__name__}")


def validate_template_bytes(raw: bytes) -> None:
    """Validate one template's raw bytes. Raises TemplatePolicyError on violation."""
    if len(raw) > MAX_FILE_BYTES:
        raise TemplatePolicyError("file_size", f"{len(raw)} bytes exceeds {MAX_FILE_BYTES}")

    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise TemplatePolicyError("invalid_utf8", str(exc)) from exc

    lower_text = text.lower()
    for marker in INTERACTSH_MARKERS:
        if marker in lower_text:
            raise TemplatePolicyError("interactsh", f"contains {marker}")

    try:
        doc = yaml.load(text, Loader=StrictUniqueKeyLoader)
    except TemplatePolicyError:
        raise
    except yaml.YAMLError as exc:
        raise TemplatePolicyError("yaml_parse", str(exc)) from exc

    if not isinstance(doc, dict):
        raise TemplatePolicyError("root_type", "template root must be a YAML mapping")

    lower_top = {k.lower(): v for k, v in doc.items() if isinstance(k, str)}

    excluded_hits = sorted(EXCLUDED_TOP_KEYS.intersection(lower_top))
    if excluded_hits:
        raise TemplatePolicyError(f"excluded_key:{excluded_hits[0]}", f"found {excluded_hits}")

    http_keys_present = sorted(HTTP_KEYS.intersection(lower_top))
    if not http_keys_present:
        raise TemplatePolicyError("missing_http", "no http or requests block")

    for hk in http_keys_present:
        blocks = lower_top[hk]
        if not isinstance(blocks, list) or not blocks:
            raise TemplatePolicyError("invalid_http_block", f"{hk} must be a non-empty list")
        unsafe_hit = _find_unsafe_key(blocks)
        if unsafe_hit is not None:
            raise TemplatePolicyError(f"unsafe_key:{unsafe_hit}", f"found {unsafe_hit} in {hk}")

    info = lower_top.get("info")
    if not isinstance(info, dict):
        raise TemplatePolicyError("missing_info", "info must be a mapping")
    lower_info = {k.lower(): v for k, v in info.items() if isinstance(k, str)}

    severity = lower_info.get("severity")
    if not isinstance(severity, str) or severity.strip().lower() not in ALLOWED_SEVERITIES:
        raise TemplatePolicyError("severity", f"disallowed severity {severity!r}")

    tags = _parse_tags(lower_info.get("tags"))
    deny_hits = sorted(DENY_TAGS.intersection(tags))
    if deny_hits:
        raise TemplatePolicyError(f"deny_tag:{deny_hits[0]}", f"found tags {deny_hits}")


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def curate_directory(src_root: Path, dst_root: Path, write_checksums: bool = True) -> tuple[int, Counter[str]]:
    """Copy approved HTTP-only templates from src_root/http to dst_root/http."""
    src_http = src_root / "http"
    if not src_http.is_dir() or src_http.is_symlink():
        raise RuntimeError(f"source http directory missing or symlink: {src_http}")

    src_http_real = src_http.resolve(strict=True)
    dst_http = dst_root / "http"
    if dst_root.exists():
        shutil.rmtree(dst_root)
    dst_http.mkdir(parents=True, exist_ok=True)

    kept = 0
    drops: Counter[str] = Counter()
    checksums: list[str] = []

    for dirpath, dirnames, filenames in os.walk(src_http, followlinks=False):
        dirnames.sort()
        filenames.sort()
        current_dir = Path(dirpath)

        # Reject symlinked subdirectories without traversing them.
        kept_dirs: list[str] = []
        for d in dirnames:
            dp = current_dir / d
            if dp.is_symlink():
                drops["symlink_dir"] += 1
                continue
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in filenames:
            src_file = current_dir / fname
            st = os.lstat(src_file)
            if stat.S_ISLNK(st.st_mode):
                drops["symlink_file"] += 1
                continue
            if not stat.S_ISREG(st.st_mode):
                drops["non_regular_file"] += 1
                continue
            resolved = src_file.resolve(strict=True)
            if not _is_within(resolved, src_http_real):
                drops["path_escape"] += 1
                continue
            if src_file.suffix.lower() not in {".yaml", ".yml"}:
                drops["non_yaml"] += 1
                continue
            if st.st_size > MAX_FILE_BYTES:
                drops["file_size"] += 1
                continue

            raw = src_file.read_bytes()
            try:
                validate_template_bytes(raw)
            except TemplatePolicyError as exc:
                drops[exc.rule] += 1
                continue

            rel = src_file.relative_to(src_http)
            out_file = dst_http / rel
            out_file.parent.mkdir(parents=True, exist_ok=True)
            out_file.write_bytes(raw)
            os.chmod(out_file, 0o444)
            kept += 1
            if write_checksums:
                digest = hashlib.sha256(raw).hexdigest()
                checksums.append(f"{digest}  http/{rel.as_posix()}")

    # Copy read-only .txt helper data files referenced by WordPress/tech HTTP templates.
    src_helpers = src_root / "helpers"
    if src_helpers.is_dir() and not src_helpers.is_symlink():
        src_helpers_real = src_helpers.resolve(strict=True)
        dst_helpers = dst_root / "helpers"
        for dirpath, dirnames, filenames in os.walk(src_helpers, followlinks=False):
            dirnames.sort()
            filenames.sort()
            current_dir = Path(dirpath)
            dirnames[:] = [d for d in dirnames if not (current_dir / d).is_symlink()]
            for fname in filenames:
                src_file = current_dir / fname
                st = os.lstat(src_file)
                if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                    drops["helper_non_regular"] += 1
                    continue
                if not _is_within(src_file.resolve(strict=True), src_helpers_real):
                    drops["helper_path_escape"] += 1
                    continue
                if src_file.suffix.lower() != ".txt":
                    continue
                if st.st_size > MAX_FILE_BYTES:
                    drops["helper_size"] += 1
                    continue
                raw = src_file.read_bytes()
                rel = src_file.relative_to(src_helpers)
                out_file = dst_helpers / rel
                out_file.parent.mkdir(parents=True, exist_ok=True)
                out_file.write_bytes(raw)
                os.chmod(out_file, 0o444)
                if write_checksums:
                    digest = hashlib.sha256(raw).hexdigest()
                    checksums.append(f"{digest}  helpers/{rel.as_posix()}")

    if write_checksums:
        sums_path = dst_root / CHECKSUM_FILENAME
        sums_path.write_text("\n".join(sorted(checksums)) + ("\n" if checksums else ""), encoding="utf-8")
        os.chmod(sums_path, 0o444)

    return kept, drops


def audit_directory(root: Path) -> tuple[int, list[str]]:
    """Audit a curated final-image template directory. Fails on any violation."""
    if not root.is_dir() or root.is_symlink():
        return 0, [f"template root missing or symlink: {root}"]

    root_real = root.resolve(strict=True)
    http_root = root / "http"
    violations: list[str] = []
    count = 0

    for entry in sorted(root.iterdir()):
        if entry.name == CHECKSUM_FILENAME and entry.is_file() and not entry.is_symlink():
            continue
        if entry.name not in {"http", "helpers"}:
            violations.append(f"unexpected top-level entry outside http/ and helpers/: {entry.name}")

    if not http_root.is_dir() or http_root.is_symlink():
        violations.append(f"http directory missing or symlink: {http_root}")
        return 0, violations

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        current_dir = Path(dirpath)
        for d in dirnames:
            dp = current_dir / d
            if dp.is_symlink():
                violations.append(f"symlink directory: {dp.relative_to(root)}")
        for fname in filenames:
            fpath = current_dir / fname
            rel = fpath.relative_to(root)
            if rel.as_posix() == CHECKSUM_FILENAME:
                continue
            st = os.lstat(fpath)
            if stat.S_ISLNK(st.st_mode):
                violations.append(f"symlink file: {rel}")
                continue
            if not stat.S_ISREG(st.st_mode):
                violations.append(f"non-regular file: {rel}")
                continue
            resolved = fpath.resolve(strict=True)
            if not _is_within(resolved, root_real):
                violations.append(f"path escape: {rel}")
                continue
            if rel.parts[0] == "helpers":
                if fpath.suffix.lower() != ".txt":
                    violations.append(f"non-txt file in helpers/: {rel}")
                continue
            if fpath.suffix.lower() not in {".yaml", ".yml"}:
                violations.append(f"non-yaml file: {rel}")
                continue
            try:
                validate_template_bytes(fpath.read_bytes())
            except TemplatePolicyError as exc:
                violations.append(f"{rel}: {exc}")
                continue
            count += 1

    return count, violations


def verify_checksums(root: Path, expected_file: Path) -> list[str]:
    """Compare SHA-256 digests under root against expected_file."""
    expected = expected_file.read_text(encoding="utf-8").strip().splitlines()
    actual_lines: list[str] = []
    for sub in ("http", "helpers"):
        sub_dir = root / sub
        if not sub_dir.is_dir():
            continue
        for p in sorted(sub_dir.rglob("*")):
            if p.is_file() and not p.is_symlink():
                rel = p.relative_to(root).as_posix()
                actual_lines.append(f"{_sha256_file(p)}  {rel}")
    errors: list[str] = []
    if expected != actual_lines:
        exp_set = set(expected)
        act_set = set(actual_lines)
        missing = sorted(exp_set - act_set)
        extra = sorted(act_set - exp_set)
        if missing:
            errors.append(f"missing/mismatched ({len(missing)}): first={missing[0]}")
        if extra:
            errors.append(f"unexpected ({len(extra)}): first={extra[0]}")
    return errors


def check_baseline(kept: int, drops: Counter[str], baseline_path: Path) -> list[str]:
    """Fail loudly if kept or any drop category shifts sharply vs baseline.

    Uses tight per-rule absolute tolerances for drop counts (default +/-5, or
    exact/small values configured in `drop_tolerances_abs`) and reserves the
    broader percentage tolerance only for total `kept`.
    """
    data = json.loads(baseline_path.read_text(encoding="utf-8"))
    kept_tol_abs = int(data.get("kept_tolerance_abs", data.get("tolerance_abs", 5)))
    kept_tol_pct = float(data.get("kept_tolerance_pct", data.get("tolerance_pct", 0.05)))
    drop_tol_default = int(data.get("drop_tolerance_abs", 5))
    drop_tolerances = data.get("drop_tolerances_abs", {})
    errors: list[str] = []

    if "kept" in data:
        expected_kept = int(data["kept"])
        allowed_kept = max(kept_tol_abs, int(round(abs(expected_kept) * kept_tol_pct)))
        if abs(kept - expected_kept) > allowed_kept:
            errors.append(f"kept: actual={kept} expected={expected_kept} (allowed delta +/-{allowed_kept})")

    expected_drops = data.get("drops", {})
    for key in sorted(set(expected_drops) | set(drops)):
        expected = int(expected_drops.get(key, 0))
        actual = int(drops.get(key, 0))
        allowed = int(drop_tolerances.get(key, drop_tol_default))
        if abs(actual - expected) > allowed:
            errors.append(f"drop[{key}]: actual={actual} expected={expected} (allowed delta +/-{allowed})")
    return errors


def _print_summary(kept: int, drops: Counter[str]) -> None:
    total_dropped = sum(drops.values())
    print(f"curated_kept={kept} curated_dropped={total_dropped}")
    for rule in sorted(drops):
        print(f"  drop[{rule}]={drops[rule]}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Curate and audit HTTP-only Nuclei templates")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--src", type=Path, help="Source nuclei-templates repo root")
    mode.add_argument("--audit-dir", type=Path, help="Audit final curated template directory")
    parser.add_argument("--dst", type=Path, help="Destination curated output directory (with --src)")
    parser.add_argument("--verify-sha256", type=Path, help="Expected sha256sums.txt to verify against")
    parser.add_argument("--check-baseline", type=Path, help="Expected curation_baseline.json to check drift")
    args = parser.parse_args(argv)

    if args.audit_dir is not None:
        count, violations = audit_directory(args.audit_dir)
        print(f"audit_kept={count} audit_violations={len(violations)}")
        for v in violations[:50]:
            print(f"  violation: {v}", file=sys.stderr)
        if args.verify_sha256 is not None:
            errs = verify_checksums(args.audit_dir, args.verify_sha256)
            for e in errs:
                print(f"  checksum_error: {e}", file=sys.stderr)
            if errs:
                return 1
        return 1 if violations else 0

    if args.dst is None:
        parser.error("--dst is required with --src")

    kept, drops = curate_directory(args.src, args.dst)
    _print_summary(kept, drops)
    if kept == 0:
        print("error: zero templates kept", file=sys.stderr)
        return 1
    if args.check_baseline is not None:
        errs = check_baseline(kept, drops, args.check_baseline)
        for e in errs:
            print(f"  baseline_error: {e}", file=sys.stderr)
        if errs:
            return 1
    if args.verify_sha256 is not None:
        errs = verify_checksums(args.dst, args.verify_sha256)
        for e in errs:
            print(f"  checksum_error: {e}", file=sys.stderr)
        if errs:
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
