"""Verify that every image-backed tool manifest version matches its container binary."""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

from pin_images import parse_simple_manifest

VERSION_TOKEN_RE = re.compile(r"(?<![0-9.])v?(\d+\.\d+\.\d+(?:[+-][0-9A-Za-z.-]+)?)(?![0-9.])")

# Per-tool offline version invocation flags (and optional entrypoint override).
TOOL_VERSION_PROBES: dict[str, tuple[list[str], list[str]]] = {
    "cdncheck": ([], ["-version"]),
    "dnsx": ([], ["-version"]),
    "httpx": ([], ["-version"]),
    "katana": ([], ["-version"]),
    "naabu": ([], ["-version"]),
    "nuclei": ([], ["-version"]),
    "screenshot": ([], ["--version"]),
    "sslyze": (
        ["--entrypoint", "python3"],
        ["-c", "import importlib.metadata; print(importlib.metadata.version('sslyze'))"],
    ),
    "subfinder": ([], ["-version"]),
    "testssl": (["--entrypoint", "/opt/testssl/testssl.sh"], ["--version"]),
    "tlsx": ([], ["-version"]),
    "zap": (["--entrypoint", "/zap/zap.sh"], ["-dir", "/tmp/zap", "-version"]),
}


def resolve_container_ref(manifest: dict[str, str]) -> str:
    """Return the immutable container reference (local tag for orionweave/*, image@digest otherwise)."""
    image = manifest["image"]
    if image.startswith("orionweave/"):
        return f"{image}:{manifest['version']}"
    return f"{image}@{manifest['image_digest']}"


def extract_exact_version(output: str, expected: str) -> str:
    """Extract and strictly compare version token from binary output; fail closed if unparseable."""
    expected_norm = expected.strip().lstrip("v")
    matches = [m.group(1) for m in VERSION_TOKEN_RE.finditer(output or "")]
    if not matches:
        raise ValueError(f"unparseable version output (expected {expected_norm!r}): {output!r}")
    if expected_norm not in matches:
        raise ValueError(f"version mismatch: expected {expected_norm!r}, parsed {matches!r} from {output!r}")
    return expected_norm


def probe_container_version(name: str, ref: str) -> str:
    if name not in TOOL_VERSION_PROBES:
        raise ValueError(f"no version probe configured for manifest {name!r}")
    extra_docker, args = TOOL_VERSION_PROBES[name]
    cmd = [
        "docker",
        "run",
        "--rm",
        "--network=none",
        "--read-only",
        "--cap-drop=ALL",
        "--security-opt=no-new-privileges",
        "--tmpfs",
        "/tmp:rw,noexec,nosuid,size=16m",
        "-e",
        "HOME=/tmp",
        "-e",
        "XDG_CONFIG_HOME=/tmp/.config",
        *extra_docker,
        ref,
        *args,
    ]
    proc = subprocess.run(cmd, check=False, capture_output=True, text=True, timeout=60)
    combined = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    if proc.returncode != 0:
        raise RuntimeError(f"{name}: version probe exited {proc.returncode}: {combined}")
    return combined


def verify_tools(tools_dir: Path, only_tools: set[str] | None = None) -> list[str]:
    verified: list[str] = []
    for mpath in sorted(tools_dir.glob("*/manifest.yaml")):
        m = parse_simple_manifest(mpath)
        name = m.get("name", mpath.parent.name)
        if only_tools and name not in only_tools:
            continue
        expected = m.get("version", "")
        if not expected:
            raise ValueError(f"{mpath}: missing version")
        ref = resolve_container_ref(m)
        output = probe_container_version(name, ref)
        matched = extract_exact_version(output, expected)
        verified.append(f"{name}={matched}")
    return verified


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify container binary versions match manifests.")
    parser.add_argument("--tools-dir", default="tools")
    parser.add_argument("--tools", default="", help="Comma-separated subset of tool names to verify")
    args = parser.parse_args(argv)

    only = {t.strip() for t in args.tools.split(",") if t.strip()} if args.tools else None
    results = verify_tools(Path(args.tools_dir), only)
    if not results:
        print("ERROR: no manifests verified", file=sys.stderr)
        return 1
    for line in results:
        print(f"OK: {line}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
