"""Pin container image tags to immutable sha256 digests in manifests and Dockerfiles.

Modes:
  (default)        Resolve tags in tools/*/manifest.yaml and tools/*/Dockerfile and rewrite in place.
  --check          Offline check: fail non-zero if any manifest or Dockerfile has an unpinned,
                   `latest`, malformed, or all-zero digest.
  --drift-report   Online check: compare pinned digests and versions against upstream tags/releases
                   and print a Markdown report (exit 0 with report; --fail-on-drift exits 2).

Resolution order:
  1. `crane digest <ref>`
  2. `docker buildx imagetools inspect <ref>`
  3. Docker Registry HTTP API v2 (Docker Hub / OCI)
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

DIGEST_RE = re.compile(r"^sha256:[a-f0-9]{64}$")
REGISTRY_RE = re.compile(r"^[a-zA-Z0-9.-]+(?::[0-9]{1,5})?$")
REPO_RE = re.compile(r"^[a-z0-9._-]+(?:/[a-z0-9._-]+)*$")
TAG_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
MAX_HTTP_BYTES = 1024 * 1024  # 1 MiB
ZERO_DIGEST = "sha256:" + ("0" * 64)
FROM_RE = re.compile(r"^(FROM\s+(?:--platform=\S+\s+)?)(\S+)(\s+AS\s+\S+)?(.*)$", re.IGNORECASE)
TAG_COMMENT_RE = re.compile(r"#\s*source-tag:\s*(\S+)")

# Explicit pinned upstream release versions (never `latest`).
# Verified against official ProjectDiscovery GitHub releases.
TOOL_REPOS: dict[str, str] = {
    "subfinder": "projectdiscovery/subfinder",
    "dnsx": "projectdiscovery/dnsx",
    "tlsx": "projectdiscovery/tlsx",
    "cdncheck": "projectdiscovery/cdncheck",
    "katana": "projectdiscovery/katana",
    "naabu": "projectdiscovery/naabu",
    "httpx": "projectdiscovery/httpx",
    "nuclei": "projectdiscovery/nuclei",
    "sslyze": "nabla-c0d3/sslyze",
    "testssl": "testssl/testssl.sh",
    "zap": "zaproxy/zaproxy",
}


def is_local_image(image: str) -> bool:
    """Return True for locally-built images not hosted on a remote registry."""
    return image.startswith("orionweave/")


def split_image_ref(ref: str) -> tuple[str, str | None, str | None]:
    """Return (image_without_tag_or_digest, tag_or_none, digest_or_none)."""
    digest = None
    if "@" in ref:
        ref, digest = ref.split("@", 1)
    last_slash = ref.rfind("/")
    last_colon = ref.rfind(":")
    tag = None
    if last_colon > last_slash:
        tag = ref[last_colon + 1 :]
        ref = ref[:last_colon]
    return ref, tag, digest


def is_valid_digest(digest: str | None) -> bool:
    return bool(digest and DIGEST_RE.match(digest) and digest != ZERO_DIGEST)


def resolve_with_crane(ref: str) -> str | None:
    if not shutil.which("crane"):
        return None
    proc = subprocess.run(["crane", "digest", ref], check=False, capture_output=True, text=True, timeout=30)
    if proc.returncode == 0:
        digest = proc.stdout.strip()
        if is_valid_digest(digest):
            return digest
    return None


def resolve_with_buildx(ref: str) -> str | None:
    if not shutil.which("docker"):
        return None
    proc = subprocess.run(
        ["docker", "buildx", "imagetools", "inspect", ref, "--format", "{{json .Manifest}}"],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if proc.returncode == 0:
        try:
            data = json.loads(proc.stdout)
            digest = data.get("digest", "")
            if is_valid_digest(digest):
                return digest
        except json.JSONDecodeError:
            pass
    return None


def resolve_with_registry_api(ref: str) -> str:
    image, tag, _ = split_image_ref(ref)
    if not tag or tag == "latest":
        raise RuntimeError(f"refusing to resolve missing or 'latest' tag in {ref!r}")

    if "/" not in image:
        registry, repo = "registry-1.docker.io", f"library/{image}"
    elif "." in image.split("/", 1)[0] or ":" in image.split("/", 1)[0]:
        registry, repo = image.split("/", 1)
    else:
        registry, repo = "registry-1.docker.io", image

    headers = {
        "Accept": (
            "application/vnd.oci.image.index.v1+json, "
            "application/vnd.docker.distribution.manifest.list.v2+json, "
            "application/vnd.oci.image.manifest.v1+json, "
            "application/vnd.docker.distribution.manifest.v2+json"
        )
    }

    if not REGISTRY_RE.match(registry) or not REPO_RE.match(repo) or not TAG_RE.match(tag):
        raise RuntimeError(f"invalid registry, repo, or tag in {ref!r}")

    if registry == "registry-1.docker.io":
        token_url = (
            f"https://auth.docker.io/token?service=registry.docker.io"
            f"&scope=repository:{repo}:pull"
        )
        with urllib.request.urlopen(token_url, timeout=20) as resp:
            token = json.loads(resp.read(MAX_HTTP_BYTES).decode("utf-8"))["token"]
        headers["Authorization"] = f"Bearer {token}"
    elif registry == "ghcr.io":
        token_url = f"https://ghcr.io/token?service=ghcr.io&scope=repository:{repo}:pull"
        with urllib.request.urlopen(token_url, timeout=20) as resp:
            token = json.loads(resp.read(MAX_HTTP_BYTES).decode("utf-8"))["token"]
        headers["Authorization"] = f"Bearer {token}"

    manifest_url = f"https://{registry}/v2/{repo}/manifests/{tag}"
    req = urllib.request.Request(manifest_url, headers=headers, method="HEAD")
    with urllib.request.urlopen(req, timeout=20) as resp:
        digest = resp.headers.get("Docker-Content-Digest", "").strip()
    if not is_valid_digest(digest):
        raise RuntimeError(f"registry returned invalid digest {digest!r} for {ref}")
    return digest


def resolve_digest(ref: str) -> str:
    for fn in (resolve_with_crane, resolve_with_buildx):
        digest = fn(ref)
        if digest:
            return digest
    return resolve_with_registry_api(ref)


def parse_simple_manifest(path: Path) -> dict[str, str]:
    data: dict[str, str] = {}
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.split("#", 1)[0].strip()
        if ":" not in line or line.startswith("-"):
            continue
        k, v = line.split(":", 1)
        k = k.strip()
        v = v.strip().strip('"').strip("'")
        if k in {"name", "version", "image", "image_digest"}:
            data[k] = v
    return data


def check_repo(tools_dir: Path) -> list[str]:
    errors: list[str] = []
    manifest_paths = sorted(tools_dir.glob("*/manifest.yaml"))
    if not manifest_paths:
        return [f"no manifests found under {tools_dir}"]

    for mpath in manifest_paths:
        m = parse_simple_manifest(mpath)
        name = m.get("name", mpath.parent.name)
        version = m.get("version", "")
        image = m.get("image", "")
        digest = m.get("image_digest", "")
        if not version or version == "latest":
            errors.append(f"{mpath}: tool {name!r} has missing or 'latest' version ({version!r})")
        if image.endswith(":latest"):
            errors.append(f"{mpath}: tool {name!r} image uses ':latest'")
        if not is_valid_digest(digest):
            errors.append(f"{mpath}: tool {name!r} has unpinned/invalid image_digest ({digest!r})")

    for dpath in sorted(tools_dir.glob("*/Dockerfile")):
        lines = dpath.read_text(encoding="utf-8").splitlines()
        for idx, line in enumerate(lines, start=1):
            stripped = line.strip()
            match = FROM_RE.match(stripped)
            if not match:
                continue
            ref = match.group(2)
            if ref.lower() == "scratch":
                continue
            _, tag, digest = split_image_ref(ref)
            if tag == "latest":
                errors.append(f"{dpath}:{idx}: FROM uses ':latest' ({ref})")
            if not is_valid_digest(digest):
                errors.append(f"{dpath}:{idx}: FROM is not pinned to @sha256:<64 hex> ({ref})")

    return errors


def pin_manifest(path: Path) -> bool:
    text = path.read_text(encoding="utf-8")
    m = parse_simple_manifest(path)
    image = m.get("image", "")
    version = m.get("version", "")
    if not image or not version or version == "latest":
        raise RuntimeError(f"{path}: missing image or explicit version")
    if is_local_image(image):
        return False

    tag = version if version.startswith("v") else f"v{version}"
    ref = f"{image}:{tag}"
    digest = resolve_digest(ref)

    new_lines: list[str] = []
    changed = False
    for line in text.splitlines():
        if re.match(r"^\s*image_digest\s*:", line):
            updated = f'image_digest: "{digest}"  # source-tag: {tag}'
            if updated != line:
                changed = True
            new_lines.append(updated)
        else:
            new_lines.append(line)

    if changed:
        path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
    return changed


def _resolve_from_tag(lines: list[str], idx: int, ref: str, rest: str) -> tuple[str, str | None, str | None]:
    image, tag, digest = split_image_ref(ref)
    if not tag:
        tag_match = TAG_COMMENT_RE.search(rest or "")
        if not tag_match:
            for prev_idx in range(idx - 1, -1, -1):
                prev = lines[prev_idx].strip()
                if not prev:
                    continue
                if not prev.startswith("#"):
                    break
                tag_match = TAG_COMMENT_RE.search(prev)
                if tag_match:
                    break
        if tag_match:
            tag = tag_match.group(1)
    return image, tag, digest


def pin_dockerfile(path: Path) -> bool:
    lines = path.read_text(encoding="utf-8").splitlines()
    new_lines: list[str] = []
    changed = False

    for i, line in enumerate(lines):
        match = FROM_RE.match(line.strip())
        if not match or match.group(2).lower() == "scratch":
            # Drop stale `# source-tag:` comment lines immediately before a FROM line (re-emitted below).
            if TAG_COMMENT_RE.match(line.strip()) and i + 1 < len(lines) and FROM_RE.match(lines[i + 1].strip()):
                continue
            new_lines.append(line)
            continue

        prefix, ref, stage, rest = match.groups()
        image, tag, _ = _resolve_from_tag(lines, i, ref, rest)
        if not tag or tag == "latest":
            raise RuntimeError(f"{path}: cannot resolve Dockerfile base image without explicit tag: {ref}")

        digest = resolve_digest(f"{image}:{tag}")
        comment_line = f"# source-tag: {tag}"
        from_line = f"{prefix}{image}:{tag}@{digest}{stage or ''}"
        if new_lines and new_lines[-1] == comment_line:
            pass
        else:
            new_lines.append(comment_line)
        if from_line != line or (i == 0 or lines[i - 1] != comment_line):
            changed = True
        new_lines.append(from_line)

    if changed:
        path.write_text("\n".join(new_lines) + "\n", encoding="utf-8")
    return changed


def fetch_latest_github_release(repo: str) -> str | None:
    url = f"https://api.github.com/repos/{repo}/releases/latest"
    req = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read(MAX_HTTP_BYTES).decode("utf-8"))
            return str(data.get("tag_name", "")).strip() or None
    except (urllib.error.URLError, json.JSONDecodeError, KeyError) as exc:
        print(f"warning: failed to fetch latest release for {repo}: {exc}", file=sys.stderr)
        return None


def _check_local_dockerfile_froms(
    name: str,
    version: str,
    pinned: str,
    dpath: Path,
    latest: str | None,
) -> tuple[list[str], bool]:
    rows: list[str] = []
    has_drift = False
    release_drift = bool(latest and latest.lstrip("v") != version.lstrip("v"))
    if release_drift:
        has_drift = True

    if not dpath.is_file():
        rows.append(f"| `{name}` | `{version}` | `{pinned[:19]}...` | `local-build` | `{latest or '-'}` | not verified (missing Dockerfile) |")
        return rows, True

    lines = dpath.read_text(encoding="utf-8").splitlines()
    from_entries: list[tuple[str, str | None, str | None]] = []
    for idx, line in enumerate(lines):
        match = FROM_RE.match(line.strip())
        if not match or match.group(2).lower() == "scratch":
            continue
        _, ref, _, rest = match.groups()
        from_entries.append(_resolve_from_tag(lines, idx, ref, rest))

    if not from_entries:
        rows.append(f"| `{name}` | `{version}` | `{pinned[:19]}...` | `local-build` | `{latest or '-'}` | not verified (no FROM base image) |")
        return rows, True

    release_status = "NEW RELEASE" if release_drift else "OK (local-build)"
    rows.append(f"| `{name}` | `{version}` | `{pinned[:19]}...` | `local-build` | `{latest or '-'}` | {release_status} |")

    for base_image, base_tag, base_pinned in from_entries:
        label = f"{name} (FROM {base_image}:{base_tag or '?'})"
        pinned_col = f"`{base_pinned[:19]}...`" if base_pinned else "none"
        if not base_tag or base_tag == "latest" or not is_valid_digest(base_pinned):
            rows.append(f"| `{label}` | `{base_tag or '-'}` | {pinned_col} | not verified | - | not verified (missing tag or digest) |")
            has_drift = True
            continue
        try:
            current_digest = resolve_digest(f"{base_image}:{base_tag}")
        except (OSError, RuntimeError, urllib.error.URLError, json.JSONDecodeError) as exc:
            rows.append(f"| `{label}` | `{base_tag}` | {pinned_col} | not verified | - | not verified ({exc}) |")
            has_drift = True
            continue
        status = "OK"
        if base_pinned != current_digest:
            status = "DIGEST DRIFT"
            has_drift = True
        rows.append(f"| `{label}` | `{base_tag}` | {pinned_col} | `{current_digest[:19]}...` | - | {status} |")
    return rows, has_drift


def drift_report(tools_dir: Path) -> tuple[str, bool]:
    rows: list[str] = [
        "| Tool | Pinned Version | Pinned Digest | Upstream Tag Digest | Latest Release | Status |",
        "|---|---|---|---|---|---|",
    ]
    has_drift = False
    for mpath in sorted(tools_dir.glob("*/manifest.yaml")):
        m = parse_simple_manifest(mpath)
        name = m.get("name", mpath.parent.name)
        version = m.get("version", "")
        image = m.get("image", "")
        pinned = m.get("image_digest", "")
        latest = fetch_latest_github_release(TOOL_REPOS[name]) if name in TOOL_REPOS else None

        if is_local_image(image):
            local_rows, local_drift = _check_local_dockerfile_froms(
                name, version, pinned, mpath.parent / "Dockerfile", latest
            )
            rows.extend(local_rows)
            if local_drift:
                has_drift = True
            continue

        tag = version if version.startswith("v") else f"v{version}"
        try:
            current_digest = resolve_digest(f"{image}:{tag}")
        except (OSError, RuntimeError, urllib.error.URLError, json.JSONDecodeError) as exc:
            rows.append(f"| `{name}` | `{version}` | `{pinned[:19]}...` | error | `{latest or '-'}` | ERROR: {exc} |")
            has_drift = True
            continue

        status = "OK"
        if pinned != current_digest:
            status = "DIGEST DRIFT"
            has_drift = True
        elif latest and latest.lstrip("v") != version.lstrip("v"):
            status = "NEW RELEASE"
            has_drift = True

        rows.append(
            f"| `{name}` | `{version}` | `{pinned[:19]}...` | `{current_digest[:19]}...` | `{latest or '-'}` | {status} |"
        )
    return "\n".join(rows) + "\n", has_drift


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Pin and verify OrionWeave container image digests.")
    parser.add_argument("--tools-dir", default="tools", help="Path to tools directory")
    parser.add_argument("--check", action="store_true", help="Offline check that all images are pinned")
    parser.add_argument("--drift-report", action="store_true", help="Check upstream digest drift and releases")
    parser.add_argument("--fail-on-drift", action="store_true", help="Exit 2 if drift or new release found")
    args = parser.parse_args(argv)

    tools_dir = Path(args.tools_dir)
    if args.check:
        errors = check_repo(tools_dir)
        if errors:
            for err in errors:
                print(f"ERROR: {err}", file=sys.stderr)
            return 1
        print(f"OK: all manifests and Dockerfiles under {tools_dir} are pinned to sha256 digests.")
        return 0

    if args.drift_report:
        report, has_drift = drift_report(tools_dir)
        print(report)
        if args.fail_on_drift and has_drift:
            return 2
        return 0

    updated = 0
    for mpath in sorted(tools_dir.glob("*/manifest.yaml")):
        if pin_manifest(mpath):
            print(f"pinned {mpath}")
            updated += 1
    for dpath in sorted(tools_dir.glob("*/Dockerfile")):
        if pin_dockerfile(dpath):
            print(f"pinned {dpath}")
            updated += 1
    print(f"Done. Updated {updated} file(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
