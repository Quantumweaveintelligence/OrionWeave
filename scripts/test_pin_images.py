from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pin_images

VALID_DIGEST = "sha256:" + ("a" * 64)
ZERO_DIGEST = "sha256:" + ("0" * 64)


def _write_tool(tools_dir: Path, name: str, manifest: str, dockerfile: str | None = None) -> None:
    d = tools_dir / name
    d.mkdir(parents=True, exist_ok=True)
    (d / "manifest.yaml").write_text(manifest, encoding="utf-8")
    if dockerfile is not None:
        (d / "Dockerfile").write_text(dockerfile, encoding="utf-8")


def test_check_accepts_pinned_manifest_and_dockerfile(tmp_path: Path) -> None:
    _write_tool(
        tmp_path,
        "httpx",
        f'name: httpx\nversion: "1.6.10"\nimage: "projectdiscovery/httpx"\nimage_digest: "{VALID_DIGEST}"\n',
        f"FROM projectdiscovery/httpx:v1.6.10@{VALID_DIGEST}\nUSER 10001:10001\n",
    )
    assert pin_images.check_repo(tmp_path) == []


def test_check_rejects_unpinned_latest_zero_and_malformed(tmp_path: Path) -> None:
    _write_tool(
        tmp_path,
        "zero",
        f'name: zero\nversion: "1.0.0"\nimage: "example/zero"\nimage_digest: "{ZERO_DIGEST}"\n',
        "FROM alpine:latest\n",
    )
    _write_tool(
        tmp_path,
        "short",
        'name: short\nversion: "latest"\nimage: "example/short:latest"\nimage_digest: "sha256:abcd"\n',
        "FROM alpine:3.21\n",
    )
    errors = pin_images.check_repo(tmp_path)
    joined = "\n".join(errors)
    assert "zero" in joined and "unpinned/invalid" in joined
    assert "alpine:latest" in joined
    assert "latest" in joined
    assert "alpine:3.21" in joined


def test_split_image_ref() -> None:
    img, tag, digest = pin_images.split_image_ref(f"projectdiscovery/naabu:v2.3.3@{VALID_DIGEST}")
    assert img == "projectdiscovery/naabu"
    assert tag == "v2.3.3"
    assert digest == VALID_DIGEST

    img2, tag2, digest2 = pin_images.split_image_ref("localhost:5000/org/tool:1.2.3")
    assert img2 == "localhost:5000/org/tool"
    assert tag2 == "1.2.3"
    assert digest2 is None

    img3, tag3, digest3 = pin_images.split_image_ref(f"python:3.12-slim-bookworm@{VALID_DIGEST}")
    assert img3 == "python"
    assert tag3 == "3.12-slim-bookworm"
    assert digest3 == VALID_DIGEST


def test_local_image_skips_pin_manifest_but_requires_check(tmp_path: Path) -> None:
    manifest = f'name: nuclei\nversion: "3.11.1"\nimage: "orionweave/nuclei"\nimage_digest: "{VALID_DIGEST}"\n'
    _write_tool(tmp_path, "nuclei", manifest, f"FROM python:3.12-alpine@{VALID_DIGEST}\n")
    assert pin_images.pin_manifest(tmp_path / "nuclei" / "manifest.yaml") is False
    assert VALID_DIGEST in (tmp_path / "nuclei" / "manifest.yaml").read_text(encoding="utf-8")
    assert pin_images.check_repo(tmp_path) == []

    bad_manifest = f'name: nuclei\nversion: "3.11.1"\nimage: "orionweave/nuclei"\nimage_digest: "{ZERO_DIGEST}"\n'
    _write_tool(tmp_path, "nuclei", bad_manifest, f"FROM python:3.12-alpine@{VALID_DIGEST}\n")
    assert any("unpinned/invalid" in err for err in pin_images.check_repo(tmp_path))


def test_local_image_drift_checks_from_and_fails_on_unverified(tmp_path: Path, monkeypatch) -> None:
    _write_tool(
        tmp_path,
        "nuclei",
        f'name: nuclei\nversion: "3.11.1"\nimage: "orionweave/nuclei"\nimage_digest: "{VALID_DIGEST}"\n',
        f"FROM python:3.12-alpine@{VALID_DIGEST}\n",
    )
    called_refs: list[str] = []

    def fake_resolve(ref: str) -> str:
        called_refs.append(ref)
        if ref == "python:3.12-alpine":
            raise RuntimeError("registry unreachable")
        return VALID_DIGEST

    monkeypatch.setattr(pin_images, "resolve_digest", fake_resolve)
    monkeypatch.setattr(pin_images, "fetch_latest_github_release", lambda _repo: "v3.11.1")

    report, has_drift = pin_images.drift_report(tmp_path)
    assert "orionweave/nuclei" not in " ".join(called_refs)
    assert "python:3.12-alpine" in called_refs
    assert "not verified" in report
    assert has_drift is True


def test_local_image_drift_clean_when_from_and_release_match(tmp_path: Path, monkeypatch) -> None:
    _write_tool(
        tmp_path,
        "screenshot",
        f'name: screenshot\nversion: "1.0.0"\nimage: "orionweave/screenshot"\nimage_digest: "{VALID_DIGEST}"\n',
        f"FROM python:3.12-slim-bookworm@{VALID_DIGEST}\n",
    )
    monkeypatch.setattr(pin_images, "resolve_digest", lambda _ref: VALID_DIGEST)
    monkeypatch.setattr(pin_images, "fetch_latest_github_release", lambda _repo: None)

    report, has_drift = pin_images.drift_report(tmp_path)
    assert "OK (local-build)" in report
    assert has_drift is False


def test_local_image_source_tag_with_blank_line_resolved(tmp_path: Path, monkeypatch) -> None:
    _write_tool(
        tmp_path,
        "zap",
        f'name: zap\nversion: "2.17.1"\nimage: "orionweave/zap"\nimage_digest: "{VALID_DIGEST}"\n',
        f"# syntax=docker/dockerfile:1.7\n# source-tag: stable\n\nFROM ghcr.io/zaproxy/zaproxy@{VALID_DIGEST}\n",
    )
    called_refs: list[str] = []

    def fake_resolve(ref: str) -> str:
        called_refs.append(ref)
        return VALID_DIGEST

    monkeypatch.setattr(pin_images, "resolve_digest", fake_resolve)
    monkeypatch.setattr(pin_images, "fetch_latest_github_release", lambda _repo: "v2.17.1")

    report, has_drift = pin_images.drift_report(tmp_path)
    assert "ghcr.io/zaproxy/zaproxy:stable" in called_refs
    assert "not verified" not in report
    assert has_drift is False
