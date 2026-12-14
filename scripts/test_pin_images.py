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
