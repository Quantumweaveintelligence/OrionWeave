from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import verify_manifest_versions as vmv


def test_extract_exact_version_matches_and_rejects_mismatch_or_unparseable() -> None:
    assert vmv.extract_exact_version("[INF] Current Version: v1.13.1\n", "1.13.1") == "1.13.1"
    assert vmv.extract_exact_version("testssl.sh version 3.2.5 from https://...", "3.2.5") == "3.2.5"
    assert vmv.extract_exact_version("7.1.0\n", "7.1.0") == "7.1.0"

    with pytest.raises(ValueError, match="unparseable"):
        vmv.extract_exact_version("no version here", "1.0.0")

    with pytest.raises(ValueError, match="version mismatch"):
        vmv.extract_exact_version("[INF] Current Version: v1.13.0", "1.13.1")

    with pytest.raises(ValueError, match="version mismatch"):
        vmv.extract_exact_version("[INF] Current Version: v1.13.10", "1.13.1")


def test_all_repo_manifests_have_version_probe() -> None:
    tools_dir = Path(__file__).resolve().parent.parent / "tools"
    names = {p.parent.name for p in tools_dir.glob("*/manifest.yaml")}
    assert names
    missing = names - set(vmv.TOOL_VERSION_PROBES)
    assert not missing, f"manifests missing version probe: {missing}"
