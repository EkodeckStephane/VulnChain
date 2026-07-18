"""Tests for the test_data ground-truth adapter (Story S17.1)."""

from __future__ import annotations

from pathlib import Path

import pytest

from vulnchain.eval.ground_truth import truth_keys
from vulnchain.eval.test_data_ground_truth import (
    find_ground_truth_yaml,
    load_test_data_ground_truth,
)

_GT_DIR = Path(__file__).resolve().parents[1] / "test_data" / "ground_truth"
_PROJECTS = ["webapp_alpha", "webapp_beta", "webapp_gamma", "webapp_delta", "webapp_epsilon", "webapp_zeta"]


@pytest.mark.skipif(not _GT_DIR.exists(), reason="test_data ground truth absent")
@pytest.mark.parametrize("project", _PROJECTS)
def test_loads_every_project(project: str) -> None:
    gt = load_test_data_ground_truth(find_ground_truth_yaml(_GT_DIR / project))
    assert gt.project == project
    assert len(gt.vulns) > 0
    # H1/H2/H3 are subsets.
    assert len(gt.h1()) <= len(gt.vulns)
    assert all(v.h2 for v in gt.h2())
    # Legacy projection works and is matching-compatible.
    pgt = gt.as_project_ground_truth()
    keys = truth_keys(pgt)
    # Keys are a deduplicated set of (file, line, cwe); several H1 vulns may
    # share the same (primary_file, CWE) and collapse, so keys can be fewer
    # than H1 vulns. We only require a non-empty, deduplicated key set.
    assert len(keys) > 0
    # Every projected annotation has a valid CWE id and no line (test_data has none).
    for ann in pgt.vulnerabilities:
        assert ann.cwe_id.startswith("CWE-")
        assert ann.line is None


def test_packed_cwe_is_split() -> None:
    """A ``CWE-200/CWE-312`` token must expand to two distinct CWE ids."""
    from vulnchain.eval.test_data_ground_truth import _cwe_list

    assert _cwe_list("CWE-200/CWE-312") == ["CWE-200", "CWE-312"]
    assert _cwe_list("CWE-352 (CSRF)") == ["CWE-352"]
    assert _cwe_list(["CWE-307", "CWE-613"]) == ["CWE-307", "CWE-613"]
    assert _cwe_list("garbage CWE") == []  # no valid token → dropped, no crash


# --- Story S17.4: evaluation scope = files analysed by VulnChain -------------

from types import SimpleNamespace  # noqa: E402

from vulnchain.eval.test_data_ground_truth import (  # noqa: E402
    TestDataGroundTruth,
    TestDataVuln,
)


def _det(file_path: str, cwe_id: str):
    """Minimal detection stub: match_h1 only reads file_path and cwe_id."""
    return SimpleNamespace(file_path=file_path, cwe_id=cwe_id)


def _gt_two_vulns() -> TestDataGroundTruth:
    """One in-scope vuln (app/routes.py) + one out-of-scope (Dockerfile)."""
    return TestDataGroundTruth(
        project="webapp_x",
        source_url="",
        stack=("Python",),
        vulns=(
            TestDataVuln(
                id="V1", name="SQLi", category="A03", cwes=("CWE-89",),
                severity="critical", files=("app/routes.py",), h1=True, h2=False, h3=False,
            ),
            TestDataVuln(
                id="V2", name="docker debug", category="A05", cwes=("CWE-489",),
                severity="high", files=("Dockerfile",), h1=True, h2=False, h3=False,
            ),
        ),
    )


def test_match_h1_scope_none_is_backward_compatible() -> None:
    gt = _gt_two_vulns()
    dets = [_det("app/routes.py", "CWE-89"), _det("Dockerfile", "CWE-489")]
    m = gt.match_h1(dets, "/tmp/proj", analyzed_files=None)
    # Both vulns count; both are detected.
    assert m["n_truth"] == 2
    assert m["tp"] == 2
    assert m["fn"] == 0


def test_match_h1_scope_filters_out_of_graph() -> None:
    gt = _gt_two_vulns()
    dets = [
        _det("app/routes.py", "CWE-89"),   # in scope, matches V1
        _det("Dockerfile", "CWE-489"),     # out of scope, would match V2 but dropped
        _det("Dockerfile", "CWE-79"),      # out of scope, would be a FP but dropped
    ]
    m = gt.match_h1(dets, "/tmp/proj", analyzed_files={"app/routes.py"})
    # V2 (Dockerfile only) leaves the denominator entirely.
    assert m["n_truth"] == 1
    assert m["tp"] == 1
    assert m["fn"] == 0
    # Out-of-scope detections create neither TP nor FP.
    assert m["fp"] == 0
    assert m["precision"] == 1.0 and m["recall"] == 1.0 and m["f1"] == 1.0
