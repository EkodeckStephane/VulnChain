"""Tests pour vulnchain.eval.ground_truth (Story S13.2)."""

from __future__ import annotations

import uuid
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from vulnchain.agents.models import Severity
from vulnchain.datasets.schema import (
    DatasetLanguage,
    SourceDataset,
    Tool,
    UniformDetection,
)
from vulnchain.eval import (
    ProjectGroundTruth,
    VulnerabilityAnnotation,
    load_all_ground_truths,
    load_project_ground_truth,
    match_detection,
    predicted_keys_against_gt,
    truth_keys,
)

# ---------------------------------------------------------------------------
# Builders
# ---------------------------------------------------------------------------


def _make_detection(
    *,
    file_path: str = "bad/mod_user.py",
    line_start: int = 42,
    cwe_id: str = "CWE-89",
) -> UniformDetection:
    return UniformDetection(
        record_id=str(uuid.uuid4()),
        source_dataset=SourceDataset.CTF,
        project_id="vulpy",
        file_path=file_path,
        line_start=line_start,
        line_end=line_start,
        cwe_id=cwe_id,
        cwe_name="SQL Injection",
        severity=Severity.HIGH,
        language=DatasetLanguage.PYTHON,
        tool=Tool.VULNCHAIN,
        confidence=0.9,
    )


def _make_gt(
    project: str = "vulpy",
    vulnerabilities: list[dict] | None = None,
) -> ProjectGroundTruth:
    return ProjectGroundTruth(
        project=project,
        source_url=f"https://example.org/{project}",
        commit_sha="5249cc8b05a1c37f6b2f757b1cf16a509c327122",
        license_note="MIT",
        description="Test fixture",
        vulnerabilities=vulnerabilities  # type: ignore[arg-type]
        or [
            {
                "file": "bad/mod_user.py",
                "line": 42,
                "cwe_id": "CWE-89",
                "cwe_name": "SQL Injection",
                "severity": "critical",
                "description": "raw SQL via username",
                "expected_propagation_status": "PROPAGATED",
            }
        ],
    )


# ---------------------------------------------------------------------------
# Pydantic models — validation & immutabilité
# ---------------------------------------------------------------------------


def test_vulnerability_annotation_minimal_fields() -> None:
    v = VulnerabilityAnnotation(
        file="dsvw.py",
        line=30,
        cwe_id="CWE-89",
        cwe_name="SQL Injection",
        severity="critical",
    )
    assert v.file == "dsvw.py"
    assert v.line == 30
    assert v.expected_in_baseline is True  # default
    assert v.expected_propagation_status is None


def test_vulnerability_annotation_immutable() -> None:
    v = VulnerabilityAnnotation(
        file="a.py", cwe_id="CWE-79", cwe_name="XSS", severity="high"
    )
    with pytest.raises(ValidationError):
        v.line = 99  # type: ignore[misc]


def test_vulnerability_annotation_line_can_be_none() -> None:
    v = VulnerabilityAnnotation(
        file="a.py",
        line=None,
        cwe_id="CWE-284",
        cwe_name="Broken Access Control",
        severity="high",
    )
    assert v.line is None


def test_invalid_cwe_id_raises() -> None:
    with pytest.raises(ValidationError):
        VulnerabilityAnnotation(
            file="a.py", cwe_id="SQLI", cwe_name="X", severity="high"
        )


def test_unknown_expected_propagation_status_raises() -> None:
    with pytest.raises(ValidationError):
        VulnerabilityAnnotation(
            file="a.py",
            cwe_id="CWE-89",
            cwe_name="X",
            severity="high",
            expected_propagation_status="WEIRD",  # type: ignore[arg-type]
        )


def test_unknown_severity_raises() -> None:
    with pytest.raises(ValidationError):
        VulnerabilityAnnotation(
            file="a.py",
            cwe_id="CWE-89",
            cwe_name="X",
            severity="catastrophic",  # type: ignore[arg-type]
        )


def test_project_ground_truth_requires_at_least_one_vulnerability() -> None:
    with pytest.raises(ValidationError):
        ProjectGroundTruth(
            project="x",
            source_url="https://example.org",
            commit_sha="abcdef1",
            vulnerabilities=[],
        )


def test_project_ground_truth_invalid_sha_raises() -> None:
    with pytest.raises(ValidationError):
        ProjectGroundTruth(
            project="x",
            source_url="https://example.org",
            commit_sha="not-a-sha",
            vulnerabilities=[
                {
                    "file": "a.py",
                    "cwe_id": "CWE-89",
                    "cwe_name": "X",
                    "severity": "high",
                }
            ],  # type: ignore[arg-type]
        )


# ---------------------------------------------------------------------------
# YAML loaders
# ---------------------------------------------------------------------------


def test_load_project_ground_truth_missing_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        load_project_ground_truth(tmp_path / "does_not_exist.yaml")


def test_load_project_ground_truth_roundtrip(tmp_path: Path) -> None:
    p = tmp_path / "demo.yaml"
    p.write_text(
        yaml.safe_dump(
            {
                "project": "demo",
                "source_url": "https://x",
                "commit_sha": "abcdef1",
                "vulnerabilities": [
                    {
                        "file": "a.py",
                        "line": 10,
                        "cwe_id": "CWE-89",
                        "cwe_name": "SQLi",
                        "severity": "high",
                    }
                ],
            }
        )
    )
    gt = load_project_ground_truth(p)
    assert gt.project == "demo"
    assert len(gt.vulnerabilities) == 1
    assert gt.vulnerabilities[0].cwe_id == "CWE-89"


def test_load_all_ground_truths_ignores_readme_and_underscored(
    tmp_path: Path,
) -> None:
    (tmp_path / "_internal.yaml").write_text("project: x\n")  # must be ignored
    (tmp_path / "README.yaml").write_text("project: x\n")     # must be ignored
    (tmp_path / "alpha.yaml").write_text(
        yaml.safe_dump(
            {
                "project": "alpha",
                "source_url": "https://x",
                "commit_sha": "abcdef1234",
                "vulnerabilities": [
                    {
                        "file": "a.py",
                        "cwe_id": "CWE-79",
                        "cwe_name": "XSS",
                        "severity": "medium",
                    }
                ],
            }
        )
    )
    out = load_all_ground_truths(tmp_path)
    assert set(out.keys()) == {"alpha"}


def test_load_real_dsvw_yaml() -> None:
    """Le YAML DSVW livré par S13.1 doit parser proprement."""
    p = Path(__file__).parent.parent.parent / "data/ctf_projects/_ground_truth/dsvw.yaml"
    if not p.exists():
        pytest.skip("dsvw.yaml absent — skip (run from repo root)")
    gt = load_project_ground_truth(p)
    assert gt.project == "dsvw"
    assert len(gt.vulnerabilities) >= 8
    # Sanity : tous ont line renseignée (DSVW : 100 %)
    assert all(v.line is not None for v in gt.vulnerabilities)


# ---------------------------------------------------------------------------
# Matching
# ---------------------------------------------------------------------------


def test_match_detection_exact_match() -> None:
    gt = _make_gt()
    det = _make_detection(file_path="bad/mod_user.py", line_start=42, cwe_id="CWE-89")
    matched = match_detection(det, gt)
    assert matched is not None
    assert matched.cwe_id == "CWE-89"


def test_match_detection_line_drift_within_tolerance() -> None:
    gt = _make_gt()  # truth at line 42
    det = _make_detection(line_start=44)  # drift = 2, within 5
    assert match_detection(det, gt, tolerate_line_drift=5) is not None


def test_match_detection_line_drift_beyond_tolerance() -> None:
    gt = _make_gt()
    det = _make_detection(line_start=80)
    assert match_detection(det, gt, tolerate_line_drift=5) is None


def test_match_detection_line_none_disables_line_check() -> None:
    gt = _make_gt(
        vulnerabilities=[
            {
                "file": "bad/mod_user.py",
                "line": None,
                "cwe_id": "CWE-284",
                "cwe_name": "Access Ctrl",
                "severity": "high",
            }
        ]
    )
    det = _make_detection(file_path="bad/mod_user.py", line_start=9999, cwe_id="CWE-284")
    assert match_detection(det, gt) is not None


def test_match_detection_cwe_mismatch_returns_none() -> None:
    gt = _make_gt()  # CWE-89 at line 42
    det = _make_detection(line_start=42, cwe_id="CWE-79")
    assert match_detection(det, gt) is None


def test_match_detection_file_mismatch_returns_none() -> None:
    gt = _make_gt()
    det = _make_detection(file_path="bad/other.py", line_start=42)
    assert match_detection(det, gt) is None


def test_match_detection_normalizes_file_path_via_project_root(tmp_path: Path) -> None:
    """Convention : YAML stocke `bad/mod_user.py` (relatif au projet),
    SAST peut émettre `data/ctf_projects/cloned/vulpy/bad/mod_user.py`
    (relatif au CWD). project_root réconcilie les deux."""
    # On crée une arbo factice pour que Path.resolve() ait quelque chose à résoudre
    project_root = tmp_path / "vulpy"
    (project_root / "bad").mkdir(parents=True)
    (project_root / "bad" / "mod_user.py").write_text("# stub")

    gt = _make_gt()  # gt attend file: bad/mod_user.py
    # Détection avec chemin absolu (style SAST/baseline)
    det = _make_detection(
        file_path=str(project_root / "bad" / "mod_user.py"),
        line_start=42,
        cwe_id="CWE-89",
    )
    # Sans project_root : pas de match (chemins différents)
    assert match_detection(det, gt) is None
    # Avec project_root : match
    assert match_detection(det, gt, project_root=project_root) is not None


def test_predicted_keys_collapse_works_with_project_root(tmp_path: Path) -> None:
    project_root = tmp_path / "proj"
    (project_root / "bad").mkdir(parents=True)
    (project_root / "bad" / "mod_user.py").write_text("# stub")
    gt = _make_gt()
    d1 = _make_detection(file_path=str(project_root / "bad" / "mod_user.py"), line_start=42)
    d2 = _make_detection(file_path="bad/mod_user.py", line_start=42)
    keys = predicted_keys_against_gt([d1, d2], gt, project_root=project_root)
    # Les deux détections collapsent sur la même clé de truth (chemin normalisé)
    assert keys == {("bad/mod_user.py", 42, "CWE-89")}


# ---------------------------------------------------------------------------
# Set helpers
# ---------------------------------------------------------------------------


def test_truth_keys_basic() -> None:
    gt = _make_gt()
    assert truth_keys(gt) == {("bad/mod_user.py", 42, "CWE-89")}


def test_predicted_keys_collapse_multiple_matches() -> None:
    gt = _make_gt()
    d1 = _make_detection(line_start=42)
    d2 = _make_detection(line_start=44)  # drift OK, same truth entry
    keys = predicted_keys_against_gt([d1, d2], gt)
    # Both detections collapse onto the truth key
    assert keys == {("bad/mod_user.py", 42, "CWE-89")}


def test_predicted_keys_unmatched_kept_distinct() -> None:
    gt = _make_gt()  # CWE-89 at line 42
    d_match = _make_detection(line_start=42)
    d_fp = _make_detection(file_path="elsewhere.py", line_start=10, cwe_id="CWE-79")
    keys = predicted_keys_against_gt([d_match, d_fp], gt)
    # One key for the truth match, one distinct key for the FP
    assert ("bad/mod_user.py", 42, "CWE-89") in keys
    assert ("elsewhere.py", 10, "CWE-79") in keys
    assert len(keys) == 2


def test_end_to_end_f1_via_set_helpers() -> None:
    """Pipeline test : prédictions → clés → intersection avec truth → F1."""
    from vulnchain.eval import compare_against_truth

    gt = _make_gt(
        vulnerabilities=[
            {
                "file": "a.py",
                "line": 10,
                "cwe_id": "CWE-89",
                "cwe_name": "X",
                "severity": "high",
            },
            {
                "file": "b.py",
                "line": 20,
                "cwe_id": "CWE-79",
                "cwe_name": "Y",
                "severity": "high",
            },
        ]
    )
    dets = [
        _make_detection(file_path="a.py", line_start=11, cwe_id="CWE-89"),  # TP
        _make_detection(file_path="c.py", line_start=5, cwe_id="CWE-22"),   # FP
        # CWE-79 in b.py missing → FN
    ]
    preds = predicted_keys_against_gt(dets, gt)
    metrics = compare_against_truth(preds, truth_keys(gt))
    assert metrics["tp"] == 1
    assert metrics["fp"] == 1
    assert metrics["fn"] == 1
