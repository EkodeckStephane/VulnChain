"""Tests S14.9 — fallback (file, CWE) du matching pour les gros fichiers."""

from __future__ import annotations

import uuid

from vulnchain.agents.models import Severity
from vulnchain.datasets.schema import (
    DatasetLanguage,
    SourceDataset,
    Tool,
    UniformDetection,
)
from vulnchain.eval import (
    ProjectGroundTruth,
    match_detection,
    predicted_keys_against_gt,
    truth_keys,
)


def _det(*, file_path: str, line_start: int, cwe_id: str) -> UniformDetection:
    return UniformDetection(
        record_id=str(uuid.uuid4()),
        source_dataset=SourceDataset.CTF,
        project_id="pygoat",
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


def _gt_views_py() -> ProjectGroundTruth:
    """Truth typical of pygoat: views.py with vulns on far-apart lines."""
    return ProjectGroundTruth(
        project="pygoat",
        source_url="https://example.org/pygoat",
        commit_sha="0" * 40,
        license_note="MIT",
        description="fixture",
        vulnerabilities=[  # type: ignore[arg-type]
            {
                "file": "introduction/views.py",
                "line": 162,
                "cwe_id": "CWE-89",
                "cwe_name": "SQL Injection",
                "severity": "high",
                "description": "raw SQL",
                "expected_propagation_status": "PROPAGATED",
            },
            {
                "file": "introduction/views.py",
                "line": 430,
                "cwe_id": "CWE-78",
                "cwe_name": "OS Command Injection",
                "severity": "high",
                "description": "os.system",
                "expected_propagation_status": "PROPAGATED",
            },
        ],
    )


def _gt_small_file() -> ProjectGroundTruth:
    return ProjectGroundTruth(
        project="x",
        source_url="https://example.org/x",
        commit_sha="0" * 40,
        license_note="MIT",
        description="fixture",
        vulnerabilities=[  # type: ignore[arg-type]
            {
                "file": "small.py",
                "line": 50,
                "cwe_id": "CWE-89",
                "cwe_name": "SQL Injection",
                "severity": "high",
                "description": "raw SQL",
                "expected_propagation_status": "PROPAGATED",
            }
        ],
    )


# --------- match_detection ---------


def test_fallback_kicks_in_when_line_is_1_in_big_file() -> None:
    """S14.9 — Une prédiction line=1 dans un fichier > 200 lignes matche par (file, CWE)."""
    gt = _gt_views_py()
    det = _det(file_path="introduction/views.py", line_start=1, cwe_id="CWE-89")
    code_lines = {"introduction/views.py": 1238}

    m = match_detection(det, gt, code_lines_by_file=code_lines)
    assert m is not None
    assert m.file == "introduction/views.py"
    assert m.line == 162
    assert m.cwe_id == "CWE-89"


def test_fallback_inactive_for_small_file() -> None:
    """S14.9 — Petit fichier (<200 lignes) : pas de fallback, FP comme avant."""
    gt = _gt_small_file()
    det = _det(file_path="small.py", line_start=1, cwe_id="CWE-89")
    code_lines = {"small.py": 80}

    m = match_detection(det, gt, code_lines_by_file=code_lines)
    assert m is None


def test_fallback_inactive_without_code_lines_mapping() -> None:
    """S14.9 — Sans le mapping, comportement strict (rétrocompatibilité)."""
    gt = _gt_views_py()
    det = _det(file_path="introduction/views.py", line_start=1, cwe_id="CWE-89")

    m = match_detection(det, gt)  # pas de code_lines_by_file
    assert m is None


def test_strict_match_takes_priority_over_fallback() -> None:
    """S14.9 — Quand la ligne est correcte, le match strict l'emporte."""
    gt = _gt_views_py()
    det = _det(file_path="introduction/views.py", line_start=160, cwe_id="CWE-89")
    code_lines = {"introduction/views.py": 1238}

    m = match_detection(det, gt, code_lines_by_file=code_lines)
    assert m is not None
    assert m.line == 162  # match strict via tolerate_line_drift, pas fallback


def test_fallback_requires_correct_cwe() -> None:
    """S14.9 — Le fallback exige toujours le bon CWE."""
    gt = _gt_views_py()
    det = _det(file_path="introduction/views.py", line_start=1, cwe_id="CWE-22")
    code_lines = {"introduction/views.py": 1238}

    m = match_detection(det, gt, code_lines_by_file=code_lines)
    assert m is None  # CWE-22 absent du truth pour views.py


# --------- predicted_keys_against_gt ---------


def test_predicted_keys_consume_fallback() -> None:
    """S14.9 — TP comptabilisé via fallback dans predicted_keys_against_gt."""
    gt = _gt_views_py()
    dets = [
        _det(file_path="introduction/views.py", line_start=1, cwe_id="CWE-89"),
        _det(file_path="introduction/views.py", line_start=1, cwe_id="CWE-78"),
    ]
    code_lines = {"introduction/views.py": 1238}

    keys = predicted_keys_against_gt(dets, gt, code_lines_by_file=code_lines)
    truth = set(truth_keys(gt))
    tp = keys & truth
    # Les deux détections doivent matcher par fallback (les deux CWEs sont dans la truth).
    assert len(tp) == 2
    assert ("introduction/views.py", 162, "CWE-89") in tp
    assert ("introduction/views.py", 430, "CWE-78") in tp
