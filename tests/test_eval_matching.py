"""Tests for vulnchain.eval.matching (Story S10.3)."""

from __future__ import annotations

import uuid

from vulnchain.agents.models import Severity
from vulnchain.datasets.schema import (
    DatasetLanguage,
    SourceDataset,
    Tool,
    UniformDetection,
)
from vulnchain.eval import compare_against_truth, detection_keys

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_detection(
    *,
    file_path: str = "src/api.py",
    line_start: int = 10,
    line_end: int | None = None,
    cwe_id: str = "CWE-89",
    tool: Tool = Tool.LLM_ISOLATED,
) -> UniformDetection:
    return UniformDetection(
        record_id=str(uuid.uuid4()),
        source_dataset=SourceDataset.CTF,
        project_id="proj",
        file_path=file_path,
        line_start=line_start,
        line_end=line_end if line_end is not None else line_start,
        cwe_id=cwe_id,
        cwe_name="SQL Injection",
        severity=Severity.HIGH,
        language=DatasetLanguage.PYTHON,
        notes="",
        tool=tool,
        confidence=0.8,
    )


# ---------------------------------------------------------------------------
# detection_keys
# ---------------------------------------------------------------------------


def test_detection_keys_extracts_triple() -> None:
    d = _make_detection(file_path="src/db.py", line_start=42, cwe_id="CWE-22")
    keys = detection_keys([d])
    assert keys == {("src/db.py", 42, "CWE-22")}


def test_detection_keys_dedup_set() -> None:
    d1 = _make_detection()
    d2 = _make_detection()
    keys = detection_keys([d1, d2])
    assert len(keys) == 1


def test_detection_keys_empty_input() -> None:
    assert detection_keys([]) == set()


def test_detection_keys_filter_by_tool() -> None:
    d_bandit = _make_detection(tool=Tool.BANDIT, line_start=10)
    d_semgrep = _make_detection(tool=Tool.SEMGREP, line_start=20)
    d_eslint = _make_detection(tool=Tool.ESLINT_SECURITY, line_start=30)
    keys = detection_keys(
        [d_bandit, d_semgrep, d_eslint], by_tool=Tool.SEMGREP
    )
    assert keys == {("src/api.py", 20, "CWE-89")}


def test_detection_keys_filter_by_tool_none_keeps_all() -> None:
    d_bandit = _make_detection(tool=Tool.BANDIT, line_start=10)
    d_semgrep = _make_detection(tool=Tool.SEMGREP, line_start=20)
    keys = detection_keys([d_bandit, d_semgrep], by_tool=None)
    assert len(keys) == 2


def test_detection_keys_filter_by_vulnchain_tool() -> None:
    d1 = _make_detection(tool=Tool.VULNCHAIN, line_start=10)
    d2 = _make_detection(tool=Tool.LLM_ISOLATED, line_start=20)
    keys = detection_keys([d1, d2], by_tool=Tool.VULNCHAIN)
    assert keys == {("src/api.py", 10, "CWE-89")}


def test_detection_keys_uses_line_start_not_line_end() -> None:
    d = _make_detection(line_start=10, line_end=15)
    keys = detection_keys([d])
    assert keys == {("src/api.py", 10, "CWE-89")}


# ---------------------------------------------------------------------------
# compare_against_truth
# ---------------------------------------------------------------------------


def test_compare_perfect_match() -> None:
    keys = {("a.py", 1, "CWE-89"), ("b.py", 2, "CWE-22")}
    res = compare_against_truth(keys, keys)
    assert res["precision"] == 1.0
    assert res["recall"] == 1.0
    assert res["f1"] == 1.0
    assert res["tp"] == 2
    assert res["fp"] == 0
    assert res["fn"] == 0


def test_compare_zero_match() -> None:
    pred = {("a.py", 1, "CWE-89")}
    truth = {("b.py", 2, "CWE-22")}
    res = compare_against_truth(pred, truth)
    assert res["precision"] == 0.0
    assert res["recall"] == 0.0
    assert res["f1"] == 0.0
    assert res["tp"] == 0
    assert res["fp"] == 1
    assert res["fn"] == 1


def test_compare_partial_match() -> None:
    pred = {("a.py", 1, "CWE-89"), ("b.py", 2, "CWE-22")}
    truth = {("a.py", 1, "CWE-89"), ("c.py", 3, "CWE-78")}
    res = compare_against_truth(pred, truth)
    assert res["tp"] == 1
    assert res["fp"] == 1
    assert res["fn"] == 1
    assert res["precision"] == 0.5
    assert res["recall"] == 0.5
    assert res["f1"] == 0.5


def test_compare_empty_truth() -> None:
    pred = {("a.py", 1, "CWE-89")}
    res = compare_against_truth(pred, set())
    assert res["recall"] == 0.0
    assert res["precision"] == 0.0
    assert res["f1"] == 0.0
    assert res["n_truth"] == 0
    assert res["n_predicted"] == 1


def test_compare_empty_predicted() -> None:
    truth = {("a.py", 1, "CWE-89")}
    res = compare_against_truth(set(), truth)
    assert res["precision"] == 0.0
    assert res["recall"] == 0.0
    assert res["f1"] == 0.0
    assert res["n_predicted"] == 0
    assert res["n_truth"] == 1


def test_compare_includes_n_predicted_n_truth() -> None:
    pred = {("a", 1, "x"), ("b", 2, "y"), ("c", 3, "z")}
    truth = {("a", 1, "x")}
    res = compare_against_truth(pred, truth)
    assert res["n_predicted"] == 3
    assert res["n_truth"] == 1


def test_compare_orderless() -> None:
    pred_a = [("a", 1, "x"), ("b", 2, "y")]
    pred_b = [("b", 2, "y"), ("a", 1, "x")]
    truth = {("a", 1, "x")}
    assert compare_against_truth(pred_a, truth) == compare_against_truth(
        pred_b, truth
    )


def test_compare_returns_floats_and_ints() -> None:
    pred = {("a", 1, "x"), ("b", 2, "y")}
    truth = {("a", 1, "x")}
    res = compare_against_truth(pred, truth)
    assert isinstance(res["precision"], float)
    assert isinstance(res["recall"], float)
    assert isinstance(res["f1"], float)
    assert isinstance(res["tp"], int)
    assert isinstance(res["fp"], int)
    assert isinstance(res["fn"], int)
    assert isinstance(res["n_predicted"], int)
    assert isinstance(res["n_truth"], int)


def test_compare_dedup_via_set() -> None:
    """Duplicates in the input must be collapsed (set semantics)."""
    pred = [("a", 1, "x"), ("a", 1, "x"), ("a", 1, "x")]
    truth = {("a", 1, "x")}
    res = compare_against_truth(pred, truth)
    assert res["tp"] == 1
    assert res["fp"] == 0
    assert res["n_predicted"] == 1
