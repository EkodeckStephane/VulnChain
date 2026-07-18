"""Tests for vulnchain.baselines.sast.bandit (Story S8.1)."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from vulnchain.baselines.sast import parse_bandit_output, run_bandit
from vulnchain.baselines.sast.bandit import (
    _confidence_from_bandit,
    _normalize_cwe_id,
    _severity_from_bandit,
)
from vulnchain.datasets import (
    DatasetLanguage,
    Severity,
    SourceDataset,
    Tool,
    UniformDetection,
)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


SAMPLE_PATH = Path(__file__).parent / "fixtures" / "sast" / "bandit_sample.json"
PY_SIMPLE = Path(__file__).parent / "fixtures" / "py_simple"


def _load_sample() -> dict[str, Any]:
    return json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))


def _issue(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "filename": "src/foo.py",
        "issue_confidence": "MEDIUM",
        "issue_cwe": {"id": 89, "link": "..."},
        "issue_severity": "MEDIUM",
        "issue_text": "...",
        "line_number": 10,
        "line_range": [10],
        "test_id": "B608",
        "test_name": "hardcoded_sql_expressions",
        "code": "query",
    }
    base.update(overrides)
    return base


def _payload(*issues: dict[str, Any]) -> dict[str, Any]:
    return {"results": list(issues)}


# ---------------------------------------------------------------------------
# Parser pur — sample fixture
# ---------------------------------------------------------------------------


def test_parse_bandit_output_returns_uniform_detections() -> None:
    detections = parse_bandit_output(
        _load_sample(), project_id="vulnchain/py_simple"
    )
    assert len(detections) == 4
    assert all(isinstance(d, UniformDetection) for d in detections)
    # Bandit emission order preserved
    assert detections[0].cwe_id == "CWE-89"
    assert detections[1].cwe_id == "CWE-78"
    assert detections[2].cwe_id == "CWE-22"
    assert detections[3].cwe_id == "CWE-NONE"  # the assert_used issue has no CWE
    # Distinct files extracted from filename field
    assert {d.file_path for d in detections} == {"src/auth.py", "src/utils.py"}


# ---------------------------------------------------------------------------
# Parser pur — synthetic issues
# ---------------------------------------------------------------------------


def test_parser_extracts_cwe_id_from_object() -> None:
    detections = parse_bandit_output(
        _payload(_issue(issue_cwe={"id": 89})), project_id="p"
    )
    assert detections[0].cwe_id == "CWE-89"


def test_parser_handles_missing_cwe() -> None:
    detections = parse_bandit_output(
        _payload(_issue(issue_cwe=None)), project_id="p"
    )
    assert detections[0].cwe_id == "CWE-NONE"


def test_parser_uses_line_range_for_line_end() -> None:
    detections = parse_bandit_output(
        _payload(_issue(line_number=10, line_range=[10, 12])), project_id="p"
    )
    assert detections[0].line_start == 10
    assert detections[0].line_end == 12


def test_parser_falls_back_to_line_number_when_no_range() -> None:
    detections = parse_bandit_output(
        _payload(_issue(line_number=5, line_range=None)), project_id="p"
    )
    assert detections[0].line_start == 5
    assert detections[0].line_end == 5


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("HIGH", Severity.HIGH),
        ("MEDIUM", Severity.MEDIUM),
        ("LOW", Severity.LOW),
        ("high", Severity.HIGH),
        ("unknown", Severity.MEDIUM),
        (None, Severity.MEDIUM),
    ],
)
def test_parser_maps_severity_correctly(raw: str | None, expected: Severity) -> None:
    assert _severity_from_bandit(raw) is expected


@pytest.mark.parametrize(
    "raw,expected",
    [("HIGH", 0.9), ("MEDIUM", 0.6), ("LOW", 0.3), ("unknown", 0.5), (None, 0.5)],
)
def test_parser_maps_confidence_correctly(raw: str | None, expected: float) -> None:
    assert _confidence_from_bandit(raw) == expected


def test_parser_truncates_code_to_200_chars() -> None:
    long_code = "x" * 500
    detections = parse_bandit_output(
        _payload(_issue(code=long_code)), project_id="p"
    )
    assert len(detections[0].notes) == 200
    assert detections[0].notes == "x" * 200


def test_parser_sets_tool_to_bandit() -> None:
    detections = parse_bandit_output(_load_sample(), project_id="p")
    assert all(d.tool is Tool.BANDIT for d in detections)


def test_parser_sets_language_to_python() -> None:
    detections = parse_bandit_output(_load_sample(), project_id="p")
    assert all(d.language is DatasetLanguage.PYTHON for d in detections)


def test_parser_handles_empty_results() -> None:
    assert parse_bandit_output({"results": []}, project_id="p") == []
    assert parse_bandit_output({}, project_id="p") == []


def test_parser_uses_source_dataset_parameter() -> None:
    detections = parse_bandit_output(
        _payload(_issue()),
        project_id="pyload/pyload",
        source_dataset=SourceDataset.CVE,
    )
    assert detections[0].source_dataset is SourceDataset.CVE


def test_parser_rejects_invalid_line_number() -> None:
    """An issue with line_number=0 is malformed; raise rather than coerce."""
    with pytest.raises(ValueError, match="line_number"):
        parse_bandit_output(
            _payload(_issue(line_number=0)), project_id="p"
        )


# ---------------------------------------------------------------------------
# CWE id normalisation helper
# ---------------------------------------------------------------------------


def test_normalize_cwe_id_handles_dict_int_and_none() -> None:
    assert _normalize_cwe_id({"id": 89}) == "CWE-89"
    assert _normalize_cwe_id(89) == "CWE-89"
    assert _normalize_cwe_id({"id": "89"}) == "CWE-89"
    assert _normalize_cwe_id(None) == "CWE-NONE"
    assert _normalize_cwe_id({}) == "CWE-NONE"


# ---------------------------------------------------------------------------
# Wrapper subprocess (mocked)
# ---------------------------------------------------------------------------


def _completed(returncode: int, stdout: str, stderr: str = "") -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(
        args=["bandit"], returncode=returncode, stdout=stdout, stderr=stderr
    )


def test_run_bandit_invokes_subprocess_correctly(tmp_path: Path) -> None:
    sample_json = SAMPLE_PATH.read_text(encoding="utf-8")
    with patch("subprocess.run") as mock_run:
        mock_run.return_value = _completed(1, sample_json)
        detections = run_bandit(tmp_path, project_id="proj")
    args = mock_run.call_args.args[0]
    assert args[0] == "bandit"
    assert args[1:3] == ["-r", str(tmp_path)]
    assert "-f" in args and "json" in args
    assert "--quiet" in args
    assert len(detections) == 4


def test_run_bandit_accepts_exit_code_1_as_success(tmp_path: Path) -> None:
    """Bandit returns 1 when issues are found — must be treated as success."""
    payload = json.dumps({"results": []})
    with patch("subprocess.run", return_value=_completed(1, payload)):
        result = run_bandit(tmp_path, project_id="proj")
    assert result == []


def test_run_bandit_raises_on_unexpected_exit_code(tmp_path: Path) -> None:
    with patch(
        "subprocess.run", return_value=_completed(2, "", "boom")
    ), pytest.raises(RuntimeError, match="exited with code 2"):
        run_bandit(tmp_path, project_id="proj")


def test_run_bandit_raises_on_invalid_json_output(tmp_path: Path) -> None:
    with patch(
        "subprocess.run", return_value=_completed(0, "not json {")
    ), pytest.raises(RuntimeError, match="not valid JSON"):
        run_bandit(tmp_path, project_id="proj")


def test_run_bandit_raises_on_empty_stdout(tmp_path: Path) -> None:
    with patch(
        "subprocess.run", return_value=_completed(0, "")
    ), pytest.raises(RuntimeError, match="empty stdout"):
        run_bandit(tmp_path, project_id="proj")


# ---------------------------------------------------------------------------
# Test d'intégration optionnel (skipé si bandit absent du PATH)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    shutil.which("bandit") is None, reason="bandit not installed in PATH"
)
def test_run_bandit_on_real_fixture() -> None:
    detections = run_bandit(PY_SIMPLE, project_id="vulnchain/py_simple")
    # py_simple is benign — expect 0 issues. Just assert the call returns
    # a list and every entry validates against UniformDetection.
    assert isinstance(detections, list)
    for d in detections:
        assert isinstance(d, UniformDetection)
        assert d.tool is Tool.BANDIT
