"""Tests for vulnchain.baselines.sast.semgrep (Story S8.2)."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from vulnchain.baselines.sast import parse_semgrep_output, run_semgrep
from vulnchain.baselines.sast.semgrep import (
    _confidence_from_semgrep,
    _extract_cwe,
    _language_from_path,
    _severity_from_semgrep,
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


SAMPLE_PATH = Path(__file__).parent / "fixtures" / "sast" / "semgrep_sample.json"
PY_SIMPLE = Path(__file__).parent / "fixtures" / "py_simple"


def _load_sample() -> dict[str, Any]:
    return json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))


def _finding(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "check_id": "python.lang.security.audit.example",
        "path": "src/foo.py",
        "start": {"line": 10, "col": 1, "offset": 0},
        "end": {"line": 10, "col": 20, "offset": 19},
        "extra": {
            "message": "Example finding.",
            "severity": "WARNING",
            "metadata": {
                "cwe": "CWE-89: SQL Injection",
                "category": "security",
                "confidence": "MEDIUM",
            },
            "lines": "example_code()",
        },
    }
    base.update(overrides)
    return base


def _payload(*findings: dict[str, Any]) -> dict[str, Any]:
    return {"results": list(findings)}


# ---------------------------------------------------------------------------
# Parser pur — sample fixture
# ---------------------------------------------------------------------------


def test_parse_semgrep_output_returns_uniform_detections() -> None:
    detections = parse_semgrep_output(
        _load_sample(), project_id="vulnchain/sample"
    )
    assert len(detections) == 5
    assert all(isinstance(d, UniformDetection) for d in detections)
    # Order preserved from Semgrep emission.
    assert detections[0].cwe_id == "CWE-89"
    assert detections[1].cwe_id == "CWE-78"
    assert detections[2].cwe_id == "CWE-79"  # first of [CWE-79, CWE-352]
    assert detections[3].cwe_id == "CWE-22"  # lowercase prefix accepted
    assert detections[4].cwe_id == "CWE-NONE"  # best-practice rule, no CWE
    # Languages detected per file.
    by_path = {d.file_path: d.language for d in detections}
    assert by_path["src/auth.py"] is DatasetLanguage.PYTHON
    assert by_path["webapp/static/index.js"] is DatasetLanguage.JAVASCRIPT
    assert by_path["webapp/src/handler.ts"] is DatasetLanguage.TYPESCRIPT


def test_parser_extracts_first_cwe_when_list() -> None:
    detections = parse_semgrep_output(_load_sample(), project_id="p")
    # The XSS finding lists [CWE-79, CWE-352] — we keep the first.
    xss = detections[2]
    assert xss.cwe_id == "CWE-79"


# ---------------------------------------------------------------------------
# Parser pur — synthetic findings
# ---------------------------------------------------------------------------


def test_parser_extracts_cwe_from_string() -> None:
    f = _finding()
    f["extra"]["metadata"]["cwe"] = "CWE-89: SQL Injection"
    assert parse_semgrep_output(_payload(f), project_id="p")[0].cwe_id == "CWE-89"


def test_parser_handles_missing_cwe() -> None:
    f = _finding()
    f["extra"]["metadata"] = {}
    assert parse_semgrep_output(_payload(f), project_id="p")[0].cwe_id == "CWE-NONE"


def test_parser_handles_lowercase_cwe() -> None:
    f = _finding()
    f["extra"]["metadata"]["cwe"] = "cwe-78: OS Command Injection"
    assert parse_semgrep_output(_payload(f), project_id="p")[0].cwe_id == "CWE-78"


def test_parser_uses_end_line_when_present() -> None:
    f = _finding(start={"line": 10, "col": 1}, end={"line": 15, "col": 1})
    det = parse_semgrep_output(_payload(f), project_id="p")[0]
    assert det.line_start == 10
    assert det.line_end == 15


def test_parser_falls_back_when_end_line_missing() -> None:
    f = _finding(start={"line": 10, "col": 1}, end={})
    det = parse_semgrep_output(_payload(f), project_id="p")[0]
    assert det.line_start == 10
    assert det.line_end == 10


def test_parser_clamps_when_end_line_below_start() -> None:
    f = _finding(start={"line": 10, "col": 1}, end={"line": 5, "col": 1})
    det = parse_semgrep_output(_payload(f), project_id="p")[0]
    assert det.line_start == 10
    assert det.line_end == 10  # clamped to line_start


def test_parser_rejects_invalid_start_line() -> None:
    f = _finding(start={"line": 0, "col": 1})
    with pytest.raises(ValueError, match="start.line"):
        parse_semgrep_output(_payload(f), project_id="p")


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("ERROR", Severity.HIGH),
        ("WARNING", Severity.MEDIUM),
        ("INFO", Severity.LOW),
        ("error", Severity.HIGH),
        ("UNKNOWN", Severity.MEDIUM),
        (None, Severity.MEDIUM),
    ],
)
def test_parser_maps_severity_correctly(
    raw: str | None, expected: Severity
) -> None:
    assert _severity_from_semgrep(raw) is expected


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("HIGH", 0.9),
        ("MEDIUM", 0.6),
        ("LOW", 0.3),
        ("unknown", 0.5),
        (None, 0.5),
    ],
)
def test_parser_maps_confidence_correctly(
    raw: str | None, expected: float
) -> None:
    assert _confidence_from_semgrep(raw) == expected


@pytest.mark.parametrize(
    "path,expected",
    [
        ("a/b/c.py", DatasetLanguage.PYTHON),
        ("a/b/c.pyi", DatasetLanguage.PYTHON),
        ("foo.js", DatasetLanguage.JAVASCRIPT),
        ("foo.jsx", DatasetLanguage.JAVASCRIPT),
        ("foo.mjs", DatasetLanguage.JAVASCRIPT),
        ("foo.cjs", DatasetLanguage.JAVASCRIPT),
        ("foo.ts", DatasetLanguage.TYPESCRIPT),
        ("foo.tsx", DatasetLanguage.TYPESCRIPT),
        ("foo.go", DatasetLanguage.OTHER),
        ("foo", DatasetLanguage.OTHER),
        ("", DatasetLanguage.OTHER),
    ],
)
def test_parser_detects_language_from_extension(
    path: str, expected: DatasetLanguage
) -> None:
    assert _language_from_path(path) is expected


def test_parser_truncates_notes_to_200_chars() -> None:
    f = _finding()
    f["extra"]["lines"] = "x" * 500
    det = parse_semgrep_output(_payload(f), project_id="p")[0]
    assert len(det.notes) == 200
    assert det.notes == "x" * 200


def test_parser_falls_back_to_message_when_no_lines() -> None:
    f = _finding()
    f["extra"].pop("lines", None)
    f["extra"]["message"] = "fallback message body"
    det = parse_semgrep_output(_payload(f), project_id="p")[0]
    assert det.notes == "fallback message body"


def test_parser_sets_tool_to_semgrep() -> None:
    detections = parse_semgrep_output(_load_sample(), project_id="p")
    assert all(d.tool is Tool.SEMGREP for d in detections)


def test_parser_handles_empty_results() -> None:
    assert parse_semgrep_output({"results": []}, project_id="p") == []
    assert parse_semgrep_output({}, project_id="p") == []


def test_parser_uses_source_dataset_parameter() -> None:
    detections = parse_semgrep_output(
        _payload(_finding()),
        project_id="pyload/pyload",
        source_dataset=SourceDataset.CVE,
    )
    assert detections[0].source_dataset is SourceDataset.CVE


# ---------------------------------------------------------------------------
# CWE extraction helper
# ---------------------------------------------------------------------------


def test_extract_cwe_handles_list_str_and_none() -> None:
    assert _extract_cwe("CWE-89: SQL Injection") == "CWE-89"
    assert _extract_cwe(["CWE-79: XSS", "CWE-352: CSRF"]) == "CWE-79"
    assert _extract_cwe(None) == "CWE-NONE"
    assert _extract_cwe([]) == "CWE-NONE"
    assert _extract_cwe("no cwe here") == "CWE-NONE"
    assert _extract_cwe("cwe-78") == "CWE-78"  # case insensitive


# ---------------------------------------------------------------------------
# Wrapper subprocess (mocked)
# ---------------------------------------------------------------------------


def _completed(
    returncode: int, stdout: str, stderr: str = ""
) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(
        args=["semgrep"], returncode=returncode, stdout=stdout, stderr=stderr
    )


def test_run_semgrep_invokes_subprocess_correctly(tmp_path: Path) -> None:
    sample_json = SAMPLE_PATH.read_text(encoding="utf-8")
    with patch("subprocess.run") as mock_run:
        mock_run.return_value = _completed(1, sample_json)
        detections = run_semgrep(tmp_path, project_id="proj")
    args = mock_run.call_args.args[0]
    assert args[0] == "semgrep"
    assert args[1] == "scan"
    assert "--config" in args and "auto" in args
    assert "--json" in args
    assert "--quiet" in args
    assert str(tmp_path) in args
    assert len(detections) == 5


def test_run_semgrep_accepts_exit_code_1_as_success(tmp_path: Path) -> None:
    """Semgrep returns 1 when findings are present — must be treated as success."""
    payload = json.dumps({"results": []})
    with patch("subprocess.run", return_value=_completed(1, payload)):
        result = run_semgrep(tmp_path, project_id="proj")
    assert result == []


def test_run_semgrep_raises_on_unexpected_exit_code(tmp_path: Path) -> None:
    with patch(
        "subprocess.run", return_value=_completed(2, "", "internal error")
    ), pytest.raises(RuntimeError, match="exited with code 2"):
        run_semgrep(tmp_path, project_id="proj")


def test_run_semgrep_raises_on_invalid_json_output(tmp_path: Path) -> None:
    with patch(
        "subprocess.run", return_value=_completed(0, "not json {")
    ), pytest.raises(RuntimeError, match="not valid JSON"):
        run_semgrep(tmp_path, project_id="proj")


def test_run_semgrep_raises_on_empty_stdout(tmp_path: Path) -> None:
    with patch(
        "subprocess.run", return_value=_completed(0, "")
    ), pytest.raises(RuntimeError, match="empty stdout"):
        run_semgrep(tmp_path, project_id="proj")


def test_run_semgrep_passes_custom_config(tmp_path: Path) -> None:
    payload = json.dumps({"results": []})
    with patch("subprocess.run") as mock_run:
        mock_run.return_value = _completed(0, payload)
        run_semgrep(tmp_path, project_id="proj", config="p/security-audit")
    args = mock_run.call_args.args[0]
    assert "p/security-audit" in args
    assert "auto" not in args


# ---------------------------------------------------------------------------
# Test d'intégration optionnel (skipé si semgrep absent du PATH)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    shutil.which("semgrep") is None, reason="semgrep not installed in PATH"
)
def test_run_semgrep_on_real_fixture() -> None:
    detections = run_semgrep(PY_SIMPLE, project_id="vulnchain/py_simple")
    assert isinstance(detections, list)
    for d in detections:
        assert isinstance(d, UniformDetection)
        assert d.tool is Tool.SEMGREP
