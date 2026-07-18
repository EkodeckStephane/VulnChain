"""Tests for vulnchain.baselines.sast.eslint (Story S8.3)."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from vulnchain.baselines.sast import parse_eslint_output, run_eslint
from vulnchain.baselines.sast.eslint import (
    _cwe_from_rule,
    _language_from_path,
    _relativize,
    _severity_from_eslint,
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


SAMPLE_PATH = Path(__file__).parent / "fixtures" / "sast" / "eslint_sample.json"
PY_SIMPLE = Path(__file__).parent / "fixtures" / "py_simple"


def _load_sample() -> list[dict[str, Any]]:
    return json.loads(SAMPLE_PATH.read_text(encoding="utf-8"))


def _message(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "ruleId": "security/detect-eval-with-expression",
        "severity": 2,
        "message": "eval with non-literal argument.",
        "line": 10,
        "column": 5,
        "endLine": 10,
        "endColumn": 30,
        "nodeType": "CallExpression",
    }
    base.update(overrides)
    return base


def _file_entry(
    *messages: dict[str, Any], file_path: str = "/repo/foo.js"
) -> dict[str, Any]:
    return {
        "filePath": file_path,
        "messages": list(messages),
        "errorCount": 0,
        "warningCount": 0,
        "fixableErrorCount": 0,
        "fixableWarningCount": 0,
    }


def _payload(*entries: dict[str, Any]) -> list[dict[str, Any]]:
    return list(entries)


# ---------------------------------------------------------------------------
# Parser pur — sample fixture
# ---------------------------------------------------------------------------


def test_parse_eslint_output_returns_uniform_detections() -> None:
    detections = parse_eslint_output(
        _load_sample(), project_id="vulnchain/sample", root="/repo"
    )
    assert len(detections) == 4
    assert all(isinstance(d, UniformDetection) for d in detections)
    # Order preserved: handler.js (2 msgs) → api.ts (2 msgs).
    assert detections[0].cwe_id == "CWE-22"  # detect-non-literal-fs-filename
    assert detections[1].cwe_id == "CWE-95"  # detect-eval-with-expression
    assert detections[2].cwe_id == "CWE-78"  # detect-child-process
    assert detections[3].cwe_id == "CWE-NONE"  # no-unused-vars (non-security)


def test_parser_skips_files_with_no_messages() -> None:
    detections = parse_eslint_output(_load_sample(), project_id="p", root="/repo")
    # clean.js is the third entry, has 0 messages — must produce no detection.
    assert all(d.file_path != "webapp/src/clean.js" for d in detections)


def test_parser_relativizes_paths_when_root_given() -> None:
    detections = parse_eslint_output(_load_sample(), project_id="p", root="/repo")
    paths = {d.file_path for d in detections}
    assert paths == {"webapp/src/handler.js", "webapp/src/api.ts"}
    assert all(not p.startswith("/repo") for p in paths)


def test_parser_keeps_absolute_paths_when_root_is_none() -> None:
    detections = parse_eslint_output(_load_sample(), project_id="p", root=None)
    paths = {d.file_path for d in detections}
    assert all(p.startswith("/repo/") for p in paths)


# ---------------------------------------------------------------------------
# Parser pur — synthetic messages
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "rule_id,expected",
    [
        ("security/detect-eval-with-expression", "CWE-95"),
        ("security/detect-non-literal-fs-filename", "CWE-22"),
        ("security/detect-child-process", "CWE-78"),
        ("security/detect-unsafe-regex", "CWE-1333"),
        ("security/detect-pseudoRandomBytes", "CWE-330"),
        ("security/detect-disable-mustache-escape", "CWE-79"),
        ("no-unused-vars", "CWE-NONE"),
        ("unknown/rule", "CWE-NONE"),
        (None, "CWE-NONE"),
        ("", "CWE-NONE"),
    ],
)
def test_parser_maps_rule_to_cwe(rule_id: str | None, expected: str) -> None:
    assert _cwe_from_rule(rule_id) == expected


@pytest.mark.parametrize(
    "raw,expected",
    [
        (2, Severity.HIGH),
        (1, Severity.MEDIUM),
        (0, Severity.MEDIUM),  # 'off' shouldn't appear, defensive default
        (None, Severity.MEDIUM),
        (99, Severity.MEDIUM),
    ],
)
def test_parser_maps_severity_correctly(
    raw: int | None, expected: Severity
) -> None:
    assert _severity_from_eslint(raw) is expected


def test_parser_uses_end_line_when_present() -> None:
    msg = _message(line=10, endLine=15)
    detections = parse_eslint_output(
        _payload(_file_entry(msg)), project_id="p", root=None
    )
    assert detections[0].line_start == 10
    assert detections[0].line_end == 15


def test_parser_falls_back_when_end_line_missing() -> None:
    msg = _message(line=10, endLine=None)
    detections = parse_eslint_output(
        _payload(_file_entry(msg)), project_id="p", root=None
    )
    assert detections[0].line_start == 10
    assert detections[0].line_end == 10


def test_parser_clamps_when_end_line_below_start() -> None:
    msg = _message(line=10, endLine=5)
    detections = parse_eslint_output(
        _payload(_file_entry(msg)), project_id="p", root=None
    )
    assert detections[0].line_start == 10
    assert detections[0].line_end == 10


def test_parser_rejects_invalid_line() -> None:
    msg = _message(line=0)
    with pytest.raises(ValueError, match="line"):
        parse_eslint_output(
            _payload(_file_entry(msg)), project_id="p", root=None
        )


@pytest.mark.parametrize(
    "path,expected",
    [
        ("foo.js", DatasetLanguage.JAVASCRIPT),
        ("foo.jsx", DatasetLanguage.JAVASCRIPT),
        ("foo.mjs", DatasetLanguage.JAVASCRIPT),
        ("foo.cjs", DatasetLanguage.JAVASCRIPT),
        ("foo.ts", DatasetLanguage.TYPESCRIPT),
        ("foo.tsx", DatasetLanguage.TYPESCRIPT),
        ("foo.py", DatasetLanguage.OTHER),
        ("foo", DatasetLanguage.OTHER),
        ("", DatasetLanguage.OTHER),
    ],
)
def test_parser_detects_language_from_extension(
    path: str, expected: DatasetLanguage
) -> None:
    assert _language_from_path(path) is expected


def test_parser_truncates_notes_to_200_chars() -> None:
    msg = _message(message="x" * 500)
    detections = parse_eslint_output(
        _payload(_file_entry(msg)), project_id="p", root=None
    )
    assert len(detections[0].notes) == 200


def test_parser_includes_rule_id_in_notes() -> None:
    msg = _message(
        ruleId="security/detect-eval-with-expression",
        message="Found eval with non-literal arg.",
    )
    detections = parse_eslint_output(
        _payload(_file_entry(msg)), project_id="p", root=None
    )
    assert detections[0].notes.startswith(
        "[security/detect-eval-with-expression]"
    )


def test_parser_handles_no_rule_id() -> None:
    """Some ESLint messages (parsing errors) carry no ruleId."""
    msg = _message(ruleId=None, message="Parsing error: unexpected token.")
    detections = parse_eslint_output(
        _payload(_file_entry(msg)), project_id="p", root=None
    )
    assert detections[0].cwe_id == "CWE-NONE"
    assert "Parsing error" in detections[0].notes
    assert not detections[0].notes.startswith("[")


def test_parser_sets_tool_to_eslint_security() -> None:
    detections = parse_eslint_output(_load_sample(), project_id="p", root="/repo")
    assert all(d.tool is Tool.ESLINT_SECURITY for d in detections)


def test_parser_sets_default_confidence() -> None:
    detections = parse_eslint_output(_load_sample(), project_id="p", root="/repo")
    assert all(d.confidence == 0.5 for d in detections)


def test_parser_handles_empty_payload() -> None:
    assert parse_eslint_output([], project_id="p") == []


def test_parser_uses_source_dataset_parameter() -> None:
    msg = _message()
    detections = parse_eslint_output(
        _payload(_file_entry(msg)),
        project_id="pyload/pyload",
        source_dataset=SourceDataset.CVE,
        root=None,
    )
    assert detections[0].source_dataset is SourceDataset.CVE


# ---------------------------------------------------------------------------
# Helper _relativize
# ---------------------------------------------------------------------------


def test_relativize_strips_root_prefix() -> None:
    assert _relativize("/repo/foo.js", "/repo") == "foo.js"
    assert _relativize("/repo/sub/bar.ts", "/repo") == "sub/bar.ts"


def test_relativize_handles_trailing_slash() -> None:
    assert _relativize("/repo/foo.js", "/repo/") == "foo.js"


def test_relativize_returns_unchanged_when_no_root() -> None:
    assert _relativize("/abs/foo.js", None) == "/abs/foo.js"


def test_relativize_returns_unchanged_when_root_mismatches() -> None:
    assert _relativize("/other/foo.js", "/repo") == "/other/foo.js"


# ---------------------------------------------------------------------------
# Wrapper subprocess (mocked)
# ---------------------------------------------------------------------------


def _completed(
    returncode: int, stdout: str, stderr: str = ""
) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(
        args=["eslint"], returncode=returncode, stdout=stdout, stderr=stderr
    )


def test_run_eslint_invokes_subprocess_correctly(tmp_path: Path) -> None:
    payload = json.dumps([])
    with patch("subprocess.run") as mock_run:
        mock_run.return_value = _completed(0, payload)
        run_eslint(tmp_path, project_id="proj")
    args = mock_run.call_args.args[0]
    assert args[0] == "eslint"
    assert "--format" in args and "json" in args
    assert "--ext" in args
    ext_value = args[args.index("--ext") + 1]
    assert ext_value == ".js,.jsx,.ts,.tsx,.mjs,.cjs"
    assert str(tmp_path) in args


def test_run_eslint_passes_config_path_when_given(tmp_path: Path) -> None:
    payload = json.dumps([])
    with patch("subprocess.run") as mock_run:
        mock_run.return_value = _completed(0, payload)
        run_eslint(
            tmp_path, project_id="proj", config_path="/etc/eslint.json"
        )
    args = mock_run.call_args.args[0]
    assert "--config" in args
    cfg_value = args[args.index("--config") + 1]
    assert cfg_value == "/etc/eslint.json"


def test_run_eslint_accepts_exit_code_1_as_success(tmp_path: Path) -> None:
    """ESLint returns 1 when findings are present — must be treated as success."""
    payload = json.dumps([])
    with patch("subprocess.run", return_value=_completed(1, payload)):
        result = run_eslint(tmp_path, project_id="proj")
    assert result == []


def test_run_eslint_raises_on_unexpected_exit_code(tmp_path: Path) -> None:
    with patch(
        "subprocess.run",
        return_value=_completed(2, "", "No ESLint configuration found"),
    ), pytest.raises(RuntimeError, match="exited with code 2"):
        run_eslint(tmp_path, project_id="proj")


def test_run_eslint_raises_on_invalid_json_output(tmp_path: Path) -> None:
    with patch(
        "subprocess.run", return_value=_completed(0, "not json {")
    ), pytest.raises(RuntimeError, match="not valid JSON"):
        run_eslint(tmp_path, project_id="proj")


def test_run_eslint_raises_on_empty_stdout(tmp_path: Path) -> None:
    with patch(
        "subprocess.run", return_value=_completed(0, "")
    ), pytest.raises(RuntimeError, match="empty stdout"):
        run_eslint(tmp_path, project_id="proj")


def test_run_eslint_raises_on_non_array_json(tmp_path: Path) -> None:
    with patch(
        "subprocess.run", return_value=_completed(0, '{"results": []}')
    ), pytest.raises(RuntimeError, match="not a JSON array"):
        run_eslint(tmp_path, project_id="proj")


def test_run_eslint_relativizes_paths_with_project_root(tmp_path: Path) -> None:
    """Wrapper passes project_path as root → returned detections are relative."""
    file_path = str(tmp_path / "src" / "foo.js")
    payload = json.dumps(
        [
            {
                "filePath": file_path,
                "messages": [
                    {
                        "ruleId": "security/detect-eval-with-expression",
                        "severity": 2,
                        "message": "test",
                        "line": 1,
                        "column": 1,
                        "endLine": 1,
                        "endColumn": 5,
                    }
                ],
            }
        ]
    )
    with patch("subprocess.run", return_value=_completed(1, payload)):
        detections = run_eslint(tmp_path, project_id="proj")
    assert len(detections) == 1
    assert detections[0].file_path == "src/foo.js"


# ---------------------------------------------------------------------------
# Test d'intégration optionnel (skipé si eslint absent du PATH)
# ---------------------------------------------------------------------------


@pytest.mark.skipif(
    shutil.which("eslint") is None, reason="eslint not installed in PATH"
)
def test_run_eslint_on_real_fixture() -> None:
    """py_simple has no JS files — ESLint should return [] (exit 0)."""
    detections = run_eslint(PY_SIMPLE, project_id="vulnchain/py_simple")
    assert isinstance(detections, list)
    for d in detections:
        assert isinstance(d, UniformDetection)
        assert d.tool is Tool.ESLINT_SECURITY
