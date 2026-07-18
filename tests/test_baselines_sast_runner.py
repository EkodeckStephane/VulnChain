"""Tests for vulnchain.baselines.sast.runner (Story S8.4)."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import patch

import pytest

from vulnchain.baselines.sast import run_all_sast
from vulnchain.baselines.sast.runner import _detect_languages
from vulnchain.datasets import (
    DatasetLanguage,
    Severity,
    SourceDataset,
    Tool,
    UniformDetection,
    record_id_v4,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_detection(*, tool: Tool, cwe_id: str = "CWE-89") -> UniformDetection:
    """Build a minimal valid UniformDetection for orchestrator dispatch tests."""
    return UniformDetection(
        record_id=record_id_v4(),
        source_dataset=SourceDataset.CTF,
        project_id="proj",
        file_path="src/foo.py",
        function_name=None,
        line_start=1,
        line_end=1,
        cwe_id=cwe_id,
        cwe_name="Unspecified",
        severity=Severity.MEDIUM,
        cve_id=None,
        language=DatasetLanguage.PYTHON,
        commit_hash=None,
        notes="...",
        tool=tool,
        confidence=0.5,
    )


def _touch(path: Path, content: str = "") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


# ---------------------------------------------------------------------------
# _detect_languages — pure walk
# ---------------------------------------------------------------------------


def test_detect_languages_python_only(tmp_path: Path) -> None:
    _touch(tmp_path / "foo.py", "x = 1\n")
    _touch(tmp_path / "README.md", "# foo")
    assert _detect_languages(tmp_path) == (True, False)


def test_detect_languages_jsts_only(tmp_path: Path) -> None:
    _touch(tmp_path / "src" / "foo.ts", "let x = 1;\n")
    assert _detect_languages(tmp_path) == (False, True)


def test_detect_languages_both(tmp_path: Path) -> None:
    _touch(tmp_path / "foo.py")
    _touch(tmp_path / "frontend" / "index.js")
    assert _detect_languages(tmp_path) == (True, True)


def test_detect_languages_neither(tmp_path: Path) -> None:
    _touch(tmp_path / "README.md")
    _touch(tmp_path / "data.json")
    assert _detect_languages(tmp_path) == (False, False)


def test_detect_languages_skips_node_modules(tmp_path: Path) -> None:
    _touch(tmp_path / "node_modules" / "lodash" / "index.js")
    _touch(tmp_path / "README.md")
    assert _detect_languages(tmp_path) == (False, False)


def test_detect_languages_skips_dot_git(tmp_path: Path) -> None:
    _touch(tmp_path / ".git" / "objects" / "abc.py")
    _touch(tmp_path / ".venv" / "lib" / "python3.13" / "foo.py")
    assert _detect_languages(tmp_path) == (False, False)


def test_detect_languages_returns_false_for_missing_path(tmp_path: Path) -> None:
    assert _detect_languages(tmp_path / "does-not-exist") == (False, False)


def test_detect_languages_recognises_jsx_and_tsx(tmp_path: Path) -> None:
    _touch(tmp_path / "ui" / "Button.tsx")
    assert _detect_languages(tmp_path) == (False, True)


# ---------------------------------------------------------------------------
# run_all_sast — dispatch (per-tool runners mocked)
# ---------------------------------------------------------------------------


def test_runner_python_only_invokes_bandit_and_semgrep_only(
    tmp_path: Path,
) -> None:
    _touch(tmp_path / "foo.py")
    with patch(
        "vulnchain.baselines.sast.runner.run_bandit",
        return_value=[_make_detection(tool=Tool.BANDIT)],
    ) as m_b, patch(
        "vulnchain.baselines.sast.runner.run_semgrep",
        return_value=[_make_detection(tool=Tool.SEMGREP)],
    ) as m_s, patch(
        "vulnchain.baselines.sast.runner.run_eslint",
        return_value=[_make_detection(tool=Tool.ESLINT_SECURITY)],
    ) as m_e:
        out = run_all_sast(tmp_path, project_id="proj")
    assert m_b.call_count == 1
    assert m_s.call_count == 1
    assert m_e.call_count == 0
    assert {d.tool for d in out} == {Tool.BANDIT, Tool.SEMGREP}


def test_runner_jsts_only_invokes_semgrep_and_eslint_only(
    tmp_path: Path,
) -> None:
    _touch(tmp_path / "frontend" / "app.ts")
    with patch(
        "vulnchain.baselines.sast.runner.run_bandit",
        return_value=[_make_detection(tool=Tool.BANDIT)],
    ) as m_b, patch(
        "vulnchain.baselines.sast.runner.run_semgrep",
        return_value=[_make_detection(tool=Tool.SEMGREP)],
    ) as m_s, patch(
        "vulnchain.baselines.sast.runner.run_eslint",
        return_value=[_make_detection(tool=Tool.ESLINT_SECURITY)],
    ) as m_e:
        out = run_all_sast(tmp_path, project_id="proj")
    assert m_b.call_count == 0
    assert m_s.call_count == 1
    assert m_e.call_count == 1
    assert {d.tool for d in out} == {Tool.SEMGREP, Tool.ESLINT_SECURITY}


def test_runner_polyglot_invokes_all_three(tmp_path: Path) -> None:
    _touch(tmp_path / "backend" / "api.py")
    _touch(tmp_path / "frontend" / "index.js")
    with patch(
        "vulnchain.baselines.sast.runner.run_bandit",
        return_value=[_make_detection(tool=Tool.BANDIT)],
    ), patch(
        "vulnchain.baselines.sast.runner.run_semgrep",
        return_value=[_make_detection(tool=Tool.SEMGREP)],
    ), patch(
        "vulnchain.baselines.sast.runner.run_eslint",
        return_value=[_make_detection(tool=Tool.ESLINT_SECURITY)],
    ):
        out = run_all_sast(tmp_path, project_id="proj")
    assert {d.tool for d in out} == {
        Tool.BANDIT,
        Tool.SEMGREP,
        Tool.ESLINT_SECURITY,
    }


def test_runner_neither_returns_empty(tmp_path: Path) -> None:
    _touch(tmp_path / "README.md")
    with patch(
        "vulnchain.baselines.sast.runner.run_bandit"
    ) as m_b, patch(
        "vulnchain.baselines.sast.runner.run_semgrep"
    ) as m_s, patch(
        "vulnchain.baselines.sast.runner.run_eslint"
    ) as m_e:
        out = run_all_sast(tmp_path, project_id="proj")
    assert out == []
    assert m_b.call_count == 0
    assert m_s.call_count == 0
    assert m_e.call_count == 0


def test_runner_aggregates_in_order_bandit_semgrep_eslint(
    tmp_path: Path,
) -> None:
    _touch(tmp_path / "foo.py")
    _touch(tmp_path / "bar.js")
    with patch(
        "vulnchain.baselines.sast.runner.run_bandit",
        return_value=[_make_detection(tool=Tool.BANDIT, cwe_id="CWE-1")],
    ), patch(
        "vulnchain.baselines.sast.runner.run_semgrep",
        return_value=[_make_detection(tool=Tool.SEMGREP, cwe_id="CWE-2")],
    ), patch(
        "vulnchain.baselines.sast.runner.run_eslint",
        return_value=[
            _make_detection(tool=Tool.ESLINT_SECURITY, cwe_id="CWE-3")
        ],
    ):
        out = run_all_sast(tmp_path, project_id="proj")
    assert [d.tool for d in out] == [
        Tool.BANDIT,
        Tool.SEMGREP,
        Tool.ESLINT_SECURITY,
    ]
    assert [d.cwe_id for d in out] == ["CWE-1", "CWE-2", "CWE-3"]


def test_runner_passes_eslint_config_path(tmp_path: Path) -> None:
    _touch(tmp_path / "frontend" / "app.ts")
    with patch(
        "vulnchain.baselines.sast.runner.run_semgrep", return_value=[]
    ), patch(
        "vulnchain.baselines.sast.runner.run_eslint", return_value=[]
    ) as m_e:
        run_all_sast(
            tmp_path,
            project_id="proj",
            eslint_config_path=Path("/etc/eslint.json"),
        )
    assert m_e.call_args.kwargs.get("config_path") == Path("/etc/eslint.json")


def test_runner_propagates_errors_in_raise_mode(tmp_path: Path) -> None:
    _touch(tmp_path / "foo.py")
    with patch(
        "vulnchain.baselines.sast.runner.run_bandit",
        side_effect=RuntimeError("boom"),
    ), patch(
        "vulnchain.baselines.sast.runner.run_semgrep", return_value=[]
    ), patch(
        "vulnchain.baselines.sast.runner.run_eslint", return_value=[]
    ), pytest.raises(RuntimeError, match="boom"):
        run_all_sast(tmp_path, project_id="proj")


def test_runner_skips_failing_tools_in_skip_mode(tmp_path: Path) -> None:
    _touch(tmp_path / "foo.py")
    _touch(tmp_path / "bar.js")
    with patch(
        "vulnchain.baselines.sast.runner.run_bandit",
        side_effect=RuntimeError("bandit broke"),
    ), patch(
        "vulnchain.baselines.sast.runner.run_semgrep",
        return_value=[_make_detection(tool=Tool.SEMGREP)],
    ) as m_s, patch(
        "vulnchain.baselines.sast.runner.run_eslint",
        return_value=[_make_detection(tool=Tool.ESLINT_SECURITY)],
    ) as m_e, pytest.warns(UserWarning, match="bandit"):
        out = run_all_sast(tmp_path, project_id="proj", on_error="skip")
    assert m_s.call_count == 1
    assert m_e.call_count == 1
    assert {d.tool for d in out} == {Tool.SEMGREP, Tool.ESLINT_SECURITY}


def test_runner_skip_mode_handles_missing_binary(tmp_path: Path) -> None:
    _touch(tmp_path / "foo.py")
    with patch(
        "vulnchain.baselines.sast.runner.run_bandit",
        side_effect=FileNotFoundError("bandit not found"),
    ), patch(
        "vulnchain.baselines.sast.runner.run_semgrep",
        return_value=[_make_detection(tool=Tool.SEMGREP)],
    ), patch(
        "vulnchain.baselines.sast.runner.run_eslint", return_value=[]
    ), pytest.warns(UserWarning, match="bandit"):
        out = run_all_sast(tmp_path, project_id="proj", on_error="skip")
    assert {d.tool for d in out} == {Tool.SEMGREP}


def test_runner_warns_when_no_relevant_files_in_skip_mode(
    tmp_path: Path,
) -> None:
    _touch(tmp_path / "README.md")
    with patch(
        "vulnchain.baselines.sast.runner.run_bandit"
    ), patch(
        "vulnchain.baselines.sast.runner.run_semgrep"
    ), patch(
        "vulnchain.baselines.sast.runner.run_eslint"
    ), pytest.warns(UserWarning, match="no Python or JS/TS"):
        out = run_all_sast(tmp_path, project_id="proj", on_error="skip")
    assert out == []


def test_runner_silent_when_no_relevant_files_in_raise_mode(
    tmp_path: Path,
) -> None:
    """In strict mode, an empty project is not an error — silently return []."""
    _touch(tmp_path / "README.md")
    import warnings

    with patch(
        "vulnchain.baselines.sast.runner.run_bandit"
    ), patch(
        "vulnchain.baselines.sast.runner.run_semgrep"
    ), patch(
        "vulnchain.baselines.sast.runner.run_eslint"
    ), warnings.catch_warnings():
        warnings.simplefilter("error")  # any warning would now raise
        out = run_all_sast(tmp_path, project_id="proj")  # default: "raise"
    assert out == []
