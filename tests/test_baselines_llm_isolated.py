"""Tests for vulnchain.baselines.llm.isolated (Story S9.2)."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from vulnchain.agents.models import (
    LocalReport,
    ReportStatus,
    Severity,
    Vulnerability,
)
from vulnchain.baselines.llm import run_baseline_llm_isolated
from vulnchain.datasets import DatasetLanguage, Tool

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _touch(path: Path, content: str = "") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _make_vuln(*, line: int = 10, cwe_id: str = "CWE-89") -> Vulnerability:
    return Vulnerability(
        line=line,
        cwe_id=cwe_id,
        cwe_name="SQL Injection",
        severity=Severity.HIGH,
        description="Tainted input flows into cursor.execute().",
        code_snippet="cursor.execute(query)",
        confidence=0.9,
    )


def _make_local_report(
    *,
    file_path: str = "src/api.py",
    vulns: list[Vulnerability] | None = None,
    status: ReportStatus = ReportStatus.SUCCESS,
    error: str | None = None,
) -> LocalReport:
    return LocalReport(
        file_path=file_path,
        vulnerabilities=vulns or [],
        status=status,
        error=error,
    )


def _stub_client() -> MagicMock:
    """Sentinel client — never actually used because AnalyzerAgent is mocked."""
    return MagicMock(name="LLMClient")


# ---------------------------------------------------------------------------
# Walk + dispatch
# ---------------------------------------------------------------------------


def test_isolated_invokes_analyzer_once_per_python_file(tmp_path: Path) -> None:
    _touch(tmp_path / "a.py", "x = 1\n")
    _touch(tmp_path / "b.py", "y = 2\n")
    _touch(tmp_path / "c.py", "z = 3\n")
    _touch(tmp_path / "README.md", "doc")
    _touch(tmp_path / "data.json", "{}")
    with patch(
        "vulnchain.baselines.llm.isolated.AnalyzerAgent"
    ) as agent_cls:
        instance = agent_cls.return_value
        instance.analyze.return_value = _make_local_report()
        run_baseline_llm_isolated(
            tmp_path, project_id="proj", clients=[_stub_client()]
        )
    assert instance.analyze.call_count == 3


def test_isolated_skips_node_modules_and_dot_git(tmp_path: Path) -> None:
    _touch(tmp_path / "real.py", "x = 1\n")
    _touch(tmp_path / "node_modules" / "lib" / "vendor.py", "x = 1\n")
    _touch(tmp_path / ".git" / "hooks" / "pre.py", "x = 1\n")
    _touch(tmp_path / ".venv" / "lib" / "site.py", "x = 1\n")
    _touch(tmp_path / "__pycache__" / "cache.py", "x = 1\n")
    with patch(
        "vulnchain.baselines.llm.isolated.AnalyzerAgent"
    ) as agent_cls:
        agent_cls.return_value.analyze.return_value = _make_local_report()
        run_baseline_llm_isolated(
            tmp_path, project_id="proj", clients=[_stub_client()]
        )
    assert agent_cls.return_value.analyze.call_count == 1


def test_isolated_recognises_pyi_extension(tmp_path: Path) -> None:
    _touch(tmp_path / "stubs.pyi", "x: int\n")
    with patch(
        "vulnchain.baselines.llm.isolated.AnalyzerAgent"
    ) as agent_cls:
        agent_cls.return_value.analyze.return_value = _make_local_report()
        run_baseline_llm_isolated(
            tmp_path, project_id="proj", clients=[_stub_client()]
        )
    assert agent_cls.return_value.analyze.call_count == 1


def test_isolated_returns_empty_for_no_python_files(tmp_path: Path) -> None:
    _touch(tmp_path / "README.md", "doc")
    _touch(tmp_path / "data.json", "{}")
    with patch(
        "vulnchain.baselines.llm.isolated.AnalyzerAgent"
    ) as agent_cls:
        out = run_baseline_llm_isolated(
            tmp_path, project_id="proj", clients=[_stub_client()]
        )
    assert out == []
    assert agent_cls.return_value.analyze.call_count == 0


def test_isolated_raises_when_project_path_missing(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="must be an existing directory"):
        run_baseline_llm_isolated(
            tmp_path / "does-not-exist",
            project_id="proj",
            clients=[_stub_client()],
        )


def test_isolated_raises_when_project_path_is_file(tmp_path: Path) -> None:
    f = tmp_path / "single.py"
    _touch(f, "x = 1\n")
    with pytest.raises(ValueError, match="must be an existing directory"):
        run_baseline_llm_isolated(
            f, project_id="proj", clients=[_stub_client()]
        )


# ---------------------------------------------------------------------------
# Aggregation / output
# ---------------------------------------------------------------------------


def test_isolated_flattens_vulnerabilities_from_multiple_files(
    tmp_path: Path,
) -> None:
    _touch(tmp_path / "a.py", "x = 1\n")
    _touch(tmp_path / "b.py", "y = 2\n")

    def fake_analyze(rel_path: str, code: str) -> LocalReport:
        return _make_local_report(
            file_path=rel_path,
            vulns=[_make_vuln(line=10), _make_vuln(line=20)],
        )

    with patch(
        "vulnchain.baselines.llm.isolated.AnalyzerAgent"
    ) as agent_cls:
        agent_cls.return_value.analyze.side_effect = fake_analyze
        out = run_baseline_llm_isolated(
            tmp_path, project_id="proj", clients=[_stub_client()]
        )
    assert len(out) == 4


def test_isolated_passes_relative_path_to_analyzer(tmp_path: Path) -> None:
    _touch(tmp_path / "src" / "api.py", "x = 1\n")
    captured: list[tuple[str, str]] = []

    def fake_analyze(rel_path: str, code: str) -> LocalReport:
        captured.append((rel_path, code))
        return _make_local_report(file_path=rel_path)

    with patch(
        "vulnchain.baselines.llm.isolated.AnalyzerAgent"
    ) as agent_cls:
        agent_cls.return_value.analyze.side_effect = fake_analyze
        run_baseline_llm_isolated(
            tmp_path, project_id="proj", clients=[_stub_client()]
        )
    assert captured == [("src/api.py", "x = 1\n")]


def test_isolated_assigns_tool_llm_isolated(tmp_path: Path) -> None:
    _touch(tmp_path / "a.py", "x = 1\n")
    with patch(
        "vulnchain.baselines.llm.isolated.AnalyzerAgent"
    ) as agent_cls:
        agent_cls.return_value.analyze.return_value = _make_local_report(
            vulns=[_make_vuln()]
        )
        out = run_baseline_llm_isolated(
            tmp_path, project_id="proj", clients=[_stub_client()]
        )
    assert all(d.tool is Tool.LLM_ISOLATED for d in out)


def test_isolated_assigns_language_python(tmp_path: Path) -> None:
    _touch(tmp_path / "a.py", "x = 1\n")
    with patch(
        "vulnchain.baselines.llm.isolated.AnalyzerAgent"
    ) as agent_cls:
        agent_cls.return_value.analyze.return_value = _make_local_report(
            vulns=[_make_vuln()]
        )
        out = run_baseline_llm_isolated(
            tmp_path, project_id="proj", clients=[_stub_client()]
        )
    assert all(d.language is DatasetLanguage.PYTHON for d in out)


def test_isolated_propagates_project_id(tmp_path: Path) -> None:
    _touch(tmp_path / "a.py", "x = 1\n")
    with patch(
        "vulnchain.baselines.llm.isolated.AnalyzerAgent"
    ) as agent_cls:
        agent_cls.return_value.analyze.return_value = _make_local_report(
            vulns=[_make_vuln()]
        )
        out = run_baseline_llm_isolated(
            tmp_path, project_id="org/repo", clients=[_stub_client()]
        )
    assert all(d.project_id == "org/repo" for d in out)


# ---------------------------------------------------------------------------
# Error handling
# ---------------------------------------------------------------------------


def test_isolated_raises_on_error_status_in_raise_mode(tmp_path: Path) -> None:
    _touch(tmp_path / "a.py", "x = 1\n")
    with patch(
        "vulnchain.baselines.llm.isolated.AnalyzerAgent"
    ) as agent_cls:
        agent_cls.return_value.analyze.return_value = _make_local_report(
            status=ReportStatus.ERROR, error="quota exhausted"
        )
        with pytest.raises(RuntimeError, match="quota exhausted"):
            run_baseline_llm_isolated(
                tmp_path, project_id="proj", clients=[_stub_client()]
            )


def test_isolated_warns_and_continues_in_skip_mode(tmp_path: Path) -> None:
    _touch(tmp_path / "a.py", "ok = 1\n")
    _touch(tmp_path / "b.py", "broken = 1\n")
    _touch(tmp_path / "c.py", "ok2 = 1\n")
    good = _make_local_report(vulns=[_make_vuln()])
    bad = _make_local_report(status=ReportStatus.ERROR, error="boom")

    def fake_analyze(rel_path: str, code: str) -> LocalReport:
        return bad if rel_path == "b.py" else good

    with patch(
        "vulnchain.baselines.llm.isolated.AnalyzerAgent"
    ) as agent_cls:
        agent_cls.return_value.analyze.side_effect = fake_analyze
        with pytest.warns(UserWarning, match="b.py"):
            out = run_baseline_llm_isolated(
                tmp_path,
                project_id="proj",
                clients=[_stub_client()],
                on_error="skip",
            )
    # Two surviving files, each with one detection
    assert len(out) == 2


# ---------------------------------------------------------------------------
# AnalyzerAgent construction
# ---------------------------------------------------------------------------


def test_isolated_passes_cache_counter_and_retries_to_agent(
    tmp_path: Path,
) -> None:
    _touch(tmp_path / "a.py", "x = 1\n")
    fake_cache = MagicMock(name="DiskCache")
    fake_counter = MagicMock(name="TokenCounter")
    clients = [_stub_client()]

    with patch(
        "vulnchain.baselines.llm.isolated.AnalyzerAgent"
    ) as agent_cls:
        agent_cls.return_value.analyze.return_value = _make_local_report()
        run_baseline_llm_isolated(
            tmp_path,
            project_id="proj",
            clients=clients,
            cache=fake_cache,
            counter=fake_counter,
            max_retries=4,
        )

    # AnalyzerAgent received the same kwargs verbatim.
    agent_cls.assert_called_once_with(
        clients=clients,
        cache=fake_cache,
        counter=fake_counter,
        max_retries=4,
    )


# ---------------------------------------------------------------------------
# Encoding
# ---------------------------------------------------------------------------


def test_isolated_handles_non_utf8_files_with_replace(tmp_path: Path) -> None:
    f = tmp_path / "weird.py"
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_bytes(b"# header\nx = '\xff'\n")  # invalid UTF-8 byte
    with patch(
        "vulnchain.baselines.llm.isolated.AnalyzerAgent"
    ) as agent_cls:
        agent_cls.return_value.analyze.return_value = _make_local_report()
        run_baseline_llm_isolated(
            tmp_path, project_id="proj", clients=[_stub_client()]
        )
    args, _ = agent_cls.return_value.analyze.call_args
    rel_path, code = args
    assert rel_path == "weird.py"
    assert "x = " in code  # decoded with replace, didn't raise
