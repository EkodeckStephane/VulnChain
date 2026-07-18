"""Tests for the ``vulnchain analyze`` CLI command (Story S2.5)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from vulnchain import cli as cli_module
from vulnchain.agents.models import LocalReport, ReportStatus, Severity, Vulnerability
from vulnchain.cli import _format_analyze_summary, main
from vulnchain.llm.base import LLMResponse, TokenUsage
from vulnchain.llm.testing import ScriptedLLMClient

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


VULN_DICT = {
    "line": 12,
    "cwe_id": "CWE-89",
    "cwe_name": "SQL Injection",
    "severity": "critical",
    "description": "User input concatenated directly into the SQL query.",
    "code_snippet": 'cursor.execute(f"SELECT * FROM u WHERE id={uid}")',
    "confidence": 0.95,
}


def _success_response(file_path: str) -> LLMResponse:
    payload = json.dumps(
        {
            "file_path": file_path,
            "vulnerabilities": [VULN_DICT],
            "status": "success",
            "error": None,
        }
    )
    return LLMResponse(
        content=payload,
        model="scripted-m",
        usage=TokenUsage(input_tokens=10, output_tokens=20),
        cost_usd=0.0,
    )


def _patch_clients(monkeypatch: pytest.MonkeyPatch, clients: list) -> None:
    """Force ``build_default_clients`` to return the given chain."""
    monkeypatch.setattr(cli_module, "build_default_clients", lambda config: clients)


def _make_source(tmp_path: Path, name: str = "auth.py") -> Path:
    f = tmp_path / name
    f.write_text("def login(uid):\n    return uid\n", encoding="utf-8")
    return f


# ---------------------------------------------------------------------------
# Successful analysis paths
# ---------------------------------------------------------------------------


def test_analyze_outputs_local_report_json(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    src = _make_source(tmp_path)
    client = ScriptedLLMClient("scripted-m", [_success_response(str(src))])
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    result = runner.invoke(main, ["analyze", str(src), "--no-cache"])

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["status"] == "success"
    assert payload["file_path"] == str(src)
    assert len(payload["vulnerabilities"]) == 1
    assert payload["vulnerabilities"][0]["cwe_id"] == "CWE-89"


def test_analyze_summary_mentions_count_and_cwe(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    src = _make_source(tmp_path)
    client = ScriptedLLMClient("scripted-m", [_success_response(str(src))])
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    result = runner.invoke(
        main, ["analyze", str(src), "--summary", "--no-cache"]
    )

    assert result.exit_code == 0, result.output
    assert str(src) in result.output
    assert "CWE-89" in result.output
    assert "1 vulnerability" in result.output


def test_analyze_writes_output_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    src = _make_source(tmp_path)
    out = tmp_path / "report.json"
    client = ScriptedLLMClient("scripted-m", [_success_response(str(src))])
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    result = runner.invoke(
        main,
        ["analyze", str(src), "-o", str(out), "--no-cache"],
    )

    assert result.exit_code == 0, result.output
    assert out.exists()
    payload = json.loads(out.read_text(encoding="utf-8"))
    assert payload["status"] == "success"
    # stdout (result.output) should NOT carry the JSON when -o is used.
    assert "vulnerabilities" not in result.stdout


# ---------------------------------------------------------------------------
# Configuration / error paths
# ---------------------------------------------------------------------------


def test_analyze_exits_2_when_no_provider_configured(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    src = _make_source(tmp_path)
    _patch_clients(monkeypatch, [])

    runner = CliRunner()
    result = runner.invoke(main, ["analyze", str(src), "--no-cache"])

    assert result.exit_code == 2
    assert "no LLM provider configured" in result.output
    assert "DEEPSEEK_API_KEY" in result.output


def test_analyze_exits_1_on_status_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """LLM call exhausted → agent emits status=error → CLI exits 1."""
    src = _make_source(tmp_path)
    # Empty scripted iter → ScriptedLLMClient raises StopIteration on call,
    # which the orchestrator surfaces as a generic exception, retried until
    # max_retries exhaustion → LLMAllProvidersFailed → status=error.
    from vulnchain.llm.base import LLMUnavailable

    client = ScriptedLLMClient("scripted-m", [LLMUnavailable("no key")])
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    result = runner.invoke(main, ["analyze", str(src), "--no-cache"])

    assert result.exit_code == 1
    payload = json.loads(result.output)
    assert payload["status"] == "error"
    assert payload["error"]
    assert payload["vulnerabilities"] == []


def test_analyze_missing_file_exits_2() -> None:
    """Click handles non-existent paths with exit code 2 and a usage error."""
    runner = CliRunner()
    result = runner.invoke(main, ["analyze", "/no/such/file.py"])
    assert result.exit_code == 2  # Click standard for invalid argument


# ---------------------------------------------------------------------------
# --no-cache option
# ---------------------------------------------------------------------------


def test_analyze_no_cache_passes_none_cache(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``--no-cache`` ⇒ AnalyzerAgent constructed with cache=None."""
    src = _make_source(tmp_path)
    captured: dict = {}

    real_agent_cls = cli_module.AnalyzerAgent

    def spy_factory(*args, **kwargs):  # type: ignore[no-untyped-def]
        captured.update(kwargs)
        return real_agent_cls(*args, **kwargs)

    monkeypatch.setattr(cli_module, "AnalyzerAgent", spy_factory)
    client = ScriptedLLMClient("scripted-m", [_success_response(str(src))])
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    runner.invoke(main, ["analyze", str(src), "--no-cache"])

    assert captured.get("cache") is None


def test_analyze_with_cache_constructs_disk_cache(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Default ``--cache`` ⇒ AnalyzerAgent receives a non-None DiskCache."""
    src = _make_source(tmp_path)
    captured: dict = {}

    real_agent_cls = cli_module.AnalyzerAgent

    def spy_factory(*args, **kwargs):  # type: ignore[no-untyped-def]
        captured.update(kwargs)
        return real_agent_cls(*args, **kwargs)

    # Redirect cache to a temp directory so the test does not touch ~/.cache.
    monkeypatch.setenv("VULNCHAIN_LLM_CACHE_DIR", str(tmp_path / "llm-cache"))
    monkeypatch.setattr(cli_module, "AnalyzerAgent", spy_factory)
    client = ScriptedLLMClient("scripted-m", [_success_response(str(src))])
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    runner.invoke(main, ["analyze", str(src)])

    assert captured.get("cache") is not None


# ---------------------------------------------------------------------------
# _format_analyze_summary unit tests
# ---------------------------------------------------------------------------


def test_format_summary_no_vulnerabilities() -> None:
    report = LocalReport(
        file_path="x.py",
        vulnerabilities=[],
        status=ReportStatus.SUCCESS,
        error=None,
    )
    line = _format_analyze_summary(report)
    assert "x.py" in line
    assert "no vulnerabilities" in line


def test_format_summary_error_report() -> None:
    report = LocalReport(
        file_path="x.py",
        vulnerabilities=[],
        status=ReportStatus.ERROR,
        error="boom",
    )
    line = _format_analyze_summary(report)
    assert "x.py" in line
    assert "boom" in line
    assert "error" in line


def test_format_summary_success_lists_each_cwe() -> None:
    report = LocalReport(
        file_path="x.py",
        vulnerabilities=[
            Vulnerability(
                line=10,
                cwe_id="CWE-89",
                cwe_name="SQL Injection",
                severity=Severity.CRITICAL,
                description="A long enough description for the model.",
                code_snippet="execute(...)",
                confidence=0.9,
            ),
        ],
        status=ReportStatus.SUCCESS,
        error=None,
    )
    out = _format_analyze_summary(report)
    assert "CWE-89" in out
    assert "SQL Injection" in out
    assert "L  10" in out or "L 10" in out  # padding-tolerant


# ---------------------------------------------------------------------------
# Regression on the parse subcommand
# ---------------------------------------------------------------------------


def test_parse_command_still_works() -> None:
    runner = CliRunner()
    result = runner.invoke(
        main,
        ["parse", "tests/fixtures/py_simple", "--summary"],
    )
    assert result.exit_code == 0, result.output
    assert "files" in result.output
