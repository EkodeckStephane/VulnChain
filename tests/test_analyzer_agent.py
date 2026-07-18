"""Tests for vulnchain.agents.analyzer (Story S2.4)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vulnchain.agents import AnalyzerAgent, LocalReport, ReportStatus, Vulnerability
from vulnchain.agents.schemas import local_report_schema
from vulnchain.llm.base import (
    LLMRequest,
    LLMResponse,
    LLMUnavailable,
    TokenUsage,
)
from vulnchain.llm.cache import DiskCache
from vulnchain.llm.cost import TokenCounter
from vulnchain.llm.testing import ScriptedLLMClient

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


def _vuln_dict(line: int = 12) -> dict:
    return {
        "line": line,
        "cwe_id": "CWE-89",
        "cwe_name": "SQL Injection",
        "severity": "critical",
        "description": "User input is concatenated directly into the SQL query.",
        "code_snippet": 'cursor.execute(f"SELECT * FROM u WHERE id={uid}")',
        "confidence": 0.95,
    }


def _success_payload(file_path: str = "src/auth.py", vulns: int = 1) -> str:
    return json.dumps(
        {
            "file_path": file_path,
            "vulnerabilities": [_vuln_dict(line=10 + i) for i in range(vulns)],
            "status": "success",
            "error": None,
        }
    )


def _resp(content: str, model: str = "scripted-m") -> LLMResponse:
    return LLMResponse(
        content=content,
        model=model,
        usage=TokenUsage(input_tokens=12, output_tokens=42),
        cost_usd=0.0,
    )


# ---------------------------------------------------------------------------
# Constructor
# ---------------------------------------------------------------------------


def test_analyzer_requires_at_least_one_client() -> None:
    with pytest.raises(ValueError):
        AnalyzerAgent(clients=[])


# ---------------------------------------------------------------------------
# Nominal path
# ---------------------------------------------------------------------------


def test_analyze_returns_success_local_report() -> None:
    client = ScriptedLLMClient("scripted-m", [_resp(_success_payload())])
    agent = AnalyzerAgent(clients=[client])

    report = agent.analyze("src/auth.py", "def login(): pass\n")

    assert isinstance(report, LocalReport)
    assert report.status is ReportStatus.SUCCESS
    assert report.error is None
    assert len(report.vulnerabilities) == 1
    assert isinstance(report.vulnerabilities[0], Vulnerability)
    assert report.vulnerabilities[0].cwe_id == "CWE-89"


def test_analyze_request_uses_temperature_zero_and_schema() -> None:
    client = ScriptedLLMClient("scripted-m", [_resp(_success_payload())])
    agent = AnalyzerAgent(clients=[client])

    agent.analyze("x.py", "x = 1\n")

    assert len(client.calls) == 1
    sent = client.calls[0]
    assert isinstance(sent, LLMRequest)
    assert sent.temperature == 0.0
    assert sent.schema == local_report_schema()


def test_analyze_request_includes_file_path_and_code() -> None:
    client = ScriptedLLMClient("scripted-m", [_resp(_success_payload())])
    agent = AnalyzerAgent(clients=[client])

    agent.analyze("src/auth.py", "MARKER_BANANA = 42\n")

    sent = client.calls[0]
    assert "src/auth.py" in sent.user
    assert "MARKER_BANANA" in sent.user


def test_analyze_normalises_file_path_when_llm_returns_other() -> None:
    """The agent enforces L_F.file_path on the caller's argument (§6.3)."""
    payload = _success_payload(file_path="something_else.py")
    client = ScriptedLLMClient("scripted-m", [_resp(payload)])
    agent = AnalyzerAgent(clients=[client])

    report = agent.analyze("src/auth.py", "code\n")

    assert report.file_path == "src/auth.py"


# ---------------------------------------------------------------------------
# Error path
# ---------------------------------------------------------------------------


def test_analyze_returns_error_report_when_all_providers_fail() -> None:
    client = ScriptedLLMClient(
        "scripted-m",
        [LLMUnavailable("missing API key")],
    )
    agent = AnalyzerAgent(clients=[client])

    report = agent.analyze("src/auth.py", "code\n")

    assert report.status is ReportStatus.ERROR
    assert report.error
    assert report.vulnerabilities == []
    assert report.file_path == "src/auth.py"


def test_analyze_returns_error_report_on_pydantic_validation_error() -> None:
    """JSON-Schema-valid but model_validator-invalid → graceful error.

    The orchestrator gates on JSON Schema (Draft 7) but cannot express
    the cross-field rule ``status=error ⇒ vulnerabilities=[]``. The
    agent's pydantic re-validation must catch the drift and emit a
    well-formed error report rather than propagating ValidationError.
    """
    bad_payload = json.dumps(
        {
            "file_path": "x.py",
            "vulnerabilities": [_vuln_dict()],  # non-empty
            "status": "error",  # but status=error → must be empty
            "error": "boom",
        }
    )
    client = ScriptedLLMClient(
        "scripted-m",
        [_resp(bad_payload)] * 3,  # orchestrator will retry up to max_retries+1
    )
    agent = AnalyzerAgent(clients=[client])

    report = agent.analyze("x.py", "code\n")

    assert report.status is ReportStatus.ERROR
    assert "LocalReport" in report.error or "invalid" in report.error.lower()
    assert report.vulnerabilities == []


# ---------------------------------------------------------------------------
# Fallback chain
# ---------------------------------------------------------------------------


def test_analyze_uses_fallback_chain() -> None:
    first = ScriptedLLMClient("first", [LLMUnavailable("not configured")])
    second = ScriptedLLMClient("second", [_resp(_success_payload(), model="second")])
    agent = AnalyzerAgent(clients=[first, second])

    report = agent.analyze("src/auth.py", "code\n")

    assert report.status is ReportStatus.SUCCESS
    assert len(first.calls) == 1
    assert len(second.calls) == 1


# ---------------------------------------------------------------------------
# Cache and counter wiring
# ---------------------------------------------------------------------------


def test_analyze_records_token_usage_in_counter() -> None:
    client = ScriptedLLMClient("scripted-m", [_resp(_success_payload())])
    counter = TokenCounter()
    agent = AnalyzerAgent(clients=[client], counter=counter)

    agent.analyze("src/auth.py", "code\n")

    breakdown = counter.breakdown()
    assert breakdown["scripted-m"]["input_tokens"] == 12
    assert breakdown["scripted-m"]["output_tokens"] == 42
    assert len(counter) == 1


def test_analyze_uses_cache_when_provided(tmp_path: Path) -> None:
    cache = DiskCache(tmp_path / "llm-cache")
    client = ScriptedLLMClient("scripted-m", [_resp(_success_payload())])
    agent = AnalyzerAgent(clients=[client], cache=cache)

    first = agent.analyze("src/auth.py", "code\n")
    # Re-running with the same input must hit the cache, not the client.
    # Scripted client has only one scripted response → a second call would
    # raise StopIteration if the cache were not used.
    second = agent.analyze("src/auth.py", "code\n")

    assert first.status is ReportStatus.SUCCESS
    assert second.status is ReportStatus.SUCCESS
    assert len(client.calls) == 1


# ---------------------------------------------------------------------------
# Helper analyze_file
# ---------------------------------------------------------------------------


def test_analyze_file_reads_existing_file(tmp_path: Path) -> None:
    src = tmp_path / "auth.py"
    src.write_text("MARKER_FILE_42 = 1\n", encoding="utf-8")

    client = ScriptedLLMClient("scripted-m", [_resp(_success_payload(file_path=str(src)))])
    agent = AnalyzerAgent(clients=[client])

    report = agent.analyze_file(src)

    assert report.status is ReportStatus.SUCCESS
    assert report.file_path == str(src)
    sent = client.calls[0]
    assert "MARKER_FILE_42" in sent.user


def test_analyze_file_returns_error_on_missing_file(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.py"
    client = ScriptedLLMClient("scripted-m", [_resp(_success_payload())])
    agent = AnalyzerAgent(clients=[client])

    report = agent.analyze_file(missing)

    assert report.status is ReportStatus.ERROR
    assert "cannot read file" in report.error
    assert report.file_path == str(missing)
    assert client.calls == []  # never reached the LLM
