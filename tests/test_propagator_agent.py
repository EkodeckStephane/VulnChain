"""Tests for vulnchain.agents.propagator (Story S3.4)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vulnchain.agents import (
    InheritedVuln,
    LocalReport,
    PropagatedReport,
    PropagationStatus,
    PropagatorAgent,
    ReportStatus,
    Severity,
    Vulnerability,
)
from vulnchain.agents.schemas import propagated_report_schema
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


def _vuln_dict(line: int = 12, cwe: str = "CWE-89") -> dict:
    return {
        "line": line,
        "cwe_id": cwe,
        "cwe_name": "SQL Injection",
        "severity": "high",
        "description": "User input concatenated into the SQL query directly.",
        "code_snippet": 'cursor.execute(f"SELECT * FROM u WHERE id={uid}")',
        "confidence": 0.9,
    }


def _inherited_dict(
    *,
    cwe: str = "CWE-22",
    source_file: str = "src/fs.py",
    status: str = "propagated",
    justification: str = "The dangerous sink is reachable from the current file.",
    path: list[str] | None = None,
) -> dict:
    return {
        "original": {
            "line": 4,
            "cwe_id": cwe,
            "cwe_name": "Path Traversal",
            "severity": "medium",
            "description": "open() called with raw user-controlled path without normalisation.",
            "code_snippet": "open(path).read()",
            "confidence": 0.8,
        },
        "source_file": source_file,
        "status": status,
        "justification": justification,
        "propagation_path": path or [source_file, "src/api.py"],
        "confidence": 0.7,
    }


def _success_payload(
    file_path: str = "src/api.py",
    locals_n: int = 0,
    inheriteds: list[dict] | None = None,
) -> str:
    return json.dumps(
        {
            "file_path": file_path,
            "vulnerabilities_local": [_vuln_dict(line=10 + i) for i in range(locals_n)],
            "vulnerabilities_inherited": inheriteds or [],
            "status": "success",
            "error": None,
        }
    )


def _resp(content: str, model: str = "scripted-m") -> LLMResponse:
    return LLMResponse(
        content=content,
        model=model,
        usage=TokenUsage(input_tokens=15, output_tokens=50),
        cost_usd=0.0,
    )


# ---------------------------------------------------------------------------
# Constructor
# ---------------------------------------------------------------------------


def test_propagator_requires_at_least_one_client() -> None:
    with pytest.raises(ValueError):
        PropagatorAgent(clients=[])


# ---------------------------------------------------------------------------
# Nominal path
# ---------------------------------------------------------------------------


def test_propagate_returns_success_report() -> None:
    payload = _success_payload(
        locals_n=1,
        inheriteds=[_inherited_dict()],
    )
    client = ScriptedLLMClient("scripted-m", [_resp(payload)])
    agent = PropagatorAgent(clients=[client])

    report = agent.propagate("src/api.py", "code\n", context_reports=[])

    assert isinstance(report, PropagatedReport)
    assert report.status is ReportStatus.SUCCESS
    assert report.error is None
    assert len(report.vulnerabilities_local) == 1
    assert isinstance(report.vulnerabilities_local[0], Vulnerability)
    assert len(report.vulnerabilities_inherited) == 1
    assert isinstance(report.vulnerabilities_inherited[0], InheritedVuln)


def test_propagate_request_uses_temperature_zero_and_schema() -> None:
    client = ScriptedLLMClient("scripted-m", [_resp(_success_payload())])
    agent = PropagatorAgent(clients=[client])

    agent.propagate("src/api.py", "x = 1\n", context_reports=[])

    sent = client.calls[0]
    assert isinstance(sent, LLMRequest)
    assert sent.temperature == 0.0
    assert sent.schema == propagated_report_schema()


def test_propagate_request_includes_file_path_code_and_context() -> None:
    upstream = LocalReport(
        file_path="src/db.py",
        vulnerabilities=[
            Vulnerability(
                line=3,
                cwe_id="CWE-89",
                cwe_name="SQL Injection",
                severity=Severity.HIGH,
                description="Concatenation of user input into SQL query directly.",
                code_snippet="execute(query)",
                confidence=0.9,
            )
        ],
    )
    client = ScriptedLLMClient("scripted-m", [_resp(_success_payload())])
    agent = PropagatorAgent(clients=[client])

    agent.propagate("src/api.py", "MARKER_PROPAGATE = 1\n", context_reports=[upstream])

    sent = client.calls[0]
    assert "src/api.py" in sent.user
    assert "MARKER_PROPAGATE" in sent.user
    assert "[V1]" in sent.user
    assert "src/db.py" in sent.user


# ---------------------------------------------------------------------------
# file_path normalisation
# ---------------------------------------------------------------------------


def test_propagate_normalises_file_path_when_llm_returns_other() -> None:
    payload = _success_payload(file_path="something_else.py")
    client = ScriptedLLMClient("scripted-m", [_resp(payload)])
    agent = PropagatorAgent(clients=[client])

    report = agent.propagate("src/api.py", "code\n", context_reports=[])

    assert report.file_path == "src/api.py"


# ---------------------------------------------------------------------------
# Error path
# ---------------------------------------------------------------------------


def test_propagate_returns_error_report_when_all_providers_fail() -> None:
    client = ScriptedLLMClient(
        "scripted-m",
        [LLMUnavailable("missing API key")],
    )
    agent = PropagatorAgent(clients=[client])

    report = agent.propagate("src/api.py", "code\n", context_reports=[])

    assert report.status is ReportStatus.ERROR
    assert report.error
    assert report.vulnerabilities_local == []
    assert report.vulnerabilities_inherited == []
    assert report.file_path == "src/api.py"


def test_propagate_returns_error_report_on_pydantic_validation_error() -> None:
    """Schema-valid but model_validator-invalid payload → graceful error."""
    bad_payload = json.dumps(
        {
            "file_path": "src/api.py",
            "vulnerabilities_local": [_vuln_dict()],
            "vulnerabilities_inherited": [],
            "status": "error",  # but locals are non-empty → cross-field violation
            "error": "boom",
        }
    )
    client = ScriptedLLMClient("scripted-m", [_resp(bad_payload)] * 3)
    agent = PropagatorAgent(clients=[client])

    report = agent.propagate("src/api.py", "code\n", context_reports=[])

    assert report.status is ReportStatus.ERROR
    assert "PropagatedReport" in report.error or "invalid" in report.error.lower()
    assert report.vulnerabilities_local == []
    assert report.vulnerabilities_inherited == []


# ---------------------------------------------------------------------------
# Fallback chain
# ---------------------------------------------------------------------------


def test_propagate_uses_fallback_chain() -> None:
    first = ScriptedLLMClient("first", [LLMUnavailable("not configured")])
    second = ScriptedLLMClient("second", [_resp(_success_payload(), model="second")])
    agent = PropagatorAgent(clients=[first, second])

    report = agent.propagate("src/api.py", "code\n", context_reports=[])

    assert report.status is ReportStatus.SUCCESS
    assert len(first.calls) == 1
    assert len(second.calls) == 1


# ---------------------------------------------------------------------------
# Cache and counter wiring
# ---------------------------------------------------------------------------


def test_propagate_records_token_usage_in_counter() -> None:
    client = ScriptedLLMClient("scripted-m", [_resp(_success_payload())])
    counter = TokenCounter()
    agent = PropagatorAgent(clients=[client], counter=counter)

    agent.propagate("src/api.py", "code\n", context_reports=[])

    breakdown = counter.breakdown()
    assert breakdown["scripted-m"]["input_tokens"] == 15
    assert breakdown["scripted-m"]["output_tokens"] == 50


def test_propagate_uses_cache_when_provided(tmp_path: Path) -> None:
    cache = DiskCache(tmp_path / "llm-cache")
    client = ScriptedLLMClient("scripted-m", [_resp(_success_payload())])
    agent = PropagatorAgent(clients=[client], cache=cache)

    first = agent.propagate("src/api.py", "code\n", context_reports=[])
    second = agent.propagate("src/api.py", "code\n", context_reports=[])

    assert first.status is ReportStatus.SUCCESS
    assert second.status is ReportStatus.SUCCESS
    assert len(client.calls) == 1


# ---------------------------------------------------------------------------
# I3 — preservation of upstream vulnerabilities (no silent drop)
# ---------------------------------------------------------------------------


def test_propagate_preserves_all_context_vulnerabilities() -> None:
    """If the LLM classifies all 3 upstream vulnerabilities, no silent loss."""
    payload = _success_payload(
        inheriteds=[
            _inherited_dict(cwe="CWE-79", source_file="src/dep1.py"),
            _inherited_dict(cwe="CWE-89", source_file="src/dep2.py"),
            _inherited_dict(cwe="CWE-22", source_file="src/dep3.py"),
        ],
    )
    client = ScriptedLLMClient("scripted-m", [_resp(payload)])
    agent = PropagatorAgent(clients=[client])

    report = agent.propagate("src/api.py", "code\n", context_reports=[])

    assert len(report.vulnerabilities_inherited) == 3
    cwes = {w.original.cwe_id for w in report.vulnerabilities_inherited}
    assert cwes == {"CWE-79", "CWE-89", "CWE-22"}


# ---------------------------------------------------------------------------
# I4 prudent fallback
# ---------------------------------------------------------------------------


# Code de 5 lignes pour les tests de citation.
FIVE_LINE_CODE = "import x\n\ndef f():\n    pass\n"


def test_propagate_forces_propagated_when_justification_cites_line_off_file() -> None:
    # I4 forces PROPAGATED on the off-file citation; the S18 gate then sees no
    # usage evidence (no usage_line/usage_explanation) and downgrades to
    # NOT_APPLICABLE — propagation now requires a proven usage site.
    payload = _success_payload(
        inheriteds=[
            _inherited_dict(
                status="neutralized",
                justification="ligne 42 sanitizes the input via html.escape",
            )
        ],
    )
    client = ScriptedLLMClient("scripted-m", [_resp(payload)])
    agent = PropagatorAgent(clients=[client])

    report = agent.propagate("src/api.py", FIVE_LINE_CODE, context_reports=[])

    [w] = report.vulnerabilities_inherited
    assert w.status is PropagationStatus.NOT_APPLICABLE
    assert w.justification.startswith("GATE_S18: ")
    assert "FALLBACK_I4: " in w.justification


def test_propagate_keeps_status_when_line_cited_is_in_file() -> None:
    payload = _success_payload(
        inheriteds=[
            _inherited_dict(
                status="neutralized",
                justification="ligne 3 sanitizes the input via html.escape",
            )
        ],
    )
    client = ScriptedLLMClient("scripted-m", [_resp(payload)])
    agent = PropagatorAgent(clients=[client])

    report = agent.propagate("src/api.py", FIVE_LINE_CODE, context_reports=[])

    [w] = report.vulnerabilities_inherited
    assert w.status is PropagationStatus.NEUTRALIZED
    assert not w.justification.startswith("FALLBACK_I4: ")


def test_propagate_keeps_status_when_no_line_cited() -> None:
    """No citation = no enforcement (spec only enforces on cited-line-off-file)."""
    payload = _success_payload(
        inheriteds=[
            _inherited_dict(
                status="neutralized",
                justification="The input is escaped before any HTML rendering.",
            )
        ],
    )
    client = ScriptedLLMClient("scripted-m", [_resp(payload)])
    agent = PropagatorAgent(clients=[client])

    report = agent.propagate("src/api.py", FIVE_LINE_CODE, context_reports=[])

    [w] = report.vulnerabilities_inherited
    assert w.status is PropagationStatus.NEUTRALIZED


def test_propagate_handles_colon_suffix_line_citation() -> None:
    """`file.py:N` citation with N off-file → I4 fires, then S18 gate downgrades.

    Amplified with an off-file citation and no usage evidence ends NOT_APPLICABLE.
    """
    payload = _success_payload(
        inheriteds=[
            _inherited_dict(
                status="amplified",
                justification="The vulnerability is exposed at api.py:99 unprotected.",
            )
        ],
    )
    client = ScriptedLLMClient("scripted-m", [_resp(payload)])
    agent = PropagatorAgent(clients=[client])

    report = agent.propagate("src/api.py", FIVE_LINE_CODE, context_reports=[])

    [w] = report.vulnerabilities_inherited
    assert w.status is PropagationStatus.NOT_APPLICABLE
    assert w.justification.startswith("GATE_S18: ")
    assert "FALLBACK_I4: " in w.justification


def test_propagate_does_not_double_prefix_fallback_marker() -> None:
    """Re-running the fallback on an already-prefixed justification must not double-prefix.

    The S18 gate then downgrades (no usage evidence) and prepends its own prefix,
    but the FALLBACK_I4 marker stays single.
    """
    payload = _success_payload(
        inheriteds=[
            _inherited_dict(
                status="neutralized",
                justification="FALLBACK_I4: ligne 99 sanitizes (already prefixed)",
            )
        ],
    )
    client = ScriptedLLMClient("scripted-m", [_resp(payload)])
    agent = PropagatorAgent(clients=[client])

    report = agent.propagate("src/api.py", FIVE_LINE_CODE, context_reports=[])

    [w] = report.vulnerabilities_inherited
    assert w.status is PropagationStatus.NOT_APPLICABLE
    assert w.justification.count("FALLBACK_I4: ") == 1
    assert w.justification.startswith("GATE_S18: ")
    assert w.justification.endswith("FALLBACK_I4: ligne 99 sanitizes (already prefixed)")


def test_gate_keeps_propagated_with_usage_evidence() -> None:
    """A propagated entry that names the symbol + usage site survives the gate."""
    inh = _inherited_dict(status="propagated")
    inh["vulnerable_symbol"] = "read_file_unsafe"
    inh["usage_line"] = 3
    inh["usage_explanation"] = "f() calls read_file_unsafe(path) with the raw user path on line 3."
    payload = _success_payload(inheriteds=[inh])
    client = ScriptedLLMClient("scripted-m", [_resp(payload)])
    agent = PropagatorAgent(clients=[client])

    report = agent.propagate("src/api.py", FIVE_LINE_CODE, context_reports=[])

    [w] = report.vulnerabilities_inherited
    assert w.status is PropagationStatus.PROPAGATED
    assert w.vulnerable_symbol == "read_file_unsafe"
    assert w.usage_line == 3


def test_gate_downgrades_propagated_without_usage_evidence() -> None:
    """A bare propagated entry (no symbol, no usage) is gated to NOT_APPLICABLE."""
    payload = _success_payload(
        inheriteds=[_inherited_dict(status="propagated", justification="Reachable from here.")]
    )
    client = ScriptedLLMClient("scripted-m", [_resp(payload)])
    agent = PropagatorAgent(clients=[client])

    report = agent.propagate("src/api.py", FIVE_LINE_CODE, context_reports=[])

    [w] = report.vulnerabilities_inherited
    assert w.status is PropagationStatus.NOT_APPLICABLE
    assert w.justification.startswith("GATE_S18: ")


# ---------------------------------------------------------------------------
# S19.7 — softened gate (usage_line alone OR symbol + short explanation)
# ---------------------------------------------------------------------------


def test_gate_accepts_usage_line_alone_without_symbol_S19_7() -> None:
    """S19.7 — A cited ``usage_line`` is mechanically verifiable and stands alone.

    Pre-S19.7 the gate required ``vulnerable_symbol`` non-empty; here we drop
    that requirement when the LLM provides a line number.
    """
    inh = _inherited_dict(status="propagated")
    inh["vulnerable_symbol"] = ""  # explicitly omitted by the LLM
    inh["usage_line"] = 3
    inh["usage_explanation"] = ""
    payload = _success_payload(inheriteds=[inh])
    client = ScriptedLLMClient("scripted-m", [_resp(payload)])
    agent = PropagatorAgent(clients=[client])

    report = agent.propagate("src/api.py", FIVE_LINE_CODE, context_reports=[])

    [w] = report.vulnerabilities_inherited
    assert w.status is PropagationStatus.PROPAGATED, (
        "S19.7: a cited usage_line must be enough to keep the propagation"
    )
    assert w.usage_line == 3
    assert not w.justification.startswith("GATE_S18: ")


def test_gate_accepts_short_explanation_with_symbol_S19_7() -> None:
    """S19.7 — A named symbol + a short explanation (≥ 5 chars) survives the gate.

    Pre-S19.7 the threshold was 10 chars; laconic LLMs (Gemini Flash) that
    answered with terse ``"uses f()"`` (9 chars) used to be wrongly downgraded.
    """
    inh = _inherited_dict(status="propagated")
    inh["vulnerable_symbol"] = "read_file_unsafe"
    inh["usage_line"] = None  # explicitly omitted
    inh["usage_explanation"] = "uses f()"  # 8 chars — below the old 10 threshold
    payload = _success_payload(inheriteds=[inh])
    client = ScriptedLLMClient("scripted-m", [_resp(payload)])
    agent = PropagatorAgent(clients=[client])

    report = agent.propagate("src/api.py", FIVE_LINE_CODE, context_reports=[])

    [w] = report.vulnerabilities_inherited
    assert w.status is PropagationStatus.PROPAGATED, (
        "S19.7: short usage_explanation (≥ 5 chars) plus named symbol must "
        "be enough to keep the propagation"
    )
    assert not w.justification.startswith("GATE_S18: ")


def test_gate_still_downgrades_when_no_evidence_at_all_S19_7() -> None:
    """S19.7 — Non-regression: with no symbol, no line, no explanation → downgrade.

    The whole point of the gate is to drop graph-reachability noise. S19.7
    softens but does not remove the gate.
    """
    inh = _inherited_dict(status="propagated", justification="Reachable from here.")
    inh["vulnerable_symbol"] = ""
    inh["usage_line"] = None
    inh["usage_explanation"] = ""
    payload = _success_payload(inheriteds=[inh])
    client = ScriptedLLMClient("scripted-m", [_resp(payload)])
    agent = PropagatorAgent(clients=[client])

    report = agent.propagate("src/api.py", FIVE_LINE_CODE, context_reports=[])

    [w] = report.vulnerabilities_inherited
    assert w.status is PropagationStatus.NOT_APPLICABLE
    assert w.justification.startswith("GATE_S18: ")


# ---------------------------------------------------------------------------
# Helper propagate_file
# ---------------------------------------------------------------------------


def test_propagate_file_reads_existing_file(tmp_path: Path) -> None:
    src = tmp_path / "api.py"
    src.write_text("MARKER_FILE_PROP = 1\n", encoding="utf-8")
    client = ScriptedLLMClient(
        "scripted-m",
        [_resp(_success_payload(file_path=str(src)))],
    )
    agent = PropagatorAgent(clients=[client])

    report = agent.propagate_file(src, context_reports=[])

    assert report.status is ReportStatus.SUCCESS
    assert report.file_path == str(src)
    assert "MARKER_FILE_PROP" in client.calls[0].user


def test_propagate_file_returns_error_on_missing_file(tmp_path: Path) -> None:
    missing = tmp_path / "does_not_exist.py"
    client = ScriptedLLMClient("scripted-m", [_resp(_success_payload())])
    agent = PropagatorAgent(clients=[client])

    report = agent.propagate_file(missing, context_reports=[])

    assert report.status is ReportStatus.ERROR
    assert "cannot read file" in report.error
    assert client.calls == []
