"""End-to-end tests for the full pipeline (Story S5.3).

Exercises ``ScanOrchestrator.run`` and the ``vulnchain scan`` CLI on the
real on-disk fixture ``tests/fixtures/py_simple`` (utils → service → main).
All LLM calls go through :class:`ScriptedLLMClient` — no network access.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from vulnchain import cli as cli_module
from vulnchain.agents import FinalReport, ScanOrchestrator
from vulnchain.cli import main
from vulnchain.llm.base import LLMResponse, TokenUsage
from vulnchain.llm.testing import ScriptedLLMClient

# ---------------------------------------------------------------------------
# Helpers (mirror tests/test_scan_orchestrator.py)
# ---------------------------------------------------------------------------


FIXTURE = Path(__file__).parent / "fixtures" / "py_simple"


def _local_report_json(file_path: str, *, with_vuln: bool = True) -> str:
    """Build a JSON LocalReport payload — LOW severity to skip Reporter LLM calls."""
    if with_vuln:
        vulns = [
            {
                "line": 10,
                "cwe_id": "CWE-89",
                "cwe_name": "SQL Injection",
                "severity": "low",
                "description": "Concatenation of user input into the SQL query.",
                "code_snippet": "execute(query)",
                "confidence": 0.5,
            }
        ]
    else:
        vulns = []
    return json.dumps(
        {
            "file_path": file_path,
            "vulnerabilities": vulns,
            "status": "success",
            "error": None,
        }
    )


def _propagated_report_json(file_path: str, *, with_vuln: bool = False) -> str:
    """Build a JSON PropagatedReport payload (no inherited vulns by default)."""
    locals_ = []
    if with_vuln:
        locals_ = [
            {
                "line": 5,
                "cwe_id": "CWE-22",
                "cwe_name": "Path Traversal",
                "severity": "low",
                "description": "Path concatenation without normalization at runtime.",
                "code_snippet": "open(path).read()",
                "confidence": 0.4,
            }
        ]
    return json.dumps(
        {
            "file_path": file_path,
            "vulnerabilities_local": locals_,
            "vulnerabilities_inherited": [],
            "status": "success",
            "error": None,
        }
    )


def _resp(content: str, model: str = "scripted-m") -> LLMResponse:
    return LLMResponse(
        content=content,
        model=model,
        usage=TokenUsage(input_tokens=10, output_tokens=20),
        cost_usd=0.0,
    )


def _scripted_responses_for_py_simple() -> list[LLMResponse]:
    """Union of Analyzer + Propagator on non-leaves (Story S19.3.1).

    Every file gets an Analyzer pass; non-leaves (service, main) get an
    additional Propagator pass whose locals are union-merged with the
    Analyzer's. Topo-order utils → service → main yields 5 calls:
    A(utils), A(service), P(service), A(main), P(main).

    History: S17.5 used the same 5 calls but DISCARDED the Propagator's
    locals (AUDIT-FIRST). S19.3 went down to 3 calls (propagator-only on
    non-leaves) but lost recall on alpha. S19.3.1 keeps the 5 calls AND
    union-merges the locals — best of both worlds.
    """
    return [
        _resp(_local_report_json("utils.py")),                         # A(utils) leaf
        _resp(_local_report_json("service.py")),                       # A(service) non-leaf
        _resp(_propagated_report_json("service.py", with_vuln=True)),  # P(service)
        _resp(_local_report_json("main.py")),                          # A(main) non-leaf
        _resp(_propagated_report_json("main.py", with_vuln=True)),     # P(main)
    ]


def _patch_clients(monkeypatch: pytest.MonkeyPatch, clients: list) -> None:
    monkeypatch.setattr(cli_module, "build_default_clients", lambda config: clients)


# ---------------------------------------------------------------------------
# API Python — direct ScanOrchestrator
# ---------------------------------------------------------------------------


def test_e2e_py_simple_full_pipeline_via_orchestrator() -> None:
    """utils → service → main: 3 Analyzers + 2 Propagators after S19.3.1."""
    client = ScriptedLLMClient("scripted-m", _scripted_responses_for_py_simple())
    orchestrator = ScanOrchestrator(clients=[client])

    final = orchestrator.run(path=FIXTURE, project_name="py_simple")

    assert isinstance(final, FinalReport)
    assert final.project_name == "py_simple"
    # 1 vuln from utils + 1 local from service + 1 local from main = 3
    # Each lives in a distinct file, so dedup keeps them separate.
    assert final.summary.total_vulnerabilities >= 1
    # 5 LLM calls after S19.3.1 (union of Analyzer + Propagator on non-leaves):
    # 3 Analyzer passes (utils, service, main) + 2 Propagator passes
    # (service, main). Was 3 under propagator-only S19.3 — reverted because
    # v6 alpha showed propagator-only loses recall.
    assert len(client.calls) == 5


def test_e2e_py_simple_topo_order_is_leaves_first() -> None:
    """utils.py (leaf) is analyzed first; service.py & main.py are analyzed then propagated."""
    client = ScriptedLLMClient("scripted-m", _scripted_responses_for_py_simple())
    orchestrator = ScanOrchestrator(clients=[client])

    orchestrator.run(path=FIXTURE, project_name="py_simple")

    assert len(client.calls) == 5
    # Call sequence after S19.3.1: A(utils), A(service), P(service), A(main), P(main).
    assert "PRIORITY CWEs" in client.calls[0].system  # Analyzer(utils) — leaf
    assert "PRIORITY CWEs" in client.calls[1].system  # Analyzer(service) — S19.3.1
    assert "## INPUT" in client.calls[2].system        # Propagator(service)
    assert "PRIORITY CWEs" in client.calls[3].system  # Analyzer(main) — S19.3.1
    assert "## INPUT" in client.calls[4].system        # Propagator(main)


# ---------------------------------------------------------------------------
# CLI — vulnchain scan via CliRunner
# ---------------------------------------------------------------------------


def test_e2e_cli_scan_py_simple_markdown(monkeypatch: pytest.MonkeyPatch) -> None:
    client = ScriptedLLMClient("scripted-m", _scripted_responses_for_py_simple())
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "scan",
            str(FIXTURE),
            "--project-name",
            "py_simple",
            "--no-cache",
        ],
    )

    assert result.exit_code == 0, result.output
    assert "# VulnChain — Final report" in result.output
    assert "py_simple" in result.output


def test_e2e_cli_scan_py_simple_json_parsable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    client = ScriptedLLMClient("scripted-m", _scripted_responses_for_py_simple())
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "scan",
            str(FIXTURE),
            "--project-name",
            "py_simple",
            "--format",
            "json",
            "--no-cache",
        ],
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["project_name"] == "py_simple"
    assert "summary" in payload
    assert "total_vulnerabilities" in payload["summary"]


# ---------------------------------------------------------------------------
# Determinism (P1)
# ---------------------------------------------------------------------------


def test_e2e_cli_scan_mode_iso_runs_end_to_end(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """S19.4 — `vulnchain scan --mode=iso` produces a FinalReport via Analyzer-only calls."""
    iso_responses = [
        _resp(_local_report_json("utils.py")),
        _resp(_local_report_json("service.py")),
        _resp(_local_report_json("main.py")),
    ]
    client = ScriptedLLMClient("scripted-m", iso_responses)
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "scan",
            str(FIXTURE),
            "--project-name",
            "py_simple",
            "--mode",
            "iso",
            "--no-cache",
        ],
    )

    assert result.exit_code == 0, result.output
    # 3 fichiers (utils, service, main) → 3 Analyzer calls, 0 Propagator.
    assert len(client.calls) == 3
    for call in client.calls:
        assert "PRIORITY CWEs" in call.system
        assert "## INPUT" not in call.system


def test_e2e_py_simple_is_deterministic() -> None:
    """Two identical runs produce strictly equal FinalReport JSON (P1)."""
    client_a = ScriptedLLMClient("scripted-m", _scripted_responses_for_py_simple())
    client_b = ScriptedLLMClient("scripted-m", _scripted_responses_for_py_simple())

    final_a = ScanOrchestrator(clients=[client_a]).run(
        path=FIXTURE, project_name="py_simple"
    )
    final_b = ScanOrchestrator(clients=[client_b]).run(
        path=FIXTURE, project_name="py_simple"
    )

    assert final_a.model_dump_json() == final_b.model_dump_json()
