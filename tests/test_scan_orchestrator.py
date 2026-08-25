"""Tests for vulnchain.agents.scan.ScanOrchestrator (Story S5.1)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from vulnchain.agents import (
    FinalReport,
    ScanOrchestrator,
)
from vulnchain.llm.base import LLMResponse, TokenUsage
from vulnchain.llm.testing import ScriptedLLMClient
from vulnchain.security_flow import (
    SecurityEdgeKind,
    SecurityFlowEdge,
    SecurityFlowGraph,
    SecurityFlowLocation,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _local_report_json(file_path: str, *, with_vuln: bool = True) -> str:
    """Build a JSON LocalReport payload — LOW severity to avoid Reporter LLM calls."""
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


def _make_project(tmp_path: Path, files: dict[str, str]) -> Path:
    """Create a project directory with the given files (relative_path → source)."""
    root = tmp_path / "project"
    root.mkdir()
    for rel, source in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(source, encoding="utf-8")
    return root


# ---------------------------------------------------------------------------
# Constructor
# ---------------------------------------------------------------------------


def test_orchestrator_requires_at_least_one_client() -> None:
    with pytest.raises(ValueError):
        ScanOrchestrator(clients=[])


# ---------------------------------------------------------------------------
# Pipeline complet
# ---------------------------------------------------------------------------


def test_run_on_simple_fixture_produces_final_report(tmp_path: Path) -> None:
    """Single-file project: 1 Analyzer call + 0 Verification (low severity)."""
    root = _make_project(
        tmp_path,
        {"a.py": "x = 1\n"},
    )
    client = ScriptedLLMClient(
        "scripted-m",
        [_resp(_local_report_json("a.py"))],
    )
    orchestrator = ScanOrchestrator(clients=[client])

    final = orchestrator.run(path=root, project_name="simple")

    assert isinstance(final, FinalReport)
    assert final.project_name == "simple"
    assert final.summary.total_vulnerabilities == 1
    # Exactly one LLM call: the Analyzer for a.py. Reporter Verification is
    # skipped because severity is low.
    assert len(client.calls) == 1


# ---------------------------------------------------------------------------
# Routing Analyzer / Propagator
# ---------------------------------------------------------------------------


def test_run_analyzes_leaves_and_propagates_nodes(tmp_path: Path) -> None:
    """leaf.py + caller.py: union of Analyzer + Propagator on non-leaves (Story S19.3.1).

    Every file gets an Analyzer pass. Non-leaves get an *additional* Propagator
    pass for the inherited classification + linkages — its locals are union-merged
    with the Analyzer's. So: 1 Analyzer(leaf) + 1 Analyzer(caller) + 1
    Propagator(caller) = **3 calls**.
    """
    root = _make_project(
        tmp_path,
        {
            "leaf.py": "def helper():\n    return 1\n",
            "caller.py": "from leaf import helper\n\nhelper()\n",
        },
    )
    client = ScriptedLLMClient(
        "scripted-m",
        [
            _resp(_local_report_json("leaf.py")),                          # Analyzer on leaf
            _resp(_local_report_json("caller.py")),                        # Analyzer on caller (S19.3.1)
            _resp(_propagated_report_json("caller.py", with_vuln=True)),   # Propagator on caller
        ],
    )
    orchestrator = ScanOrchestrator(clients=[client])

    final = orchestrator.run(path=root, project_name="two-files")

    assert final.summary.total_vulnerabilities >= 1
    # Exactly 3 LLM calls after S19.3.1: A(leaf), A(caller), P(caller).
    assert len(client.calls) == 3
    # Distinguish by system prompt: the analyzer prompt mentions
    # "## PRIORITY CWEs", the propagator prompt mentions "## INPUT".
    assert "PRIORITY CWEs" in client.calls[0].system   # Analyzer(leaf)
    assert "PRIORITY CWEs" in client.calls[1].system   # Analyzer(caller) — S19.3.1
    assert "## INPUT" in client.calls[2].system         # Propagator(caller)


def test_non_leaf_uses_both_analyzer_and_propagator(tmp_path: Path) -> None:
    """S19.3.1 — Non-leaf files invoke BOTH the Analyzer and the Propagator.

    Renamed from ``test_non_leaf_only_uses_propagator`` (S19.3): the v6
    measurements on webapp_alpha showed that propagator-only loses local
    recall, so we restored the Analyzer on non-leaves and union-merge the
    two local lists.
    """
    root = _make_project(
        tmp_path,
        {
            "leaf.py": "def helper():\n    return 1\n",
            "caller.py": "from leaf import helper\n\nhelper()\n",
        },
    )
    client = ScriptedLLMClient(
        "scripted-m",
        [
            _resp(_local_report_json("leaf.py")),
            _resp(_local_report_json("caller.py")),         # Analyzer on caller (S19.3.1)
            _resp(_propagated_report_json("caller.py")),    # Propagator on caller
        ],
    )
    orchestrator = ScanOrchestrator(clients=[client])
    orchestrator.run(path=root, project_name="non-leaf-union")

    # Calls 0..1: Analyzer (PRIORITY CWEs prompt). Call 2: Propagator (## INPUT).
    assert len(client.calls) == 3
    assert "PRIORITY CWEs" in client.calls[0].system   # A(leaf)
    assert "PRIORITY CWEs" in client.calls[1].system   # A(caller) — S19.3.1
    assert "## INPUT" in client.calls[2].system         # P(caller)


def test_propagator_only_local_is_dropped_S19_3_2(tmp_path: Path) -> None:
    """S19.3.2 — A vuln found ONLY by the Propagator must NOT survive in the report.

    Inverts the S19.3.1 contract: v6 measurements (alpha/epsilon/zeta) showed
    that Propagator-emitted locals add FPs that degrade VC precision below C2.
    S19.3.2 makes the Analyzer authoritative on locals; the Propagator's
    ``vulnerabilities_local`` are dropped silently.

    Fixture: the Analyzer finds no vuln on the non-leaf, the Propagator emits
    one. After S19.3.2 the final report must be empty.
    """
    root = _make_project(
        tmp_path,
        {
            "leaf.py": "def helper():\n    return 1\n",
            "caller.py": "from leaf import helper\n\nhelper()\n",
        },
    )
    client = ScriptedLLMClient(
        "scripted-m",
        [
            # Leaf Analyzer: no vuln.
            _resp(_local_report_json("leaf.py", with_vuln=False)),
            # Non-leaf Analyzer: also no vuln (so without S19.3.2 the
            # Propagator's local would have shown up).
            _resp(_local_report_json("caller.py", with_vuln=False)),
            # Non-leaf Propagator: emits one vuln in vulnerabilities_local.
            _resp(_propagated_report_json("caller.py", with_vuln=True)),
        ],
    )
    orchestrator = ScanOrchestrator(clients=[client])
    final = orchestrator.run(path=root, project_name="propagator-only-dropped")

    assert final.summary.total_vulnerabilities == 0, (
        "Story S19.3.2: a vuln emitted only by the Propagator's "
        "vulnerabilities_local MUST be dropped from the final report "
        "(Analyzer is authoritative on locals)"
    )


def test_non_leaf_keeps_only_analyzer_locals_S19_3_2(tmp_path: Path) -> None:
    """S19.3.2 — When both agents find a similar vuln, only the Analyzer's survives.

    Renamed from ``test_non_leaf_union_dedups_overlapping_locals_S19_3_1``.
    Under S19.3.1 it asserted a dedup-union; under S19.3.2 the assertion still
    holds (1 vuln in the final report) but for a different reason: only the
    Analyzer's entry is kept by construction, the Propagator's is dropped.
    """
    root = _make_project(
        tmp_path,
        {
            "leaf.py": "def helper():\n    return 1\n",
            "caller.py": "from leaf import helper\n\nhelper()\n",
        },
    )
    # Analyzer payload: 1 vuln CWE-89 at line 10 (default _local_report_json).
    analyzer_caller = _local_report_json("caller.py")
    # Propagator payload: also 1 local CWE-89 at line 11.
    propagator_caller = json.dumps(
        {
            "file_path": "caller.py",
            "vulnerabilities_local": [
                {
                    "line": 11,
                    "cwe_id": "CWE-89",
                    "cwe_name": "SQL Injection",
                    "severity": "low",
                    "description": "Propagator's local — dropped by S19.3.2.",
                    "code_snippet": "execute(query)",
                    "confidence": 0.5,
                }
            ],
            "vulnerabilities_inherited": [],
            "status": "success",
            "error": None,
        }
    )
    client = ScriptedLLMClient(
        "scripted-m",
        [
            _resp(_local_report_json("leaf.py", with_vuln=False)),
            _resp(analyzer_caller),
            _resp(propagator_caller),
        ],
    )
    orchestrator = ScanOrchestrator(clients=[client])
    final = orchestrator.run(path=root, project_name="analyzer-only-locals")

    assert final.summary.total_vulnerabilities == 1, (
        "S19.3.2: only the Analyzer's local is kept; the Propagator's local "
        "is dropped — final report holds exactly the Analyzer's findings"
    )
    # The surviving vuln is the Analyzer's (line 10), not the Propagator's (line 11).
    [dv] = final.detailed_vulnerabilities
    assert dv.line == 10, (
        f"Expected Analyzer's entry (line 10); got line {dv.line}"
    )


# ---------------------------------------------------------------------------
# Empty / invalid inputs
# ---------------------------------------------------------------------------


def test_run_on_empty_project_returns_warning_report(tmp_path: Path) -> None:
    """A directory with no Python/JS files yields a warnings-only FinalReport."""
    root = tmp_path / "empty"
    root.mkdir()
    client = ScriptedLLMClient("scripted-m", [])
    orchestrator = ScanOrchestrator(clients=[client])

    final = orchestrator.run(path=root, project_name="empty")

    assert final.summary.total_vulnerabilities == 0
    assert "Aucun fichier source trouvé" in final.warnings
    assert client.calls == []


def test_run_rejects_empty_project_name(tmp_path: Path) -> None:
    root = _make_project(tmp_path, {"a.py": "x = 1\n"})
    client = ScriptedLLMClient("scripted-m", [])
    orchestrator = ScanOrchestrator(clients=[client])
    with pytest.raises(ValueError):
        orchestrator.run(path=root, project_name="")


def test_run_rejects_nonexistent_path(tmp_path: Path) -> None:
    client = ScriptedLLMClient("scripted-m", [])
    orchestrator = ScanOrchestrator(clients=[client])
    with pytest.raises(ValueError):
        orchestrator.run(
            path=tmp_path / "no_such_directory",
            project_name="nope",
        )


def test_run_rejects_path_that_is_a_file(tmp_path: Path) -> None:
    client = ScriptedLLMClient("scripted-m", [])
    orchestrator = ScanOrchestrator(clients=[client])
    f = tmp_path / "single.py"
    f.write_text("x = 1\n", encoding="utf-8")
    with pytest.raises(ValueError):
        orchestrator.run(path=f, project_name="oops")


# ---------------------------------------------------------------------------
# I3 preservation
# ---------------------------------------------------------------------------


def test_run_preserves_all_files_in_reports(tmp_path: Path) -> None:
    """3 leaves, 0 dependencies → 3 Analyzer calls, 3 reports flow into Reporter."""
    root = _make_project(
        tmp_path,
        {
            "a.py": "x = 1\n",
            "b.py": "y = 2\n",
            "c.py": "z = 3\n",
        },
    )
    client = ScriptedLLMClient(
        "scripted-m",
        [
            _resp(_local_report_json("a.py")),
            _resp(_local_report_json("b.py")),
            _resp(_local_report_json("c.py")),
        ],
    )
    orchestrator = ScanOrchestrator(clients=[client])

    final = orchestrator.run(path=root, project_name="three-leaves")

    assert len(client.calls) == 3
    # Each LocalReport produced 1 vulnerability (low severity, no dedup
    # because each one is in a distinct file).
    assert final.summary.total_vulnerabilities == 3


# ---------------------------------------------------------------------------
# Exposition
# ---------------------------------------------------------------------------


def test_scan_orchestrator_exports_via_agents_package() -> None:
    from vulnchain import agents

    assert hasattr(agents, "ScanOrchestrator")
    assert "ScanOrchestrator" in agents.__all__


# ---------------------------------------------------------------------------
# S19.4 — mode={iso, prop}
# ---------------------------------------------------------------------------


def test_run_mode_iso_uses_only_analyzer(tmp_path: Path) -> None:
    """S19.4 — In iso mode, every file (leaf or not) is sent to the Analyzer.

    No Propagator call must occur — that's the C2 baseline by construction.
    """
    root = _make_project(
        tmp_path,
        {
            "leaf.py": "def helper():\n    return 1\n",
            "caller.py": "from leaf import helper\n\nhelper()\n",
        },
    )
    client = ScriptedLLMClient(
        "scripted-m",
        [
            _resp(_local_report_json("leaf.py")),
            _resp(_local_report_json("caller.py")),
        ],
    )
    orchestrator = ScanOrchestrator(clients=[client])

    final = orchestrator.run(path=root, project_name="iso-mode", mode="iso")

    assert len(client.calls) == 2, "iso mode = 2 Analyzer calls (no Propagator)"
    for call in client.calls:
        assert "PRIORITY CWEs" in call.system, (
            "iso mode must use the Analyzer prompt everywhere"
        )
        assert "## INPUT" not in call.system, (
            "iso mode must NEVER invoke the Propagator"
        )
    # Each file contributed one vuln (CWE-89 from _local_report_json).
    assert final.summary.total_vulnerabilities == 2


def test_run_mode_iso_produces_no_inheritance(tmp_path: Path) -> None:
    """S19.4 — iso mode produces no inherited statuses → no neutralized/amplified."""
    root = _make_project(
        tmp_path,
        {
            "leaf.py": "def helper():\n    return 1\n",
            "caller.py": "from leaf import helper\n\nhelper()\n",
        },
    )
    client = ScriptedLLMClient(
        "scripted-m",
        [
            _resp(_local_report_json("leaf.py")),
            _resp(_local_report_json("caller.py")),
        ],
    )
    orchestrator = ScanOrchestrator(clients=[client])
    final = orchestrator.run(path=root, project_name="iso-no-inheritance", mode="iso")

    assert final.neutralized == []
    assert final.amplified == []


def test_run_mode_prop_is_default(tmp_path: Path) -> None:
    """S19.4 — Without an explicit mode, behaviour is the S19.3.1 union pipeline."""
    root = _make_project(
        tmp_path,
        {
            "leaf.py": "def helper():\n    return 1\n",
            "caller.py": "from leaf import helper\n\nhelper()\n",
        },
    )
    client = ScriptedLLMClient(
        "scripted-m",
        [
            _resp(_local_report_json("leaf.py")),
            _resp(_local_report_json("caller.py")),         # Analyzer non-leaf (S19.3.1)
            _resp(_propagated_report_json("caller.py")),    # Propagator non-leaf
        ],
    )
    orchestrator = ScanOrchestrator(clients=[client])
    orchestrator.run(path=root, project_name="prop-default")  # no mode= passed

    # Sanity: A(leaf) + A(caller) + P(caller) — the S19.3.1 default after the
    # propagator-only attempt was reverted following v6 alpha measurements.
    assert len(client.calls) == 3
    assert "PRIORITY CWEs" in client.calls[0].system  # A(leaf)
    assert "PRIORITY CWEs" in client.calls[1].system  # A(caller)
    assert "## INPUT" in client.calls[2].system        # P(caller)


def test_run_rejects_invalid_mode(tmp_path: Path) -> None:
    """S19.4 — Unknown mode value is a ValueError, never a silent fallback."""
    root = _make_project(tmp_path, {"a.py": "x = 1\n"})
    client = ScriptedLLMClient("scripted-m", [])
    orchestrator = ScanOrchestrator(clients=[client])
    with pytest.raises(ValueError, match="mode"):
        orchestrator.run(path=root, project_name="bad-mode", mode="foo")


def test_run_flow_requires_typed_security_evidence(tmp_path: Path) -> None:
    root = _make_project(tmp_path, {"a.py": "x = 1\n"})
    orchestrator = ScanOrchestrator(clients=[ScriptedLLMClient("scripted-m", [])])

    with pytest.raises(ValueError, match="requires a SecurityFlowGraph"):
        orchestrator.run(path=root, project_name="missing-flow", mode="flow")


def test_run_flow_propagates_without_an_import_edge(tmp_path: Path) -> None:
    """V14.2 — typed flow connects files beyond the parser import graph."""

    root = _make_project(
        tmp_path,
        {
            "a_source.py": "def read_id():\n    return request.args['id']\n",
            "z_sink.py": "def lookup(value):\n    return execute(value)\n",
        },
    )
    flow = SecurityFlowGraph(
        provider="codeql",
        edges=(
            SecurityFlowEdge(
                source=SecurityFlowLocation(
                    file="a_source.py", line=2, symbol="read_id"
                ),
                target=SecurityFlowLocation(file="z_sink.py", line=2, symbol="execute"),
                kind=SecurityEdgeKind.TAINT,
                provider="codeql",
                rule_id="py/sql-injection",
                cwe_ids=("CWE-89",),
                path_id="r0:q0:f0:t0",
            ),
        ),
    )
    propagated = json.dumps(
        {
            "file_path": "z_sink.py",
            "vulnerabilities_local": [],
            "vulnerabilities_inherited": [
                {
                    "original": json.loads(_local_report_json("a_source.py"))[
                        "vulnerabilities"
                    ][0],
                    "source_file": "a_source.py",
                    "status": "propagated",
                    "justification": "Line 2 sends the value to execute.",
                    "propagation_path": ["a_source.py", "z_sink.py"],
                    "vulnerable_symbol": "read_id",
                    "usage_line": 2,
                    "usage_explanation": "Line 2 passes the source value into execute.",
                    "confidence": 0.9,
                }
            ],
            "linkages": [],
            "status": "success",
            "error": None,
        }
    )
    client = ScriptedLLMClient(
        "scripted-m",
        [
            _resp(_local_report_json("a_source.py")),
            _resp(_local_report_json("z_sink.py", with_vuln=False)),
            _resp(propagated),
        ],
    )
    observed: list[tuple[str, str]] = []

    final = ScanOrchestrator(clients=[client]).run(
        root,
        "typed-flow",
        mode="flow",
        security_flow=flow,
        on_report=lambda path, report: observed.append((path, type(report).__name__)),
    )

    assert len(client.calls) == 3
    propagator_request = client.calls[2]
    assert "[V1]" in propagator_request.user
    assert "[F1] TAINT" in propagator_request.user
    assert "a_source.py:2 (read_id)" in propagator_request.user
    assert observed == [
        ("a_source.py", "LocalReport"),
        ("z_sink.py", "PropagatedReport"),
    ]
    [finding] = final.detailed_vulnerabilities
    assert finding.propagation_paths == (
        ("a_source.py",),
        ("a_source.py", "z_sink.py"),
    )


# ---------------------------------------------------------------------------
# S20.3 — LocalAuditor: verify low-confidence local vulns
# ---------------------------------------------------------------------------


def _local_report_two_vulns(file_path: str) -> str:
    """Payload with 2 vulns: one low-conf CWE-89 and one high-conf CWE-79."""
    return json.dumps(
        {
            "file_path": file_path,
            "vulnerabilities": [
                {
                    "line": 10,
                    "cwe_id": "CWE-89",
                    "cwe_name": "SQL Injection",
                    "severity": "low",
                    "description": "Low-confidence finding — should be audited.",
                    "code_snippet": "cursor.execute(query)",
                    "confidence": 0.4,
                },
                {
                    "line": 20,
                    "cwe_id": "CWE-79",
                    "cwe_name": "XSS",
                    "severity": "low",
                    "description": "High-confidence finding — should bypass audit.",
                    "code_snippet": "render(data)",
                    "confidence": 0.9,
                },
            ],
            "status": "success",
            "error": None,
        }
    )


def test_audit_low_confidence_keeps_only_confirmed_S20_3(tmp_path: Path) -> None:
    """S20.3 — verify_low_confidence=0.7 drops low-conf vulns rejected by the auditor.

    Fixture: a single file with 2 vulns (conf 0.4 + conf 0.9). The scripted
    LLM answers ``confirmed=false`` on the audit call. Expected: only the
    conf 0.9 vuln survives.
    """
    root = _make_project(tmp_path, {"a.py": "x = 1\n"})
    audit_reject = json.dumps({
        "confirmed": False,
        "reasoning": "False positive: this code uses a parameterised query.",
    })
    client = ScriptedLLMClient(
        "scripted-m",
        [
            _resp(_local_report_two_vulns("a.py")),  # Analyzer call (the file is a leaf)
            _resp(audit_reject),                      # Auditor call on the low-conf vuln
        ],
    )
    orchestrator = ScanOrchestrator(clients=[client])

    final = orchestrator.run(
        path=root,
        project_name="audit-test",
        verify_low_confidence=0.7,
    )

    # Only the conf=0.9 (CWE-79) survives.
    assert final.summary.total_vulnerabilities == 1, (
        "S20.3: the low-conf vuln rejected by the auditor must be dropped"
    )
    [dv] = final.detailed_vulnerabilities
    assert dv.cwe_id == "CWE-79"


def test_propagator_locals_threshold_keeps_high_confidence_S21_4(tmp_path: Path) -> None:
    """S21.4 — propagator_local_threshold=0.9 reintroduces high-conf Propagator locals.

    Fixture: leaf + caller. The Analyzer on caller finds nothing. The Propagator
    emits one local CWE-89 at line 30 with confidence=0.95 (above threshold) AND
    one CWE-78 at line 50 with confidence=0.6 (below threshold). With
    threshold=0.9: only CWE-89 should survive in the final report.
    """
    root = _make_project(
        tmp_path,
        {
            "leaf.py": "def helper():\n    return 1\n",
            "caller.py": "from leaf import helper\n\nhelper()\n",
        },
    )
    # Analyzer caller: empty
    analyzer_caller = _local_report_json("caller.py", with_vuln=False)
    # Propagator caller: 2 locals (one high conf, one low conf), no inherited
    propagator_caller = json.dumps(
        {
            "file_path": "caller.py",
            "vulnerabilities_local": [
                {
                    "line": 30,
                    "cwe_id": "CWE-89",
                    "cwe_name": "SQL Injection",
                    "severity": "high",
                    "description": "High-confidence context-aware finding (≥ threshold).",
                    "code_snippet": "execute(q)",
                    "confidence": 0.95,
                },
                {
                    "line": 50,
                    "cwe_id": "CWE-78",
                    "cwe_name": "Command Injection",
                    "severity": "high",
                    "description": "Low-confidence finding (< threshold, must be dropped).",
                    "code_snippet": "os.system(x)",
                    "confidence": 0.6,
                },
            ],
            "vulnerabilities_inherited": [],
            "status": "success",
            "error": None,
        }
    )
    client = ScriptedLLMClient(
        "scripted-m",
        [
            _resp(_local_report_json("leaf.py", with_vuln=False)),  # A(leaf)
            _resp(analyzer_caller),                                  # A(caller) empty
            _resp(propagator_caller),                                # P(caller) 2 locals
        ],
    )
    orchestrator = ScanOrchestrator(clients=[client])
    final = orchestrator.run(
        path=root,
        project_name="threshold-test",
        propagator_local_threshold=0.9,
    )

    cwes = {dv.cwe_id for dv in final.detailed_vulnerabilities}
    assert "CWE-89" in cwes, "High-confidence (0.95) Propagator local must survive"
    assert "CWE-78" not in cwes, "Low-confidence (0.6) Propagator local must be dropped"


def test_propagator_locals_threshold_default_drops_all_S21_4(tmp_path: Path) -> None:
    """S21.4 — default threshold (1.01) drops ALL Propagator locals (S19.3.2 behaviour)."""
    root = _make_project(
        tmp_path,
        {
            "leaf.py": "def helper():\n    return 1\n",
            "caller.py": "from leaf import helper\n\nhelper()\n",
        },
    )
    propagator_caller = json.dumps(
        {
            "file_path": "caller.py",
            "vulnerabilities_local": [
                {
                    "line": 30,
                    "cwe_id": "CWE-89",
                    "cwe_name": "SQL Injection",
                    "severity": "high",
                    "description": "Even at confidence 1.0, default threshold (1.01) drops it.",
                    "code_snippet": "execute(q)",
                    "confidence": 1.0,
                },
            ],
            "vulnerabilities_inherited": [],
            "status": "success",
            "error": None,
        }
    )
    client = ScriptedLLMClient(
        "scripted-m",
        [
            _resp(_local_report_json("leaf.py", with_vuln=False)),
            _resp(_local_report_json("caller.py", with_vuln=False)),
            _resp(propagator_caller),
        ],
    )
    orchestrator = ScanOrchestrator(clients=[client])
    final = orchestrator.run(path=root, project_name="default-threshold")  # no override
    # Default 1.01: nothing from Propagator survives → 0 vulns total
    assert final.summary.total_vulnerabilities == 0


def test_audit_low_confidence_off_by_default_S20_3(tmp_path: Path) -> None:
    """S20.3 — When verify_low_confidence is None, no audit call happens."""
    root = _make_project(tmp_path, {"a.py": "x = 1\n"})
    client = ScriptedLLMClient(
        "scripted-m",
        [_resp(_local_report_two_vulns("a.py"))],  # only the Analyzer call
    )
    orchestrator = ScanOrchestrator(clients=[client])

    final = orchestrator.run(path=root, project_name="no-audit")

    # Both vulns survive — no audit triggered.
    assert final.summary.total_vulnerabilities == 2
    assert len(client.calls) == 1, "No audit call when verify_low_confidence=None"
