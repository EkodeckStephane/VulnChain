"""Tests for vulnchain.agents.reporter (Story S4.7)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from vulnchain.agents import (
    InheritedVuln,
    LocalReport,
    PropagatedReport,
    PropagationStatus,
    ReporterAgent,
    ReportStatus,
    Severity,
    Vulnerability,
)
from vulnchain.llm.base import LLMResponse, LLMUnavailable, TokenUsage
from vulnchain.llm.testing import ScriptedLLMClient
from vulnchain.parser.models import (
    Edge,
    FileNode,
    Language,
    ProjectGraph,
)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


_SHA = "0" * 64


def _file(rel: str) -> FileNode:
    return FileNode(
        path=Path("/tmp/project") / rel,
        relative_path=rel,
        language=Language.PYTHON,
        size_bytes=10,
        sha256=_SHA,
    )


def _empty_graph(files: list[FileNode] | None = None) -> ProjectGraph:
    files = files or []
    return ProjectGraph(
        root=Path("/tmp/project"),
        files=files,
        nodes=list(files),
        edges=[],
        topo_order=[f.node_id for f in files],
        cycles=[],
        unresolved=[],
        projection={f.relative_path: f.node_id for f in files},
    )


def _graph_with_edge(u_rel: str, v_rel: str) -> ProjectGraph:
    u, v = _file(u_rel), _file(v_rel)
    return ProjectGraph(
        root=Path("/tmp/project"),
        files=[u, v],
        nodes=[u, v],
        edges=[Edge(source=u_rel, target=v_rel)],
        topo_order=[v_rel, u_rel],
        cycles=[],
        unresolved=[],
        projection={u_rel: u_rel, v_rel: v_rel},
    )


def _vuln(
    *,
    line: int = 12,
    cwe: str = "CWE-89",
    severity: Severity = Severity.HIGH,
) -> Vulnerability:
    return Vulnerability(
        line=line,
        cwe_id=cwe,
        cwe_name="SQL Injection",
        severity=severity,
        description="User input concatenated directly into the SQL query.",
        code_snippet='execute(f"SELECT * FROM u WHERE id={uid}")',
        confidence=0.9,
    )


def _local(file_path: str, vulns: list[Vulnerability]) -> LocalReport:
    return LocalReport(file_path=file_path, vulnerabilities=vulns)


def _verification_response(
    *,
    steps: tuple[str, ...] = (
        "Step 1: launch the application and confirm it runs locally.",
        "Step 2: send a malicious payload that exploits the input.",
        "Step 3: observe the unexpected SQL error in the response.",
    ),
    model: str = "scripted-m",
) -> LLMResponse:
    payload = json.dumps({"steps": list(steps)})
    return LLMResponse(
        content=payload,
        model=model,
        usage=TokenUsage(input_tokens=10, output_tokens=20),
        cost_usd=0.0,
    )


# ---------------------------------------------------------------------------
# Constructor
# ---------------------------------------------------------------------------


def test_reporter_requires_at_least_one_client() -> None:
    with pytest.raises(ValueError):
        ReporterAgent(clients=[])


# ---------------------------------------------------------------------------
# Empty / error-only projects
# ---------------------------------------------------------------------------


def test_report_empty_dict_returns_empty_final_report() -> None:
    client = ScriptedLLMClient("scripted-m", [])
    agent = ReporterAgent(clients=[client])

    final = agent.report(reports={}, graph=_empty_graph(), project_name="Empty")

    assert final.summary.total_vulnerabilities == 0
    assert final.warnings == ["Aucun fichier source trouvé"]
    assert final.detailed_vulnerabilities == []
    assert client.calls == []


def test_report_only_error_reports_returns_empty() -> None:
    error_report = LocalReport(
        file_path="src/x.py",
        vulnerabilities=[],
        status=ReportStatus.ERROR,
        error="LLM down",
    )
    client = ScriptedLLMClient("scripted-m", [])
    agent = ReporterAgent(clients=[client])

    final = agent.report(
        reports={"src/x.py": error_report},
        graph=_empty_graph([_file("src/x.py")]),
        project_name="X",
    )

    assert final.summary.total_vulnerabilities == 0
    assert final.warnings == ["Aucun fichier source trouvé"]
    assert client.calls == []


# ---------------------------------------------------------------------------
# Severity gate
# ---------------------------------------------------------------------------


def test_report_with_low_severity_skips_llm() -> None:
    src = _file("src/util.py")
    report = _local("src/util.py", [_vuln(severity=Severity.LOW)])
    client = ScriptedLLMClient("scripted-m", [])
    agent = ReporterAgent(clients=[client])

    final = agent.report(
        reports={"src/util.py": report},
        graph=_empty_graph([src]),
        project_name="X",
    )

    assert client.calls == []
    [dv] = final.detailed_vulnerabilities
    assert dv.verification_procedure == ()


def test_report_calls_llm_for_high_severity() -> None:
    src = _file("src/db.py")
    report = _local("src/db.py", [_vuln(severity=Severity.HIGH)])
    client = ScriptedLLMClient("scripted-m", [_verification_response()])
    agent = ReporterAgent(clients=[client])

    final = agent.report(
        reports={"src/db.py": report},
        graph=_empty_graph([src]),
        project_name="X",
    )

    [dv] = final.detailed_vulnerabilities
    assert len(dv.verification_procedure) == 3
    assert "launch" in dv.verification_procedure[0].lower()


def test_report_calls_llm_only_for_critical_and_high() -> None:
    files = [_file(f"src/v_{s.value}.py") for s in Severity]
    reports = {
        f"src/v_{s.value}.py": _local(
            f"src/v_{s.value}.py",
            [_vuln(severity=s, cwe=f"CWE-{i + 10}", line=10 + i)],
        )
        for i, s in enumerate(Severity)
    }
    client = ScriptedLLMClient(
        "scripted-m",
        [_verification_response(), _verification_response()],
    )
    agent = ReporterAgent(clients=[client])

    final = agent.report(
        reports=reports,
        graph=_empty_graph(files),
        project_name="X",
    )

    assert len(client.calls) == 2
    assert final.summary.total_vulnerabilities == 4


def test_report_falls_back_to_empty_procedure_on_llm_error() -> None:
    src = _file("src/db.py")
    report = _local("src/db.py", [_vuln(severity=Severity.CRITICAL)])
    client = ScriptedLLMClient("scripted-m", [LLMUnavailable("no key")])
    agent = ReporterAgent(clients=[client])

    final = agent.report(
        reports={"src/db.py": report},
        graph=_empty_graph([src]),
        project_name="X",
    )

    [dv] = final.detailed_vulnerabilities
    assert dv.verification_procedure == ()
    assert any(
        "Verification LLM call failed" in w and "CWE-89" in w
        for w in final.warnings
    )


# ---------------------------------------------------------------------------
# Lexicographic sort
# ---------------------------------------------------------------------------


def test_report_sorts_by_severity_desc_then_paths_desc_then_file_asc() -> None:
    """4 distinct vulns; after sort: critical first, then high (more paths first),
    then medium and low. Files alphabetical only as last tie-breaker."""
    files = [
        _file("src/a.py"),
        _file("src/b.py"),
        _file("src/c.py"),
        _file("src/d.py"),
    ]
    reports = {
        "src/a.py": _local("src/a.py", [_vuln(cwe="CWE-22", severity=Severity.LOW, line=1)]),
        "src/b.py": _local("src/b.py", [_vuln(cwe="CWE-79", severity=Severity.HIGH, line=2)]),
        "src/c.py": _local("src/c.py", [_vuln(cwe="CWE-78", severity=Severity.CRITICAL, line=3)]),
        "src/d.py": _local("src/d.py", [_vuln(cwe="CWE-89", severity=Severity.MEDIUM, line=4)]),
    }
    client = ScriptedLLMClient(
        "scripted-m",
        [_verification_response(), _verification_response()],
    )
    agent = ReporterAgent(clients=[client])

    final = agent.report(
        reports=reports,
        graph=_empty_graph(files),
        project_name="X",
    )

    severities = [dv.severity for dv in final.detailed_vulnerabilities]
    assert severities == [
        Severity.CRITICAL,
        Severity.HIGH,
        Severity.MEDIUM,
        Severity.LOW,
    ]


# ---------------------------------------------------------------------------
# N / A projections
# ---------------------------------------------------------------------------


def _propagated_with_inherited(
    file_path: str,
    *,
    status: PropagationStatus,
) -> PropagatedReport:
    inherited = InheritedVuln(
        original=_vuln(line=4, cwe="CWE-22"),
        source_file="src/leaf.py",
        status=status,
        justification="Reachable via the wrapper function below.",
        propagation_path=("src/leaf.py", file_path),
        confidence=0.7,
    )
    return PropagatedReport(
        file_path=file_path,
        vulnerabilities_local=[],
        vulnerabilities_inherited=[inherited],
    )


def test_report_neutralized_projection_includes_only_clusters_with_status() -> None:
    leaf = _file("src/leaf.py")
    api = _file("src/api.py")
    reports = {
        "src/api.py": _propagated_with_inherited(
            "src/api.py",
            status=PropagationStatus.NEUTRALIZED,
        ),
    }
    client = ScriptedLLMClient("scripted-m", [])
    agent = ReporterAgent(clients=[client])

    final = agent.report(
        reports=reports,
        graph=_empty_graph([leaf, api]),
        project_name="X",
    )

    assert len(final.neutralized) == 1
    assert final.amplified == []


def test_report_amplified_projection_works_symmetrically() -> None:
    leaf = _file("src/leaf.py")
    api = _file("src/api.py")
    reports = {
        "src/api.py": _propagated_with_inherited(
            "src/api.py",
            status=PropagationStatus.AMPLIFIED,
        ),
    }
    client = ScriptedLLMClient("scripted-m", [])
    agent = ReporterAgent(clients=[client])

    final = agent.report(
        reports=reports,
        graph=_empty_graph([leaf, api]),
        project_name="X",
    )

    assert final.neutralized == []
    assert len(final.amplified) == 1


def test_report_n_and_a_can_overlap() -> None:
    """A cluster aggregating two reports — one NEUTRALIZED, one AMPLIFIED —
    yields a vulnerability that appears in both projections."""
    leaf = _file("src/leaf.py")
    a, b = _file("src/a.py"), _file("src/b.py")
    reports = {
        "src/a.py": _propagated_with_inherited(
            "src/a.py", status=PropagationStatus.NEUTRALIZED
        ),
        "src/b.py": _propagated_with_inherited(
            "src/b.py", status=PropagationStatus.AMPLIFIED
        ),
    }
    client = ScriptedLLMClient("scripted-m", [])
    agent = ReporterAgent(clients=[client])

    final = agent.report(
        reports=reports,
        graph=_empty_graph([leaf, a, b]),
        project_name="X",
    )

    # Same cluster (CWE-22 from src/leaf.py, line 4) — single DV.
    assert final.summary.total_vulnerabilities == 1
    assert len(final.neutralized) == 1
    assert len(final.amplified) == 1
    assert final.neutralized[0].id == final.amplified[0].id


# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------


def test_report_summary_counts_match_detailed() -> None:
    files = [_file("src/a.py"), _file("src/b.py")]
    reports = {
        "src/a.py": _local("src/a.py", [_vuln(severity=Severity.LOW, cwe="CWE-22")]),
        "src/b.py": _local("src/b.py", [_vuln(severity=Severity.LOW, cwe="CWE-89")]),
    }
    client = ScriptedLLMClient("scripted-m", [])
    agent = ReporterAgent(clients=[client])

    final = agent.report(
        reports=reports,
        graph=_empty_graph(files),
        project_name="X",
    )

    assert final.summary.total_vulnerabilities == 2
    assert final.summary.by_severity == {"low": 2}
    assert final.summary.by_cwe == {"CWE-22": 1, "CWE-89": 1}


# ---------------------------------------------------------------------------
# Mermaid graph
# ---------------------------------------------------------------------------


def test_report_graph_visualization_produced_when_edges() -> None:
    graph = _graph_with_edge("src/a.py", "src/b.py")
    reports = {
        "src/a.py": _local("src/a.py", [_vuln(severity=Severity.LOW, line=1)]),
    }
    client = ScriptedLLMClient("scripted-m", [])
    agent = ReporterAgent(clients=[client])

    final = agent.report(reports=reports, graph=graph, project_name="X")

    assert final.graph_visualization.startswith("graph TD;")
    assert "-->" in final.graph_visualization


def test_report_graph_visualization_empty_when_no_edges() -> None:
    src = _file("src/x.py")
    reports = {
        "src/x.py": _local("src/x.py", [_vuln(severity=Severity.LOW, line=1)]),
    }
    client = ScriptedLLMClient("scripted-m", [])
    agent = ReporterAgent(clients=[client])

    final = agent.report(
        reports=reports, graph=_empty_graph([src]), project_name="X"
    )

    assert final.graph_visualization == ""


# ---------------------------------------------------------------------------
# Stable IDs
# ---------------------------------------------------------------------------


def test_report_id_format_is_kebab_case() -> None:
    src = _file("src/db.py")
    report = _local("src/db.py", [_vuln(severity=Severity.LOW)])
    client = ScriptedLLMClient("scripted-m", [])
    agent = ReporterAgent(clients=[client])

    final = agent.report(
        reports={"src/db.py": report},
        graph=_empty_graph([src]),
        project_name="X",
    )

    [dv] = final.detailed_vulnerabilities
    assert re.match(r"^cwe-\d+-[a-z0-9_]+-\d+(-\d+)?$", dv.id), dv.id


# ---------------------------------------------------------------------------
# Exposition
# ---------------------------------------------------------------------------


def test_reporter_exports_via_agents_package() -> None:
    from vulnchain import agents

    assert hasattr(agents, "ReporterAgent")
    assert "ReporterAgent" in agents.__all__
