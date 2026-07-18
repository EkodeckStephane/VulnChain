"""Tests S14.7 — overlay des parcours de propagation sur le graphe de code."""

from __future__ import annotations

from pathlib import Path

import matplotlib.pyplot as plt
import pytest

from vulnchain.agents.models import (
    DetailedVulnerability,
    FinalReport,
    Severity,
    Summary,
)
from vulnchain.parser.models import Edge, FileNode, Language, ProjectGraph
from vulnchain.viz import apply_theme, plot_code_graph_with_propagation


@pytest.fixture(autouse=True)
def _theme():
    apply_theme()
    yield
    plt.close("all")


def _file_node(rel: str) -> FileNode:
    return FileNode(
        path=Path("/tmp") / rel,
        relative_path=rel,
        language=Language.PYTHON,
        size_bytes=10,
        sha256="a" * 64,
    )


def _graph_chain() -> ProjectGraph:
    """3-file linear chain api.py → db.py → utils.py (api imports db, db imports utils)."""
    files = [_file_node(f) for f in ("api.py", "db.py", "utils.py")]
    return ProjectGraph(
        root=Path("/tmp"),
        files=files,
        nodes=files,
        edges=[
            Edge(source="api.py", target="db.py"),
            Edge(source="db.py", target="utils.py"),
        ],
        topo_order=["utils.py", "db.py", "api.py"],
        cycles=[],
        unresolved=[],
        projection={f.relative_path: f.relative_path for f in files},
    )


def _final_with_one_propagation() -> FinalReport:
    v = DetailedVulnerability(
        id="cwe-89-utils-1",
        cwe_id="CWE-89",
        cwe_name="SQL Injection",
        severity=Severity.HIGH,
        source_file="utils.py",
        line=10,
        description="x" * 30,
        propagation_paths=(("utils.py", "db.py"),),
        verification_procedure=(),
        remediation="patch",
    )
    return FinalReport(
        project_name="toy",
        summary=Summary(total_vulnerabilities=1, by_severity={"high": 1}, by_cwe={"CWE-89": 1}),
        detailed_vulnerabilities=[v],
    )


def _final_no_propagation() -> FinalReport:
    return FinalReport(
        project_name="empty",
        summary=Summary(total_vulnerabilities=0),
        detailed_vulnerabilities=[],
    )


def test_overlay_returns_axes_with_legend_and_title():
    ax = plot_code_graph_with_propagation(
        _graph_chain(), _final_with_one_propagation(), use_graphviz=False,
    )
    title = ax.get_title().lower()
    assert "architecture" in title
    assert "propagation" in title
    legend = ax.get_legend()
    assert legend is not None
    labels = [t.get_text() for t in legend.get_texts()]
    # Must include source/relay and propagation status entries.
    assert any("source" in lbl.lower() for lbl in labels)
    assert any("propagated" in lbl.lower() or "σ" in lbl for lbl in labels)


def test_overlay_handles_no_propagation():
    ax = plot_code_graph_with_propagation(
        _graph_chain(), _final_no_propagation(), use_graphviz=False,
    )
    # The architecture is still drawn (all 3 nodes visible) but the
    # title says no propagation observed.
    assert "aucune propagation" in ax.get_title().lower()


def test_overlay_handles_empty_graph():
    empty = ProjectGraph(
        root=Path("/tmp"),
        files=[],
        nodes=[],
        edges=[],
        topo_order=[],
        cycles=[],
        unresolved=[],
        projection={},
    )
    ax = plot_code_graph_with_propagation(
        empty, _final_no_propagation(), use_graphviz=False,
    )
    assert "aucun fichier" in ax.get_title().lower()
