"""Tests S14.6 — figure combinée code + propagation."""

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
from vulnchain.viz import apply_theme, plot_combined_graph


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


def _graph_three() -> ProjectGraph:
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


def _final_with_propagation() -> FinalReport:
    v = DetailedVulnerability(
        id="cwe-89-db-1",
        cwe_id="CWE-89",
        cwe_name="SQL Injection",
        severity=Severity.HIGH,
        source_file="db.py",
        line=10,
        description="x" * 30,
        propagation_paths=(("db.py", "api.py"),),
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


def test_combined_returns_figure_with_two_axes_and_suptitle():
    fig = plot_combined_graph(_graph_three(), _final_with_propagation())
    # GridSpec creates 2 axes.
    assert len(fig.axes) == 2, f"expected 2 axes, got {len(fig.axes)}"
    sup = fig._suptitle.get_text() if fig._suptitle is not None else ""
    assert "architecture" in sup.lower()
    assert "propagation" in sup.lower()


def test_combined_handles_no_propagation_without_crash():
    fig = plot_combined_graph(_graph_three(), _final_no_propagation())
    assert len(fig.axes) == 2
    bottom = fig.axes[1]
    # The propagation sub-axis must display the dégénéré placeholder.
    assert "aucune propagation" in bottom.get_title().lower()


def test_combined_uses_explicit_project_name_in_suptitle():
    fig = plot_combined_graph(
        _graph_three(), _final_with_propagation(), project_name="myproj"
    )
    sup = fig._suptitle.get_text() if fig._suptitle is not None else ""
    assert "myproj" in sup
