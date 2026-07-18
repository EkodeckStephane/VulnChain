"""Tests for Story S14.3 — viz.propagation_graph (graphe de propagation)."""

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
from vulnchain.parser.models import (
    Edge,
    FileNode,
    Language,
    ProjectGraph,
)
from vulnchain.viz import apply_theme, plot_propagation_graph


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
        sha256="b" * 64,
    )


def _project_graph_three_files() -> ProjectGraph:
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


def _dv(
    *,
    id_: str,
    source: str,
    cwe: str,
    paths: tuple[tuple[str, ...], ...],
    severity: Severity = Severity.HIGH,
) -> DetailedVulnerability:
    return DetailedVulnerability(
        id=id_,
        cwe_id=cwe,
        cwe_name="Synthetic",
        severity=severity,
        source_file=source,
        line=1,
        description="x" * 40,
        propagation_paths=paths,
        verification_procedure=(),
        remediation="patch",
    )


def _final_report_mixed() -> FinalReport:
    """3 vulnérabilités : 1 NEUTRALIZED (utils.py -> db.py),
    1 PROPAGATED (db.py -> api.py), 1 AMPLIFIED (utils.py -> db.py -> api.py)."""
    v_neut = _dv(
        id_="v1", source="utils.py", cwe="CWE-79",
        paths=(("utils.py", "db.py"),),
    )
    v_prop = _dv(
        id_="v2", source="db.py", cwe="CWE-89",
        paths=(("db.py", "api.py"),),
    )
    v_amp = _dv(
        id_="v3", source="utils.py", cwe="CWE-78",
        paths=(("utils.py", "db.py", "api.py"),),
    )
    detailed = [v_neut, v_prop, v_amp]
    return FinalReport(
        project_name="mixed",
        summary=Summary(
            total_vulnerabilities=len(detailed),
            by_severity={"high": 3},
            by_cwe={"CWE-79": 1, "CWE-89": 1, "CWE-78": 1},
        ),
        detailed_vulnerabilities=detailed,
        neutralized=[v_neut],
        amplified=[v_amp],
    )


def test_plot_propagation_graph_returns_axes_with_legend():
    fr = _final_report_mixed()
    g = _project_graph_three_files()
    ax = plot_propagation_graph(fr, g)
    assert "propagation" in ax.get_title().lower()
    legend = ax.get_legend()
    assert legend is not None
    # Légende doit lister les 4 statuts σ.
    labels = [t.get_text() for t in legend.get_texts()]
    for status in ("neutralized", "amplified", "propagated", "not_applicable"):
        assert status in labels


def test_plot_propagation_graph_empty_when_no_inherited_vulns():
    fr = FinalReport(
        project_name="empty",
        summary=Summary(total_vulnerabilities=0),
        detailed_vulnerabilities=[],
    )
    ax = plot_propagation_graph(fr)
    assert "Aucune propagation" in ax.get_title()
    # Même cas dégénéré expose la légende des statuts pour la cohérence visuelle.
    assert ax.get_legend() is not None


def test_plot_propagation_graph_ignores_single_node_paths():
    """Une vuln dont la seule propagation_path est de longueur 1 n'a jamais
    quitté son fichier source — ne doit pas générer d'arête."""
    v = _dv(
        id_="v0", source="utils.py", cwe="CWE-79",
        paths=(("utils.py",),),
    )
    fr = FinalReport(
        project_name="single",
        summary=Summary(
            total_vulnerabilities=1,
            by_severity={"high": 1},
            by_cwe={"CWE-79": 1},
        ),
        detailed_vulnerabilities=[v],
    )
    ax = plot_propagation_graph(fr)
    assert "Aucune propagation" in ax.get_title()


def test_plot_propagation_graph_works_without_project_graph_layout():
    """Sans ProjectGraph passé, le layout doit retomber sur spring_layout
    et ne pas lever d'exception."""
    fr = _final_report_mixed()
    ax = plot_propagation_graph(fr, graph=None)
    assert "propagation" in ax.get_title().lower()
