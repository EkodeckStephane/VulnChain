"""Tests for Story S14.3 — viz.code_graph (graphe de représentation du code)."""

from __future__ import annotations

from pathlib import Path

import matplotlib.pyplot as plt
import pytest

from vulnchain.parser.models import (
    Edge,
    FileNode,
    Language,
    ProjectGraph,
    StronglyConnectedComponent,
    SuperNode,
)
from vulnchain.viz import apply_theme, plot_project_graph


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


def _toy_graph(*, with_cycle: bool = False) -> ProjectGraph:
    """Three-file DAG: api.py -> db.py -> utils.py (optionnellement avec un SCC)."""
    api = _file_node("api.py")
    db = _file_node("db.py")
    utils = _file_node("utils.py")
    nodes: list[FileNode | SuperNode] = [api, db, utils]
    edges = [
        Edge(source="api.py", target="db.py"),
        Edge(source="db.py", target="utils.py"),
    ]
    cycles: list[StronglyConnectedComponent] = []
    if with_cycle:
        scc = SuperNode(
            super_id="scc#1",
            members=("api.py", "db.py"),
            language=Language.PYTHON,
        )
        nodes = [scc, utils]
        edges = [Edge(source="scc#1", target="utils.py")]
        cycles = [
            StronglyConnectedComponent(
                members=("api.py", "db.py"),
                super_id="scc#1",
            )
        ]
    topo = ["utils.py", "scc#1"] if with_cycle else ["utils.py", "db.py", "api.py"]
    projection = (
        {"api.py": "scc#1", "db.py": "scc#1", "utils.py": "utils.py"}
        if with_cycle
        else {n: n for n in ("api.py", "db.py", "utils.py")}
    )
    return ProjectGraph(
        root=Path("/tmp"),
        files=[api, db, utils],
        nodes=nodes,
        edges=edges,
        topo_order=topo,
        cycles=cycles,
        unresolved=[],
        projection=projection,
    )


def test_plot_project_graph_returns_axes_with_nodes_and_edges():
    g = _toy_graph()
    ax = plot_project_graph(g)
    assert "dépendances" in ax.get_title().lower()
    assert len(ax.collections) >= 1


def test_plot_project_graph_empty_graph_does_not_crash():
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
    ax = plot_project_graph(empty)
    assert "Aucun fichier" in ax.get_title()


def test_plot_project_graph_marks_scc_nodes_with_cycle_color():
    g = _toy_graph(with_cycle=True)
    ax = plot_project_graph(g)
    # The cycle SCC entry should be in the legend.
    legend = ax.get_legend()
    assert legend is not None
    labels = [t.get_text() for t in legend.get_texts()]
    assert any("cycle" in lbl.lower() or "scc" in lbl.lower() for lbl in labels)


def test_plot_project_graph_truncates_with_warning_when_too_large():
    # Use connected nodes so the isolated-node filter does not drop them
    # before the truncation check fires.
    files = [_file_node(f"mod_{i}.py") for i in range(5)]
    edges = [
        Edge(source=f"mod_{i}.py", target=f"mod_{i + 1}.py")
        for i in range(4)
    ]
    g = ProjectGraph(
        root=Path("/tmp"),
        files=files,
        nodes=files,
        edges=edges,
        topo_order=[f.relative_path for f in reversed(files)],
        cycles=[],
        unresolved=[],
        projection={f.relative_path: f.relative_path for f in files},
    )
    with pytest.warns(UserWarning, match="truncating"):
        plot_project_graph(g, max_nodes=2, exclude_patterns=())
