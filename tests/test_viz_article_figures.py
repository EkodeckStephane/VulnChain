"""Tests de fumée pour viz.article_figures (Story S23.1)."""

from __future__ import annotations

from pathlib import Path

import matplotlib.pyplot as plt
import pytest

from vulnchain.eval.test_data_ground_truth import TestDataGroundTruth, TestDataVuln
from vulnchain.parser.models import Edge, FileNode, Language, ProjectGraph
from vulnchain.viz import (
    apply_theme,
    plot_canonical_chain,
    plot_chain_size_distribution,
    plot_delta_f1_summary,
    plot_disagreement_matrix,
    plot_f1_cross_project,
    plot_pipeline_architecture,
)


@pytest.fixture(autouse=True)
def _theme():
    apply_theme()
    yield
    plt.close("all")


def _toy_graph() -> ProjectGraph:
    files = [
        FileNode(
            path=Path("/tmp") / rel,
            relative_path=rel,
            language=Language.PYTHON,
            size_bytes=10,
            sha256="a" * 64,
        )
        for rel in ("a.py", "b.py", "c.py")
    ]
    return ProjectGraph(
        files=files,
        nodes=files,
        edges=[Edge(source="a.py", target="b.py"),
               Edge(source="b.py", target="c.py")],
        topo_order=("c.py", "b.py", "a.py"),
        cycles=(),
        unresolved=(),
        projection={"a.py": "a.py", "b.py": "b.py", "c.py": "c.py"},
        root=Path("/tmp/toy"),
    )


def _toy_gt() -> TestDataGroundTruth:
    return TestDataGroundTruth(
        project="webapp_toy",
        source_url="https://example.com",
        stack=("Python",),
        vulns=(
            TestDataVuln(
                id="V01", name="SQLi", category="A03",
                cwes=("CWE-89",), severity="high",
                files=("webapp_toy/a.py", "webapp_toy/b.py"),
                h1=True, h2=True, h3=False,
            ),
            TestDataVuln(
                id="V02", name="config", category="A05",
                cwes=("CWE-489",), severity="medium",
                files=("webapp_toy/c.py",),
                h1=True, h2=False, h3=False,
            ),
        ),
    )


def _toy_metrics() -> dict[str, dict]:
    """Minimal h1_metrics structure for 1 project."""
    return {
        "webapp_toy": {
            "n_truth_h1": 2,
            "n_analyzed_files": 3,
            "metrics_by_method": {
                "C1_SAST": {"f1": 0.4, "precision": 0.5, "recall": 0.33, "tp": 1, "fp": 1, "fn": 1},
                "C2_LLM_isolated": {"f1": 0.5, "precision": 0.5, "recall": 0.5, "tp": 1, "fp": 1, "fn": 1},
                "C3_LLM_raw_context": {"f1": 0.4, "precision": 0.33, "recall": 0.5, "tp": 1, "fp": 2, "fn": 1},
                "VulnChain": {"f1": 0.67, "precision": 1.0, "recall": 0.5, "tp": 1, "fp": 0, "fn": 1},
            },
        }
    }


def test_plot_chain_size_distribution_returns_axes():
    gt = _toy_gt()
    ax = plot_chain_size_distribution([gt])
    assert ax is not None
    title = ax.get_title()
    assert "ground truth" in title.lower() or "vulnérabilités" in title.lower()


def test_plot_pipeline_architecture_renders_4_agents():
    ax = plot_pipeline_architecture()
    assert ax is not None
    # Le titre mentionne l'architecture
    assert "VulnChain" in ax.get_title() or "Architecture" in ax.get_title()


def test_plot_canonical_chain_auto_picks_h2():
    """Quand vuln_id n'est pas fourni, la fonction sélectionne la plus longue."""
    ax = plot_canonical_chain(_toy_graph(), _toy_gt())
    assert ax is not None
    # V01 (2 fichiers, h2) doit être sélectionnée plutôt que V02 (1 fichier)
    assert "V01" in ax.get_title() or "SQLi" in ax.get_title()


def test_plot_f1_cross_project_with_holdout():
    metrics = _toy_metrics()
    ax = plot_f1_cross_project(metrics, holdout_projects=["webapp_toy"])
    assert ax is not None
    # Légende des méthodes présente
    legend = ax.get_legend()
    assert legend is not None
    texts = [t.get_text() for t in legend.get_texts()]
    assert any("VulnChain" in t for t in texts)


def test_plot_delta_f1_summary_shows_threshold_line():
    metrics = _toy_metrics()
    ax = plot_delta_f1_summary(metrics)
    assert ax is not None
    legend = ax.get_legend()
    assert legend is not None
    texts = [t.get_text() for t in legend.get_texts()]
    # Le seuil H1 (+0.15) doit apparaître en légende
    assert any("0.15" in t or "Seuil" in t for t in texts)


def test_plot_disagreement_matrix_aggregates_tp_fp_fn():
    metrics = _toy_metrics()
    ax = plot_disagreement_matrix(metrics)
    assert ax is not None
    # Les barres sont visibles
    assert len(ax.patches) >= 6  # 3 catégories × 2 méthodes
