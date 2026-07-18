"""VulnChain visualization package — guide §5 figures.

Public API:

- :func:`apply_theme` — set matplotlib + seaborn theme (call once per kernel).
- :func:`save_figure` — write a figure as PNG/SVG (300 DPI).
- :func:`load_metrics_summary` — load ``metrics_summary.json`` from N6.
- :data:`MOCK_METRICS_SUMMARY` — fixture for tests and live demos.

Per-block plotting functions are added by stories S12.2–S12.6 and re-exported
from this module.
"""

from __future__ import annotations

from ._io import load_metrics_summary, save_figure
from ._theme import METHOD_ORDER, PALETTE, STATUS_COLORS, apply_theme
from .article_figures import (
    RunArtifacts,
    aggregate_status_counts,
    load_run_artifacts,
    plot_canonical_chain,
    plot_chain_size_distribution,
    plot_cost_vs_quality,
    plot_delta_f1_summary,
    plot_disagreement_matrix,
    plot_f1_cross_project,
    plot_pipeline_architecture,
    plot_status_distribution_aggregated,
)
from .code_graph import plot_project_graph
from .combined_graph import plot_combined_graph
from .cwe_struct import plot_cwe_distribution, plot_project_stats
from .f1_comparison import plot_delta_f1_heatmap, plot_f1_grouped_bar
from .fixtures import MOCK_METRICS_SUMMARY
from .ground_truth_graph import plot_code_graph_with_ground_truth
from .h2_distrib import plot_propagation_depth, plot_status_distribution
from .h3_decomp import plot_cost_latency, plot_e_decomposition, plot_e_score_box
from .overlay_graph import plot_code_graph_with_propagation
from .propagation_graph import plot_propagation_graph
from .roc_cm import plot_confusion_matrices, plot_roc_curves

__all__ = [
    "MOCK_METRICS_SUMMARY",
    "METHOD_ORDER",
    "PALETTE",
    "RunArtifacts",
    "STATUS_COLORS",
    "aggregate_status_counts",
    "apply_theme",
    "load_metrics_summary",
    "load_run_artifacts",
    "plot_canonical_chain",
    "plot_chain_size_distribution",
    "plot_confusion_matrices",
    "plot_cost_latency",
    "plot_cost_vs_quality",
    "plot_code_graph_with_ground_truth",
    "plot_code_graph_with_propagation",
    "plot_combined_graph",
    "plot_cwe_distribution",
    "plot_delta_f1_heatmap",
    "plot_delta_f1_summary",
    "plot_disagreement_matrix",
    "plot_e_decomposition",
    "plot_e_score_box",
    "plot_f1_cross_project",
    "plot_f1_grouped_bar",
    "plot_pipeline_architecture",
    "plot_project_graph",
    "plot_project_stats",
    "plot_propagation_depth",
    "plot_propagation_graph",
    "plot_roc_curves",
    "plot_status_distribution",
    "plot_status_distribution_aggregated",
    "save_figure",
]
