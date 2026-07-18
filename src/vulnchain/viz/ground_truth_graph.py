"""Code graph with the **ground-truth vulnerabilities** overlaid.

Sister to :mod:`vulnchain.viz.overlay_graph` (which shows what VulnChain
**detected**), this view shows what the human-annotated ground truth says is
**actually** vulnerable in the project. Both figures use the same architecture
layout so the reader can compare side by side:

- Where the **real** vulnerabilities live (this figure)
- Where VulnChain managed to **catch** them (the overlay figure)

Each ground-truth vulnerability is rendered as a node ring (red = H1-only,
purple = H2 with import chain). Each H2 chain in the ground truth becomes a
thick red edge connecting the chained files. When a ``FinalReport`` is
provided, nodes are also coloured by detection status (✓ true positive,
✗ false negative); when omitted, the figure is purely descriptive of the
ground truth.

The implementation mirrors :func:`vulnchain.viz.overlay_graph.plot_code_graph_with_propagation`
in structure (same layout, same labelling, same exclusion patterns) so the
two figures are visually consistent.
"""

from __future__ import annotations

import fnmatch
import warnings
from pathlib import Path

import matplotlib.pyplot as plt
import networkx as nx
from matplotlib.axes import Axes
from matplotlib.lines import Line2D

from ..agents.models import FinalReport
from ..eval.test_data_ground_truth import TestDataGroundTruth
from ..parser.models import ProjectGraph, SuperNode
from ._layout import build_disambiguated_labels, compute_positions
from ._theme import apply_theme

_MAX_NODES_DEFAULT = 300
_DEFAULT_EXCLUDE_PATTERNS: tuple[str, ...] = (
    "*/migrations/*",
    "*/__pycache__/*",
    "*/node_modules/*",
    "*/site-packages/*",
)

# Idle nodes (no GT vuln, no detection).
_COLOR_IDLE_HUB = "#bdc7d4"
_COLOR_IDLE_INNER = "#dbe2eb"
_COLOR_IDLE_LEAF = "#eef2f7"
_COLOR_SCC = "#ff7f0e"

# Ground-truth markers (the "reality" layer).
_COLOR_GT_H1_ONLY = "#d62728"      # red — H1-only vulns
_COLOR_GT_H2 = "#9467bd"           # purple — H2 vulns (inter-file chain)
_COLOR_GT_EDGE = "#d62728"         # red — H2 chain edges

# Detection-status overlays (when a FinalReport is supplied).
_COLOR_TP = "#2ca02c"              # green — true positive
_COLOR_FN = "#000000"              # black — false negative
_COLOR_FP = "#ff7f0e"              # orange — false positive (VC detected but no GT)

_COLOR_IMPORT_EDGE = "#aab4be"
_COLOR_NODE_EDGE = "#0a1a2a"
_COLOR_LABEL_BG = "#ffffff"


def plot_code_graph_with_ground_truth(
    graph: ProjectGraph,
    ground_truth: TestDataGroundTruth,
    *,
    final_report: FinalReport | None = None,
    output_path: Path | str | None = None,
    max_nodes: int = _MAX_NODES_DEFAULT,
    exclude_patterns: tuple[str, ...] = _DEFAULT_EXCLUDE_PATTERNS,
    title: str | None = None,
    figsize: tuple[float, float] = (16.0, 12.0),
) -> Axes:
    """Render the architecture with ground-truth vulnerabilities highlighted.

    Parameters
    ----------
    graph:
        The ``ProjectGraph`` produced by the Parser (architecture layout).
    ground_truth:
        The parsed test_data ground truth for this project.
    final_report:
        Optional VulnChain ``FinalReport``. When provided, each ground-truth
        vulnerability is coloured by detection status (TP/FN); detected
        vulnerabilities outside the ground truth become FP markers. Omit to
        get a purely descriptive view of the ground truth.
    output_path:
        Optional path. When set, the figure is saved as PNG **and** SVG
        (``output_path.with_suffix(".png")`` and ``.svg``).
    max_nodes:
        Cap on visualised nodes — large projects (delta = 488 files) are
        truncated to the first ``max_nodes`` of the reverse-topological
        order. The ground-truth vulns are guaranteed to be included if their
        file is in the graph.
    exclude_patterns:
        Glob patterns for files to drop before drawing (default: migrations,
        caches, vendored deps).
    title:
        Custom subtitle. Defaults to a one-line summary
        ``"Ground truth — N H1 vulns, M H2 chains"``.
    figsize:
        Matplotlib figure size (inches).

    Returns
    -------
    Axes
        The matplotlib Axes the figure was drawn on (useful for tests).
    """
    apply_theme()

    # 1. Pre-filter the graph against the exclusion patterns.
    relpaths = _excluded_paths(graph, exclude_patterns)
    visible_nodes = [
        n
        for n in graph.nodes
        if _node_relpath(n) not in relpaths
    ]
    if len(visible_nodes) > max_nodes:
        warnings.warn(
            f"plot_ground_truth_graph: truncating from {len(visible_nodes)} to "
            f"{max_nodes} nodes — ground-truth vulns may fall outside the kept set.",
            stacklevel=2,
        )
        visible_nodes = visible_nodes[:max_nodes]

    visible_ids = {_node_id(n) for n in visible_nodes}
    visible_relpaths = {_node_relpath(n) for n in visible_nodes}

    # 2. Build the networkx skeleton (architecture).
    nx_graph = nx.DiGraph()
    for n in visible_nodes:
        nx_graph.add_node(_node_id(n))
    for e in graph.edges:
        if e.source in visible_ids and e.target in visible_ids:
            nx_graph.add_edge(e.source, e.target)

    # 3. Index ground-truth vulnerabilities by file relpath.
    gt_files_h1: dict[str, list] = {}  # relpath → list of TestDataVuln (H1 only)
    gt_files_h2: dict[str, list] = {}  # relpath → list of TestDataVuln (with H2)
    h2_chains: list[tuple[str, ...]] = []  # tuples of relpaths for each H2 vuln

    for v in ground_truth.vulns:
        if not v.h1:
            continue
        files = [
            f
            for f in v.files_relative_to_project(ground_truth.project)
            if f in visible_relpaths
        ]
        if not files:
            continue
        bucket = gt_files_h2 if v.h2 else gt_files_h1
        for f in files:
            bucket.setdefault(f, []).append(v)
        if v.h2 and len(files) >= 2:
            h2_chains.append(tuple(files))

    # 4. Detection status (TP/FN/FP) when a FinalReport is supplied.
    tp_files: set[str] = set()
    fn_files: set[str] = set()
    fp_files: set[str] = set()
    if final_report is not None:
        detected_files = {
            dv.source_file for dv in final_report.detailed_vulnerabilities
        }
        gt_files_all = set(gt_files_h1) | set(gt_files_h2)
        tp_files = gt_files_all & detected_files
        fn_files = gt_files_all - detected_files
        fp_files = (detected_files - gt_files_all) & visible_relpaths

    # 5. Layout — reuse the overlay layout helpers for visual consistency.
    positions, _backend = compute_positions(nx_graph)
    labels = build_disambiguated_labels([_node_id(n) for n in visible_nodes])

    # 6. Draw.
    fig, ax = plt.subplots(figsize=figsize)
    ax.set_axis_off()

    _draw_import_edges(ax, nx_graph, positions)
    _draw_h2_chain_edges(ax, h2_chains, positions, visible_relpaths)
    _draw_nodes(
        ax,
        visible_nodes,
        positions,
        gt_files_h1=gt_files_h1,
        gt_files_h2=gt_files_h2,
        tp_files=tp_files,
        fn_files=fn_files,
        fp_files=fp_files,
        with_detection=(final_report is not None),
    )
    _draw_labels(ax, visible_nodes, positions, labels)
    _draw_legend(ax, with_detection=(final_report is not None))

    if title is None:
        n_h1 = sum(len(vs) for vs in gt_files_h1.values()) + sum(
            len(vs) for vs in gt_files_h2.values()
        )
        n_h2 = len(h2_chains)
        title = (
            f"Ground truth — {n_h1} vulnérabilité(s) H1 réparties sur "
            f"{len(gt_files_h1) + len(gt_files_h2)} fichier(s), "
            f"{n_h2} chaîne(s) H2"
        )
        if final_report is not None:
            title += (
                f"\nVulnChain : {len(tp_files)} TP, {len(fn_files)} FN, "
                f"{len(fp_files)} FP (au niveau fichier)"
            )
    ax.set_title(title, fontsize=11)

    if output_path is not None:
        output_path = Path(output_path).with_suffix("")
        fig.savefig(output_path.with_suffix(".png"), dpi=150, bbox_inches="tight")
        fig.savefig(output_path.with_suffix(".svg"), bbox_inches="tight")

    return ax


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _node_id(node) -> str:
    return node.node_id


def _node_relpath(node) -> str:
    if isinstance(node, SuperNode):
        # SuperNode has no single relpath; expose the first member as the
        # canonical entry for matching with GT (the contracted file).
        return node.members[0] if node.members else node.super_id
    return node.relative_path


def _excluded_paths(
    graph: ProjectGraph, patterns: tuple[str, ...]
) -> set[str]:
    """Return the relpaths of every node matching at least one glob."""
    excluded: set[str] = set()
    for n in graph.nodes:
        rel = _node_relpath(n)
        for pat in patterns:
            if fnmatch.fnmatch(rel, pat):
                excluded.add(rel)
                break
    return excluded


def _draw_import_edges(ax: Axes, nx_graph: nx.DiGraph, positions: dict) -> None:
    nx.draw_networkx_edges(
        nx_graph,
        positions,
        ax=ax,
        edge_color=_COLOR_IMPORT_EDGE,
        width=0.4,
        alpha=0.35,
        arrows=False,
    )


def _draw_h2_chain_edges(
    ax: Axes,
    chains: list[tuple[str, ...]],
    positions: dict,
    visible_relpaths: set[str],
) -> None:
    """Draw a red curved edge between consecutive files of each H2 chain."""
    for chain in chains:
        for i in range(len(chain) - 1):
            src = chain[i]
            dst = chain[i + 1]
            if src not in visible_relpaths or dst not in visible_relpaths:
                continue
            # positions are keyed by node_id, which equals relative_path for
            # FileNode entries — exactly what we need.
            if src not in positions or dst not in positions:
                continue
            x0, y0 = positions[src]
            x1, y1 = positions[dst]
            ax.annotate(
                "",
                xy=(x1, y1),
                xytext=(x0, y0),
                arrowprops={
                    "arrowstyle": "-|>",
                    "color": _COLOR_GT_EDGE,
                    "lw": 2.0,
                    "connectionstyle": "arc3,rad=0.18",
                    "alpha": 0.85,
                },
                zorder=2.5,
            )


def _draw_nodes(
    ax: Axes,
    nodes,
    positions: dict,
    *,
    gt_files_h1: dict[str, list],
    gt_files_h2: dict[str, list],
    tp_files: set[str],
    fn_files: set[str],
    fp_files: set[str],
    with_detection: bool,
) -> None:
    for node in nodes:
        nid = _node_id(node)
        if nid not in positions:
            continue
        x, y = positions[nid]
        relpath = _node_relpath(node)

        # Pick face colour: GT layer first, then idle.
        if isinstance(node, SuperNode):
            face = _COLOR_SCC
            size = 220
        elif relpath in gt_files_h2:
            face = _COLOR_GT_H2
            size = 260
        elif relpath in gt_files_h1:
            face = _COLOR_GT_H1_ONLY
            size = 240
        elif with_detection and relpath in fp_files:
            face = _COLOR_FP
            size = 180
        else:
            # Idle file — size by degree.
            face = _COLOR_IDLE_INNER
            size = 100

        # Pick edge colour: TP/FN ring overlay if detection is active.
        if with_detection:
            if relpath in tp_files:
                edge_color = _COLOR_TP
                edge_width = 2.6
            elif relpath in fn_files:
                edge_color = _COLOR_FN
                edge_width = 2.4
            elif relpath in fp_files:
                edge_color = _COLOR_FP
                edge_width = 1.8
            else:
                edge_color = _COLOR_NODE_EDGE
                edge_width = 0.6
        else:
            edge_color = _COLOR_NODE_EDGE
            edge_width = 0.9 if (relpath in gt_files_h1 or relpath in gt_files_h2) else 0.4

        ax.scatter(
            [x],
            [y],
            s=size,
            c=face,
            edgecolors=edge_color,
            linewidths=edge_width,
            zorder=3,
        )


def _draw_labels(ax: Axes, nodes, positions: dict, labels: dict[str, str]) -> None:
    # Only label highlighted nodes (GT or detected) to keep the figure
    # readable on bigger projects.
    for n in nodes:
        nid = _node_id(n)
        if nid not in positions:
            continue
        label = labels.get(nid, "")
        if not label:
            continue
        x, y = positions[nid]
        ax.text(
            x,
            y - 0.06,
            label,
            ha="center",
            va="top",
            fontsize=6.5,
            bbox={
                "boxstyle": "round,pad=0.2",
                "fc": _COLOR_LABEL_BG,
                "ec": "none",
                "alpha": 0.85,
            },
            zorder=4,
        )


def _draw_legend(ax: Axes, *, with_detection: bool) -> None:
    handles = [
        Line2D(
            [0], [0], marker="o", color="w",
            markerfacecolor=_COLOR_GT_H1_ONLY, markersize=10,
            label="GT — vulnérabilité H1 (intra-fichier)",
            markeredgecolor=_COLOR_NODE_EDGE,
        ),
        Line2D(
            [0], [0], marker="o", color="w",
            markerfacecolor=_COLOR_GT_H2, markersize=10,
            label="GT — vulnérabilité H2 (chaîne inter-fichiers)",
            markeredgecolor=_COLOR_NODE_EDGE,
        ),
        Line2D(
            [0], [0], color=_COLOR_GT_EDGE, lw=2.0,
            label="GT — chaîne H2 (import)",
        ),
    ]
    if with_detection:
        handles.extend(
            [
                Line2D(
                    [0], [0], marker="o", color="w",
                    markerfacecolor="white", markeredgecolor=_COLOR_TP,
                    markersize=10, markeredgewidth=2,
                    label="VC — vrai positif (anneau vert)",
                ),
                Line2D(
                    [0], [0], marker="o", color="w",
                    markerfacecolor="white", markeredgecolor=_COLOR_FN,
                    markersize=10, markeredgewidth=2,
                    label="VC — manqué (anneau noir)",
                ),
                Line2D(
                    [0], [0], marker="o", color="w",
                    markerfacecolor=_COLOR_FP, markeredgecolor=_COLOR_FP,
                    markersize=9,
                    label="VC — faux positif",
                ),
            ]
        )
    handles.append(
        Line2D(
            [0], [0], marker="o", color="w",
            markerfacecolor=_COLOR_IDLE_INNER, markersize=8,
            label="Fichier sans vulnérabilité",
            markeredgecolor=_COLOR_NODE_EDGE,
        )
    )
    ax.legend(
        handles=handles,
        loc="upper right",
        fontsize=7.5,
        framealpha=0.92,
        title="Légende",
        title_fontsize=8,
    )


__all__ = ["plot_code_graph_with_ground_truth"]
