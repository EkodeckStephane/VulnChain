"""Render the propagation / atténuation sub-graph (Story S14.3 / S14.7).

The figure complements the **code-graph** view by colouring each edge
with the propagation status σ that the Propagator agent attached to
each inherited vulnerability traversing it. Both views share the same
layout pipeline (``viz._layout``): Graphviz ``dot`` when available,
Sugiyama barycenter fallback otherwise.

Data sources
------------

- ``FinalReport.detailed_vulnerabilities[*].propagation_paths`` —
  observed paths Π for each consolidated vulnerability.
- ``FinalReport.neutralized`` and ``FinalReport.amplified`` — sub-projections
  by status. Vulnerabilities that appear in ``detailed_vulnerabilities``
  but **not** in either projection are treated as ``PROPAGATED``. A
  vulnerability that never propagates beyond its source file (no
  multi-step path) is ignored — this graph only shows actual edges of
  propagation.
"""

from __future__ import annotations

from collections import Counter

import matplotlib.pyplot as plt
import networkx as nx
from matplotlib.axes import Axes
from matplotlib.lines import Line2D

from ..agents.models import FinalReport
from ..parser.models import ProjectGraph
from ._layout import build_disambiguated_labels, compute_positions
from ._theme import STATUS_COLORS, apply_theme

# Status keys in display order (used for the legend).
_STATUS_KEYS: tuple[str, ...] = ("neutralized", "amplified", "propagated", "not_applicable")

_COLOR_NODE_EDGE = "#0a1a2a"
_COLOR_LABEL_BG = "#ffffff"
_COLOR_SOURCE = "#fcbf49"     # vuln source files (where it originated)
_COLOR_RELAY = "#cfd6dd"      # relay files (touched but not source)


def plot_propagation_graph(
    final_report: FinalReport,
    graph: ProjectGraph | None = None,
    *,
    ax: Axes | None = None,
    figsize: tuple[float, float] | None = None,
    show_labels: bool | None = None,
    use_graphviz: bool = True,
) -> Axes:
    """Render the propagation sub-graph for ``final_report``.

    Parameters
    ----------
    final_report:
        Consolidated report emitted by the Reporter agent (spec §6.5).
    graph:
        Optional ``ProjectGraph`` — kept for API parity with the previous
        signature. The actual layout is delegated to
        :func:`vulnchain.viz._layout.compute_positions`.
    ax:
        Matplotlib ``Axes`` to draw on. A new figure sized to the sub-graph
        dimensions is created when ``None``.
    figsize:
        Override the automatic figure size.
    show_labels:
        ``True`` always labels nodes, ``False`` never. ``None`` (default)
        labels when ≤ 60 visible nodes.
    use_graphviz:
        When ``True`` (default) and Graphviz ``dot`` is installed, the
        layout is delegated to it; otherwise a manual Sugiyama layout
        kicks in. Force ``False`` to disable Graphviz in tests.

    Notes
    -----
    Edge colour convention (cf. ``_theme.STATUS_COLORS``):

    - **green**  — NEUTRALIZED (vulnerability stopped by the consumer).
    - **red**    — AMPLIFIED (consumer worsened the impact).
    - **orange** — PROPAGATED (still exploitable downstream).
    - **grey**   — NOT_APPLICABLE (irrelevant to the consumer).

    Edge thickness is proportional to the number of vulnerabilities
    crossing the edge; multi-status edges use the **majority** status
    colour.
    """
    del graph  # accepted for backwards-compat; layout is self-contained.

    apply_theme()

    # ------- 1. Classify each detailed vulnerability by status -----------
    neutralized_ids = {v.id for v in final_report.neutralized}
    amplified_ids = {v.id for v in final_report.amplified}

    def status_of(vuln_id: str) -> str:
        if vuln_id in neutralized_ids and vuln_id in amplified_ids:
            return "propagated"
        if vuln_id in neutralized_ids:
            return "neutralized"
        if vuln_id in amplified_ids:
            return "amplified"
        return "propagated"

    # ------- 2. Walk every propagation path, collect edges --------------
    edge_status_counts: dict[tuple[str, str], Counter] = {}
    touched_files: set[str] = set()
    for v in final_report.detailed_vulnerabilities:
        s = status_of(v.id)
        for path in v.propagation_paths:
            if len(path) < 2:
                continue
            for u, w in zip(path[:-1], path[1:], strict=False):
                touched_files.add(u)
                touched_files.add(w)
                edge_status_counts.setdefault((u, w), Counter())[s] += 1

    # ------- 3. Degenerate case: no propagation observed ---------------
    if not edge_status_counts:
        if ax is None:
            _fig, ax = plt.subplots(figsize=figsize or (8, 5))
        ax.set_title("Aucune propagation observée")
        ax.set_axis_off()
        _attach_status_legend(ax)
        return ax

    # ------- 4. Build the sub-graph -------------------------------------
    g = nx.DiGraph()
    for f in touched_files:
        g.add_node(f)
    for (u, w), counts in edge_status_counts.items():
        majority = counts.most_common(1)[0][0]
        g.add_edge(u, w, status=majority, count=sum(counts.values()), counts=dict(counts))

    n_nodes = g.number_of_nodes()
    n_edges = g.number_of_edges()

    # ------- 5. Layout via shared helper -------------------------------
    positions, layout_tag = compute_positions(g, use_graphviz=use_graphviz)

    # ------- 6. Figure size adaptive ----------------------------------
    if figsize is None:
        # Width: scale with the widest x-spread, capped sensibly.
        xs = [p[0] for p in positions.values()]
        ys = [p[1] for p in positions.values()]
        x_span = (max(xs) - min(xs)) or 1.0
        y_span = (max(ys) - min(ys)) or 1.0
        # Use a 4:3 aspect by default, growing with node count.
        width = max(11.0, min(22.0, 4.5 + n_nodes * 0.55))
        height = max(7.0, min(16.0, 3.5 + n_nodes * 0.30))
        if width / height > 2.0:
            height = max(height, width / 2.0)
        figsize = (width, height)
        # Keep x_span / y_span around for label spacing.
        _ = x_span, y_span

    if ax is None:
        _fig, ax = plt.subplots(figsize=figsize, facecolor="#f7f9fc")
        ax.set_facecolor("#f7f9fc")

    # ------- 7. Node visuals -------------------------------------------
    sources = {v.source_file for v in final_report.detailed_vulnerabilities}
    node_colors = [_COLOR_SOURCE if n in sources else _COLOR_RELAY for n in g.nodes]
    node_size = max(360, min(900, 8000 / max(n_nodes, 1)))
    nx.draw_networkx_nodes(
        g, positions,
        node_color=node_colors,
        node_size=int(node_size),
        edgecolors=_COLOR_NODE_EDGE,
        linewidths=0.9,
        ax=ax,
    )

    # ------- 8. Edges grouped by status --------------------------------
    edges_by_status: dict[str, list[tuple[str, str]]] = {k: [] for k in _STATUS_KEYS}
    width_by_edge: dict[tuple[str, str], float] = {}
    for u, w, data in g.edges(data=True):
        edges_by_status[data["status"]].append((u, w))
        width_by_edge[(u, w)] = 1.4 + min(data["count"], 6) * 0.45

    for status, edges in edges_by_status.items():
        if not edges:
            continue
        widths = [width_by_edge[e] for e in edges]
        nx.draw_networkx_edges(
            g, positions, edgelist=edges,
            edge_color=STATUS_COLORS[status],
            arrows=True,
            arrowstyle="-|>",
            arrowsize=14,
            width=widths,
            alpha=0.88,
            connectionstyle="arc3,rad=0.10",
            node_size=int(node_size),
            ax=ax,
        )

    # ------- 9. Staggered labels with bbox -----------------------------
    auto_labels = show_labels if show_labels is not None else (n_nodes <= 60)
    if auto_labels:
        labels = build_disambiguated_labels(list(g.nodes))
        font_size = 8 if n_nodes <= 25 else 7

        # Stagger up/down by node-x rank when a single horizontal band
        # is too dense (typical of source nodes converging on one consumer).
        # We use the actual y-coordinate buckets from the layout.
        y_buckets: dict[float, list[str]] = {}
        for nid, (_, y) in positions.items():
            # Round to 2 decimals so near-equal y's bucket together.
            y_buckets.setdefault(round(y, 2), []).append(nid)
        y_range = (
            max(p[1] for p in positions.values())
            - min(p[1] for p in positions.values())
        ) or 1.0
        dy_below = -0.035 * y_range
        dy_above = 0.035 * y_range

        # Within each y-bucket, sort by x and alternate placement.
        index_in_bucket: dict[str, tuple[int, int]] = {}
        for _y_key, nids in y_buckets.items():
            nids_sorted = sorted(nids, key=lambda n: positions[n][0])
            for i, nid in enumerate(nids_sorted):
                index_in_bucket[nid] = (i, len(nids_sorted))

        for nid, (x, y) in positions.items():
            idx, bucket_size = index_in_bucket[nid]
            stagger = bucket_size > 3
            place_above = stagger and (idx % 2 == 1)
            dy = dy_above if place_above else dy_below
            va = "bottom" if place_above else "top"
            ax.text(
                x, y + dy, labels[nid],
                fontsize=font_size,
                ha="center", va=va,
                color="#0a1a2a",
                bbox={
                    "boxstyle": "round,pad=0.2",
                    "facecolor": _COLOR_LABEL_BG,
                    "edgecolor": "#aab8c8",
                    "linewidth": 0.4,
                    "alpha": 0.95,
                },
                zorder=5,
            )

    # ------- 10. Legend & title ----------------------------------------
    _attach_status_legend(ax)
    n_vulns = sum(
        1 for v in final_report.detailed_vulnerabilities
        if any(len(p) >= 2 for p in v.propagation_paths)
    )
    ax.set_title(
        f"Graphe de propagation / atténuation — "
        f"{n_nodes} fichiers touchés, {n_edges} arêtes, "
        f"{n_vulns} vulnérabilités propagées",
        fontsize=13, pad=12,
    )
    ax.text(
        0.0, -0.02, f"layout : {layout_tag}",
        transform=ax.transAxes,
        ha="left", va="top",
        fontsize=8, color="#6b7280", style="italic",
    )
    ax.grid(False)
    ax.set_axis_off()
    ax.margins(0.10, 0.12)
    return ax


def _attach_status_legend(ax: Axes) -> None:
    """Status legend, kept in a dedicated helper so degenerate cases keep it."""
    handles = [
        Line2D([0], [0], color=STATUS_COLORS[k], lw=3.5, label=k)
        for k in _STATUS_KEYS
    ]
    # Add source / relay node legend entries too.
    handles.extend([
        Line2D([0], [0], marker="o", color="w",
               markerfacecolor=_COLOR_SOURCE, markersize=10,
               markeredgecolor=_COLOR_NODE_EDGE,
               label="fichier source (vuln d'origine)"),
        Line2D([0], [0], marker="o", color="w",
               markerfacecolor=_COLOR_RELAY, markersize=10,
               markeredgecolor=_COLOR_NODE_EDGE,
               label="fichier relais"),
    ])
    ax.legend(
        handles=handles,
        loc="upper left",
        bbox_to_anchor=(1.0, 1.0),
        framealpha=0.95,
        fontsize=9,
        title="Statut σ + type de nœud",
        title_fontsize=10,
    )


__all__ = ["plot_propagation_graph"]
