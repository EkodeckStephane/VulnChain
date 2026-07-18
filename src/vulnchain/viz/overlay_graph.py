"""Code graph with propagation paths overlaid (Story S14.7).

The most informative single-figure view of a VulnChain run: the
**full architecture** (every file + every import) is drawn as the
base layer (dimmed), and the **propagation paths** observed by the
Propagator agent are overlaid on top with status σ colours and
thicker strokes.

Compared to the separate ``code_graph`` and ``propagation_graph``
views, this overlay keeps the spatial position of each file stable,
so the reader instantly sees *where* in the architecture the
vulnerabilities circulate. Requested by the encadreur on 2026-05-17
as the figure that goes into §5 of the article.
"""

from __future__ import annotations

import fnmatch
import warnings
from collections import Counter

import matplotlib.pyplot as plt
import networkx as nx
from matplotlib.axes import Axes
from matplotlib.lines import Line2D

from ..agents.models import FinalReport
from ..parser.models import ProjectGraph, SuperNode
from ._layout import build_disambiguated_labels, compute_layers, compute_positions
from ._theme import STATUS_COLORS, apply_theme

_MAX_NODES_DEFAULT = 300
_DEFAULT_EXCLUDE_PATTERNS: tuple[str, ...] = (
    "*/migrations/*",
    "*/__pycache__/*",
    "*/node_modules/*",
    "*/site-packages/*",
)

_STATUS_KEYS: tuple[str, ...] = ("neutralized", "amplified", "propagated", "not_applicable")

# Code graph node colours (idle / dimmed when not touched).
_COLOR_IDLE_HUB = "#bdc7d4"
_COLOR_IDLE_INNER = "#dbe2eb"
_COLOR_IDLE_LEAF = "#eef2f7"
_COLOR_SCC = "#ff7f0e"

# Highlighted (touched by a propagation path).
_COLOR_SOURCE = "#fcbf49"    # vuln origin
_COLOR_RELAY = "#74a9d8"     # transit file (touched but not source)

_COLOR_IMPORT_EDGE = "#aab4be"
_COLOR_NODE_EDGE = "#0a1a2a"
_COLOR_LABEL_BG = "#ffffff"


def plot_code_graph_with_propagation(
    graph: ProjectGraph,
    final_report: FinalReport,
    *,
    ax: Axes | None = None,
    max_nodes: int = _MAX_NODES_DEFAULT,
    exclude_patterns: tuple[str, ...] = _DEFAULT_EXCLUDE_PATTERNS,
    figsize: tuple[float, float] | None = None,
    show_labels: bool | None = None,
    use_graphviz: bool = True,
    include_isolated: bool = False,
) -> Axes:
    """Draw ``graph`` with the propagation paths from ``final_report`` overlaid.

    Parameters
    ----------
    graph:
        ``ProjectGraph`` produced by ``vulnchain.parser.run_parser``.
    final_report:
        Consolidated ``FinalReport`` from the Reporter.
    ax:
        Existing axes. If ``None``, a new figure adapted to the graph
        dimensions is created.
    max_nodes:
        Truncate to the first ``max_nodes`` nodes when filtering still
        leaves a graph too large to render legibly.
    exclude_patterns:
        Glob patterns dropped before layout (same default as
        :func:`plot_project_graph` — migrations, caches, vendored deps).
    figsize:
        Override the automatic ``(width, height)``.
    show_labels:
        ``True`` always labels; ``False`` never; ``None`` (default)
        auto-decides based on node count.
    use_graphviz:
        Use Graphviz ``dot`` when available (default). Pass ``False``
        in tests that must not depend on the ``dot`` binary.

    Returns
    -------
    Axes
        The drawing axes. The caller can save via
        :func:`vulnchain.viz.save_figure`.

    Notes
    -----
    Three drawing layers (from background to foreground):

    1. **Import edges**  — dimmed grey, thin, semi-transparent. The
       full architecture is always visible as the background.
    2. **Nodes**  — dimmed colours when the file is not touched by any
       propagation; saturated when it is. Source files (where a vuln
       originated) are orange, transit files are blue, SCC super-nodes
       are orange-red.
    3. **Propagation edges**  — coloured by status σ (green = NEUTRALIZED,
       red = AMPLIFIED, orange = PROPAGATED, grey = NOT_APPLICABLE),
       thicker than import edges, fully opaque. Direction:
       *source → consumer* (the inverse of the import arrow), so on a
       file pair connected by both an import and a propagation, the two
       arrows are drawn in opposite directions — readable because they
       differ in colour, weight, and curvature.
    """
    apply_theme()

    # --- Degenerate ProjectGraph -------------------------------------------
    if not graph.nodes:
        if ax is None:
            _fig, ax = plt.subplots(figsize=figsize or (8, 5))
        ax.set_title("Aucun fichier détecté")
        ax.set_axis_off()
        return ax

    # --- Build full code DiGraph (same filters as plot_project_graph) -----
    super_ids: set[str] = {n.node_id for n in graph.nodes if isinstance(n, SuperNode)}
    g = nx.DiGraph()
    for n in graph.nodes:
        g.add_node(n.node_id)
    for e in graph.edges:
        g.add_edge(e.source, e.target)

    n_filtered_patterns = 0
    if exclude_patterns:
        to_drop = [
            nid for nid in g.nodes
            if any(fnmatch.fnmatch(nid, pat) for pat in exclude_patterns)
        ]
        n_filtered_patterns = len(to_drop)
        if to_drop:
            g.remove_nodes_from(to_drop)

    n_filtered_isolated = 0
    if not include_isolated:
        isolated = [n for n in list(g.nodes) if g.degree(n) == 0]
        if isolated:
            g.remove_nodes_from(isolated)
        n_filtered_isolated = len(isolated)

    if g.number_of_nodes() == 0:
        if ax is None:
            _fig, ax = plt.subplots(figsize=figsize or (8, 5))
        ax.set_title("Aucune dépendance interne à afficher")
        ax.set_axis_off()
        return ax

    if g.number_of_nodes() > max_nodes:
        warnings.warn(
            f"ProjectGraph has {g.number_of_nodes()} nodes after filtering; "
            f"truncating to {max_nodes}.",
            stacklevel=2,
        )
        topo_kept = [nid for nid in graph.topo_order if nid in g][:max_nodes]
        g = g.subgraph(topo_kept).copy()

    # --- Extract propagation edges from FinalReport -----------------------
    neutralized_ids = {v.id for v in final_report.neutralized}
    amplified_ids = {v.id for v in final_report.amplified}

    def status_of(vid: str) -> str:
        if vid in neutralized_ids and vid in amplified_ids:
            return "propagated"
        if vid in neutralized_ids:
            return "neutralized"
        if vid in amplified_ids:
            return "amplified"
        return "propagated"

    prop_edge_counts: dict[tuple[str, str], Counter] = {}
    source_nodes: set[str] = set()
    touched_nodes: set[str] = set()
    for v in final_report.detailed_vulnerabilities:
        s = status_of(v.id)
        source_nodes.add(v.source_file)
        for path in v.propagation_paths:
            if len(path) < 2:
                continue
            for u, w in zip(path[:-1], path[1:], strict=False):
                touched_nodes.add(u)
                touched_nodes.add(w)
                prop_edge_counts.setdefault((u, w), Counter())[s] += 1
    touched_nodes |= source_nodes

    # Filter to nodes present in the displayed code graph (after filtering).
    visible_nodes = set(g.nodes)
    source_nodes &= visible_nodes
    touched_nodes &= visible_nodes
    prop_edges_visible = {
        (u, w): counts for (u, w), counts in prop_edge_counts.items()
        if u in visible_nodes and w in visible_nodes
    }

    # --- Layout + figure ---------------------------------------------------
    layers = compute_layers(g)
    n_layers = max(layers.values(), default=0) + 1
    from collections import defaultdict
    by_layer: dict[int, list[str]] = defaultdict(list)
    for nid, lv in layers.items():
        by_layer[lv].append(nid)
    max_layer_width = max(len(nids) for nids in by_layer.values()) or 1

    positions, layout_tag = compute_positions(g, use_graphviz=use_graphviz)

    if figsize is None:
        width = max(12.0, min(22.0, 4.0 + max_layer_width * 1.2))
        height = max(8.0, min(20.0, 3.0 + n_layers * 2.0))
        if width / height > 2.0:
            height = max(height, width / 2.0)
        figsize = (width, height)

    if ax is None:
        _fig, ax = plt.subplots(figsize=figsize, facecolor="#f7f9fc")
        ax.set_facecolor("#f7f9fc")

    n_nodes = g.number_of_nodes()
    base_size = max(380, min(1100, 12000 / max(n_nodes, 1)))

    # ---------- 1. Background: all import edges, dimmed ------------------
    nx.draw_networkx_edges(
        g, positions,
        edge_color=_COLOR_IMPORT_EDGE,
        arrows=True,
        arrowstyle="-|>",
        arrowsize=8,
        width=0.7,
        alpha=0.45,
        connectionstyle="arc3,rad=0.10",
        node_size=int(base_size),
        ax=ax,
    )

    # ---------- 2. Nodes: idle vs touched --------------------------------
    in_degree = dict(g.in_degree())
    out_degree = dict(g.out_degree())

    def _node_color(nid: str) -> str:
        if nid in super_ids:
            return _COLOR_SCC
        if nid in source_nodes:
            return _COLOR_SOURCE
        if nid in touched_nodes:
            return _COLOR_RELAY
        # Idle nodes — shaded by their role in the architecture.
        if out_degree.get(nid, 0) == 0:
            return _COLOR_IDLE_LEAF
        if in_degree.get(nid, 0) >= 3:
            return _COLOR_IDLE_HUB
        return _COLOR_IDLE_INNER

    node_colors = [_node_color(nid) for nid in g.nodes]
    node_sizes = [
        int(base_size * (1.45 if nid in source_nodes else 1.15 if nid in touched_nodes else 1.0))
        for nid in g.nodes
    ]
    node_edge_widths = [
        1.3 if nid in touched_nodes else 0.6 for nid in g.nodes
    ]
    nx.draw_networkx_nodes(
        g, positions,
        node_color=node_colors,
        node_size=node_sizes,
        edgecolors=_COLOR_NODE_EDGE,
        linewidths=node_edge_widths,
        ax=ax,
    )

    # ---------- 3. Foreground: propagation edges -------------------------
    edges_by_status: dict[str, list[tuple[str, str]]] = {k: [] for k in _STATUS_KEYS}
    width_by_edge: dict[tuple[str, str], float] = {}
    for (u, w), counts in prop_edges_visible.items():
        majority = counts.most_common(1)[0][0]
        edges_by_status[majority].append((u, w))
        width_by_edge[(u, w)] = 2.0 + min(sum(counts.values()), 6) * 0.5

    for status, edges in edges_by_status.items():
        if not edges:
            continue
        widths = [width_by_edge[e] for e in edges]
        nx.draw_networkx_edges(
            g, positions, edgelist=edges,
            edge_color=STATUS_COLORS[status],
            arrows=True,
            arrowstyle="-|>",
            arrowsize=18,
            width=widths,
            alpha=0.92,
            # Curve the opposite way from the import edges so the two
            # arrows on the same file-pair don't overlap.
            connectionstyle="arc3,rad=-0.18",
            node_size=node_sizes,
            ax=ax,
        )

    # ---------- 4. Labels (disambiguated, with bbox) ---------------------
    auto_labels = show_labels if show_labels is not None else (n_nodes <= 80)
    if auto_labels:
        labels = build_disambiguated_labels(list(g.nodes))
        font_size = 8 if n_nodes <= 30 else 7 if n_nodes <= 60 else 6
        y_range = (
            max(p[1] for p in positions.values())
            - min(p[1] for p in positions.values())
        ) or 1.0

        # Stagger labels in dense y-bands.
        y_buckets: dict[float, list[str]] = {}
        for nid, (_, y) in positions.items():
            y_buckets.setdefault(round(y, 2), []).append(nid)
        index_in_bucket: dict[str, tuple[int, int]] = {}
        for _y_key, nids in y_buckets.items():
            nids_sorted = sorted(nids, key=lambda n: positions[n][0])
            for i, nid in enumerate(nids_sorted):
                index_in_bucket[nid] = (i, len(nids_sorted))

        dy_below = -0.035 * y_range
        dy_above = 0.035 * y_range
        for nid, (x, y) in positions.items():
            idx, bucket_size = index_in_bucket[nid]
            stagger = bucket_size > 5
            place_above = stagger and (idx % 2 == 1)
            dy = dy_above if place_above else dy_below
            va = "bottom" if place_above else "top"
            # Slightly fade the bbox for idle nodes so the eye gravitates to touched ones.
            alpha = 0.96 if nid in touched_nodes else 0.78
            text_color = "#0a1a2a" if nid in touched_nodes else "#6b7280"
            ax.text(
                x, y + dy, labels[nid],
                fontsize=font_size,
                ha="center", va=va,
                color=text_color,
                bbox={
                    "boxstyle": "round,pad=0.2",
                    "facecolor": _COLOR_LABEL_BG,
                    "edgecolor": "#aab8c8",
                    "linewidth": 0.4,
                    "alpha": alpha,
                },
                zorder=6,
            )

    # ---------- 5. Legend ------------------------------------------------
    legend_handles = [
        Line2D([0], [0], marker="o", color="w",
               markerfacecolor=_COLOR_SOURCE, markersize=11, markeredgecolor=_COLOR_NODE_EDGE,
               label="fichier source de vuln"),
        Line2D([0], [0], marker="o", color="w",
               markerfacecolor=_COLOR_RELAY, markersize=11, markeredgecolor=_COLOR_NODE_EDGE,
               label="fichier relais touché"),
        Line2D([0], [0], marker="o", color="w",
               markerfacecolor=_COLOR_IDLE_INNER, markersize=11, markeredgecolor=_COLOR_NODE_EDGE,
               label="hors propagation"),
    ]
    if super_ids:
        legend_handles.append(
            Line2D([0], [0], marker="o", color="w",
                   markerfacecolor=_COLOR_SCC, markersize=11, markeredgecolor=_COLOR_NODE_EDGE,
                   label="cycle SCC")
        )
    legend_handles.append(
        Line2D([0], [0], color=_COLOR_IMPORT_EDGE, lw=1.2, alpha=0.7, label="import (fond)")
    )
    for k in _STATUS_KEYS:
        if edges_by_status[k]:
            legend_handles.append(
                Line2D([0], [0], color=STATUS_COLORS[k], lw=3.5, label=f"σ = {k}")
            )

    ax.legend(
        handles=legend_handles,
        loc="upper left",
        bbox_to_anchor=(1.0, 1.0),
        framealpha=0.95,
        fontsize=9,
        title="Type de nœud / arête",
        title_fontsize=10,
    )

    # ---------- 6. Title + footer ----------------------------------------
    n_files_total = len(graph.files)
    n_filtered_total = n_filtered_patterns + n_filtered_isolated
    sub = f" — {n_filtered_total} nœud(s) filtré(s)" if n_filtered_total else ""
    n_prop_edges = sum(len(edges) for edges in edges_by_status.values())
    if n_prop_edges == 0:
        prop_summary = "aucune propagation observée"
    else:
        prop_summary = f"{n_prop_edges} arête(s) de propagation, {len(source_nodes)} source(s) de vuln"
    ax.set_title(
        f"Architecture du code + parcours de propagation — "
        f"{n_files_total} fichiers ({n_nodes} affichés, {g.number_of_edges()} imports){sub}\n"
        f"{prop_summary}",
        fontsize=13, pad=14,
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


__all__ = ["plot_code_graph_with_propagation"]
