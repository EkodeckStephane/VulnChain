"""Render a ``ProjectGraph`` as a hierarchical DAG (Story S14.3).

Implements a Sugiyama-style layered drawing:

1. Compute layer of each node as longest path from any source.
2. Reduce edge crossings by barycenter sweeps (a few rounds down then up).
3. Place each layer on a horizontal line, nodes evenly spread.
4. Draw with matplotlib + networkx.

When ``pydot`` and the ``dot`` executable are available, layout is
delegated to Graphviz which produces nicer results; otherwise the
manual Sugiyama layout above kicks in.

Label hygiene:

- File names are disambiguated by prefixing with the parent directory
  when several nodes share the same basename (``introduction/views.py``
  vs ``pygoat/views.py``).
- Labels are drawn **below** their node with a thin white background
  box so they do not collide with arrows.
- Trivial vendored / auto-generated paths (Django migrations, caches,
  vendored modules) are filtered out by default; pass
  ``exclude_patterns=()`` to keep them.
"""

from __future__ import annotations

import fnmatch
import warnings

import matplotlib.pyplot as plt
import networkx as nx
from matplotlib.axes import Axes
from matplotlib.lines import Line2D

from ..parser.models import ProjectGraph, SuperNode
from ._layout import (
    build_disambiguated_labels,
    compute_positions,
)
from ._theme import apply_theme

_MAX_NODES_DEFAULT = 300
_DEFAULT_EXCLUDE_PATTERNS: tuple[str, ...] = (
    "*/migrations/*",
    "*/__pycache__/*",
    "*/node_modules/*",
    "*/site-packages/*",
)

# Coloring (kept consistent with `_theme.py`).
_COLOR_HUB = "#0b3d91"           # dark blue, in-degree ≥ 3
_COLOR_NORMAL = "#4a90e2"        # medium blue, regular node
_COLOR_LEAF = "#9ac6f0"          # lighter blue, leaf (out-degree 0)
_COLOR_SCC = "#ff7f0e"           # orange, cycle SCC
_COLOR_NODE_EDGE = "#0a1a2a"
_COLOR_EDGE = "#3a3a4a"
_COLOR_LABEL_BG = "#ffffff"


# Shared layout helpers live in `_layout.py` since S14.7 — both
# `code_graph` and `propagation_graph` rely on the same Sugiyama /
# Graphviz pipeline for visual consistency.


# -----------------------------------------------------------------------------
# Public API
# -----------------------------------------------------------------------------

def plot_project_graph(
    graph: ProjectGraph,
    *,
    ax: Axes | None = None,
    max_nodes: int = _MAX_NODES_DEFAULT,
    exclude_patterns: tuple[str, ...] = _DEFAULT_EXCLUDE_PATTERNS,
    figsize: tuple[float, float] | None = None,
    show_labels: bool | None = None,
    use_graphviz: bool = True,
    include_isolated: bool = False,
    # Backwards-compat shim (S14.3 v1): old kwarg names that we now ignore.
    max_nodes_per_row: int | None = None,
    label_filenames: bool = True,
) -> Axes:
    """Render ``graph`` as a hierarchical DAG.

    Parameters
    ----------
    graph:
        ``ProjectGraph`` produced by ``vulnchain.parser.run_parser``.
    ax:
        Existing matplotlib ``Axes``. If ``None``, a new figure is sized
        to the graph dimensions.
    max_nodes:
        Truncate to the first ``max_nodes`` nodes when the project is
        too large to render legibly.
    exclude_patterns:
        Glob patterns matched against each node id; matching nodes are
        dropped before layout. Default skips Django migrations and
        vendored caches. Pass ``()`` to keep everything.
    figsize:
        Explicit ``(width, height)``. Defaults to a size derived from
        the widest layer and total number of layers.
    show_labels:
        ``True`` always labels nodes ; ``False`` never. ``None`` (default)
        auto-decides : labels shown when ≤ 80 visible nodes.
    use_graphviz:
        When ``True`` (default) and ``dot`` + ``pydot`` are installed,
        Graphviz is used for the layout. Disable to force the manual
        Sugiyama fallback.

    Returns
    -------
    Axes
        Drawing axes (the title and legend are already attached).
    """
    del max_nodes_per_row, label_filenames  # accepted for backwards-compat only.

    apply_theme()

    # --- Degenerate case ---
    if not graph.nodes:
        if ax is None:
            _fig, ax = plt.subplots(figsize=figsize or (8, 5))
        ax.set_title("Aucun fichier détecté")
        ax.set_axis_off()
        return ax

    # --- Build the digraph ---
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

    # Drop isolated nodes (no edge) unless asked to keep them. Templates and
    # other analysed-but-import-less files are isolated; keeping them ensures
    # every analysed file is visible in the diagram (Sprint 17).
    n_filtered_isolated = 0
    if not include_isolated:
        isolated = [n for n in list(g.nodes) if g.degree(n) == 0]
        n_filtered_isolated = len(isolated)
        if isolated:
            g.remove_nodes_from(isolated)

    if g.number_of_nodes() == 0:
        if ax is None:
            _fig, ax = plt.subplots(figsize=figsize or (8, 5))
        ax.set_title("Aucune dépendance interne à afficher")
        ax.set_axis_off()
        return ax

    if g.number_of_nodes() > max_nodes:
        warnings.warn(
            f"ProjectGraph has {g.number_of_nodes()} nodes after filtering; "
            f"truncating to first {max_nodes} (reverse-topological order).",
            stacklevel=2,
        )
        topo_kept = [nid for nid in graph.topo_order if nid in g][:max_nodes]
        g = g.subgraph(topo_kept).copy()

    # --- Layer + layout (graphviz/dot preferred, Sugiyama fallback) ---
    from ._layout import compute_layers
    layers = compute_layers(g)
    n_layers = max(layers.values(), default=0) + 1
    from collections import defaultdict
    by_layer_d: dict[int, list[str]] = defaultdict(list)
    for nid, lv in layers.items():
        by_layer_d[lv].append(nid)
    by_layer = dict(by_layer_d)
    max_layer_width = max(len(nids) for nids in by_layer.values())

    positions, layout_tag = compute_positions(g, use_graphviz=use_graphviz)
    used_graphviz = layout_tag == "graphviz/dot"

    # --- Figure size adapted to graph dimensions ---
    if figsize is None:
        width = max(11.0, min(20.0, 3.0 + max_layer_width * 1.15))
        height = max(7.0, min(18.0, 2.5 + n_layers * 1.9))
        if width / height > 2.0:
            height = max(height, width / 2.0)
        figsize = (width, height)
    # `layout_tag` already captures the actual backend used.

    if ax is None:
        _fig, ax = plt.subplots(figsize=figsize, facecolor="#f7f9fc")
        ax.set_facecolor("#f7f9fc")

    # --- Node colors / sizes ---
    in_degree = dict(g.in_degree())
    out_degree = dict(g.out_degree())

    def _node_color(nid: str) -> str:
        if nid in super_ids:
            return _COLOR_SCC
        if out_degree.get(nid, 0) == 0 and in_degree.get(nid, 0) > 0:
            return _COLOR_LEAF
        if in_degree.get(nid, 0) >= 3:
            return _COLOR_HUB
        return _COLOR_NORMAL

    n_nodes = g.number_of_nodes()
    base_size = max(380, min(1100, 12000 / max(n_nodes, 1)))
    node_sizes = [
        int(base_size * (1.5 if nid in super_ids else 1.15 if in_degree.get(nid, 0) >= 3 else 1.0))
        for nid in g.nodes
    ]
    node_colors = [_node_color(nid) for nid in g.nodes]

    auto_labels = show_labels if show_labels is not None else (n_nodes <= 80)

    # --- Draw nodes ---
    nx.draw_networkx_nodes(
        g, positions,
        node_color=node_colors,
        node_size=node_sizes,
        edgecolors=_COLOR_NODE_EDGE,
        linewidths=1.0,
        ax=ax,
    )

    # --- Draw edges ---
    edge_alpha = 0.70 if n_nodes <= 40 else 0.55
    nx.draw_networkx_edges(
        g, positions,
        edge_color=_COLOR_EDGE,
        arrows=True,
        arrowstyle="-|>",
        arrowsize=12,
        width=1.0,
        alpha=edge_alpha,
        connectionstyle="arc3,rad=0.10",
        node_size=node_sizes,
        ax=ax,
    )

    # --- Labels (with smart staggering above/below to avoid horizontal collisions) ---
    if auto_labels:
        labels = build_disambiguated_labels(list(g.nodes))
        font_size = 8 if n_nodes <= 30 else 7 if n_nodes <= 60 else 6

        # Stagger : alternate labels above and below the node when the row
        # is wider than 5 nodes. Order is the Sugiyama-determined left-to-right
        # ordering within each layer so the staggering is deterministic and
        # spatially consistent.
        y_range = (
            max(p[1] for p in positions.values())
            - min(p[1] for p in positions.values())
        ) or 1.0
        dy_below = -0.045 * y_range
        dy_above = 0.045 * y_range

        # Reuse the barycenter ordering so labels stagger consistently with
        # what the user sees (leftmost label above, next below, etc.).
        layer_index_in_row: dict[str, int] = {}
        for _lv, nids in by_layer.items():
            for i, nid in enumerate(nids):
                layer_index_in_row[nid] = i
        row_widths = {lv: len(nids) for lv, nids in by_layer.items()}

        for nid, (x, y) in positions.items():
            row_width = row_widths.get(layers[nid], 1)
            idx = layer_index_in_row.get(nid, 0)
            # Stagger only if the row is dense enough to need it.
            stagger = row_width > 5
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
                    "alpha": 0.92,
                },
                zorder=5,
            )

    # --- Legend ---
    legend_handles = [
        Line2D([0], [0], marker="o", color="w",
               markerfacecolor=_COLOR_HUB, markersize=10, markeredgecolor=_COLOR_NODE_EDGE,
               label="hub (importé par ≥ 3 modules)"),
        Line2D([0], [0], marker="o", color="w",
               markerfacecolor=_COLOR_NORMAL, markersize=10, markeredgecolor=_COLOR_NODE_EDGE,
               label="module intermédiaire"),
        Line2D([0], [0], marker="o", color="w",
               markerfacecolor=_COLOR_LEAF, markersize=10, markeredgecolor=_COLOR_NODE_EDGE,
               label="feuille (aucune dépendance interne)"),
        Line2D([0], [0], marker="o", color="w",
               markerfacecolor=_COLOR_SCC, markersize=10, markeredgecolor=_COLOR_NODE_EDGE,
               label="cycle SCC"),
    ]
    ax.legend(
        handles=legend_handles,
        loc="upper left",
        bbox_to_anchor=(1.0, 1.0),
        framealpha=0.95,
        fontsize=9,
        title="Type de nœud",
        title_fontsize=10,
    )

    # --- Title ---
    n_files_total = len(graph.files)
    n_filtered_total = n_filtered_patterns + n_filtered_isolated
    sub = f" — {n_filtered_total} nœud(s) filtré(s)" if n_filtered_total else ""
    layout_tag = "graphviz/dot" if used_graphviz else "Sugiyama barycentre"
    ax.set_title(
        f"Graphe de dépendances ({n_files_total} fichiers, {n_nodes} affichés, "
        f"{g.number_of_edges()} arêtes){sub}",
        fontsize=13, pad=12,
    )
    # Sub-title in axes coords with the layout method.
    ax.text(
        0.0, -0.02, f"layout : {layout_tag}",
        transform=ax.transAxes,
        ha="left", va="top",
        fontsize=8, color="#6b7280", style="italic",
    )

    # Cosmetic touches.
    ax.grid(False)
    ax.set_axis_off()
    ax.margins(0.10, 0.12)

    return ax


__all__ = ["plot_project_graph"]
