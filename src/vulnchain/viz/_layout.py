"""Shared layout helpers for graph visualisations (Story S14.4 / S14.7).

Both :mod:`vulnchain.viz.code_graph` and
:mod:`vulnchain.viz.propagation_graph` rely on the same hierarchical
layout strategy:

1. Use Graphviz ``dot`` via ``pydot`` when both are installed — it is the
   reference algorithm for layered DAG drawing and gives the cleanest
   output (used by the M2 figures).
2. Fallback to a manual Sugiyama-style layout (longest-path layering
   plus a few barycenter sweeps to reduce edge crossings) when Graphviz
   is unavailable — keeps the test suite passing on CI machines without
   native ``dot``.

The disambiguated-label helper is also shared so both views use the
same convention: ``basename`` when unique, ``parent/basename`` when
several files share the same basename, with a 22-character cap that
keeps the filename suffix readable.
"""

from __future__ import annotations

import shutil
from collections import defaultdict
from pathlib import Path

import networkx as nx

_MAX_LABEL_CHARS = 22


# ----- Layering (longest-path from sources) ---------------------------------

def compute_layers(g: nx.DiGraph) -> dict[str, int]:
    """Assign each node its longest-path depth from any source.

    Sources (no incoming edges) get depth 0; every other node gets
    ``max(depth(pred) + 1 for pred in predecessors)``. Single-pass linear
    when visited in topological order.
    """
    layers: dict[str, int] = {}
    try:
        order = list(nx.topological_sort(g))
    except nx.NetworkXUnfeasible:
        order = list(g.nodes)
    for n in order:
        preds = list(g.predecessors(n))
        layers[n] = max((layers.get(p, 0) + 1 for p in preds), default=0)
    return layers


# ----- Sugiyama barycenter crossing reduction --------------------------------

def barycenter_orderings(
    g: nx.DiGraph,
    layers: dict[str, int],
    *,
    sweeps: int = 4,
) -> dict[int, list[str]]:
    """Return per-layer ordered lists of nodes after a few barycenter sweeps.

    Initial order is alphabetical (deterministic). Each sweep computes a
    barycenter — mean position of the neighbours in the *adjacent* layer —
    and sorts nodes by it.
    """
    by_layer: dict[int, list[str]] = defaultdict(list)
    for nid, lv in layers.items():
        by_layer[lv].append(nid)
    for lv in by_layer:
        by_layer[lv].sort()

    max_layer = max(by_layer, default=0)

    def _positions() -> dict[str, int]:
        pos: dict[str, int] = {}
        for _lv, nids in by_layer.items():
            for i, nid in enumerate(nids):
                pos[nid] = i
        return pos

    for sweep in range(sweeps):
        going_down = sweep % 2 == 0
        layer_range = (
            range(1, max_layer + 1) if going_down
            else range(max_layer - 1, -1, -1)
        )
        for lv in layer_range:
            pos = _positions()
            ref_neighbours = g.predecessors if going_down else g.successors

            def _bary(
                node: str,
                _ref_neighbours=ref_neighbours,
                _pos=pos,
            ) -> tuple[float, str]:
                nbs = [n for n in _ref_neighbours(node) if n in _pos]
                if not nbs:
                    return (float("inf"), node)
                return (sum(_pos[n] for n in nbs) / len(nbs), node)

            by_layer[lv].sort(key=_bary)

    return dict(by_layer)


def layout_manual(
    g: nx.DiGraph,
    layers: dict[str, int],
) -> dict[str, tuple[float, float]]:
    """Layered layout with Sugiyama-like crossing reduction (no external deps).

    Returned positions are normalised to roughly ``[-1, 1] x [0, 1]`` so
    that callers can rely on a known coordinate range when computing
    label offsets.
    """
    by_layer = barycenter_orderings(g, layers)
    max_layer = max(by_layer, default=0) or 1
    max_width = max(len(nids) for nids in by_layer.values()) or 1

    positions: dict[str, tuple[float, float]] = {}
    for lv, nids in by_layer.items():
        y = (max_layer - lv) / max_layer * 1.0
        width = len(nids)
        for i, nid in enumerate(nids):
            if width == 1:
                x = 0.0
            else:
                fullness = width / max_width
                half = fullness
                x = -half + 2 * half * i / (width - 1)
            positions[nid] = (x, y)
    return positions


# ----- Graphviz dot layout (preferred when available) -----------------------

def layout_graphviz(g: nx.DiGraph) -> dict[str, tuple[float, float]] | None:
    """Try to use Graphviz ``dot``; return ``None`` if not available."""
    if shutil.which("dot") is None:
        return None
    try:
        from networkx.drawing.nx_pydot import graphviz_layout
    except ImportError:
        return None
    try:
        raw = graphviz_layout(g, prog="dot")
    except Exception:
        return None
    if not raw:
        return None
    xs = [p[0] for p in raw.values()]
    ys = [p[1] for p in raw.values()]
    x_min, x_max = min(xs), max(xs)
    y_min, y_max = min(ys), max(ys)
    x_span = (x_max - x_min) or 1.0
    y_span = (y_max - y_min) or 1.0
    return {
        n: (
            2 * (p[0] - x_min) / x_span - 1,
            (p[1] - y_min) / y_span,
        )
        for n, p in raw.items()
    }


def compute_positions(
    g: nx.DiGraph,
    *,
    use_graphviz: bool = True,
) -> tuple[dict[str, tuple[float, float]], str]:
    """Compute positions for ``g`` and report which backend was used.

    Returns ``(positions, backend_name)`` where ``backend_name`` is
    either ``"graphviz/dot"`` or ``"Sugiyama barycentre"``. Callers can
    print the backend in a figure footnote so the reader knows which
    algorithm produced the drawing.
    """
    if use_graphviz:
        positions = layout_graphviz(g)
        if positions is not None:
            return positions, "graphviz/dot"
    layers = compute_layers(g)
    return layout_manual(g, layers), "Sugiyama barycentre"


# ----- Label hygiene --------------------------------------------------------

def shorten_label(label: str, max_chars: int = _MAX_LABEL_CHARS) -> str:
    """Truncate keeping the **end** of the label (the filename suffix)."""
    if len(label) <= max_chars:
        return label
    return "…" + label[-(max_chars - 1):]


def build_disambiguated_labels(node_ids: list[str]) -> dict[str, str]:
    """Build a short, unambiguous label for each node id.

    - ``basename`` when unique among ``node_ids``.
    - ``parent/basename`` (and rarely ``grandparent/parent/basename``)
      when several nodes share the same basename.
    - All labels truncated to :data:`_MAX_LABEL_CHARS` keeping the suffix.
    """
    by_basename: dict[str, list[str]] = defaultdict(list)
    for nid in node_ids:
        by_basename[Path(nid).name].append(nid)

    labels: dict[str, str] = {}
    for basename, group in by_basename.items():
        if len(group) == 1:
            labels[group[0]] = shorten_label(basename)
            continue
        cand = {nid: "/".join(Path(nid).parts[-2:]) for nid in group}
        if len(set(cand.values())) == len(cand):
            labels.update({nid: shorten_label(v) for nid, v in cand.items()})
            continue
        cand2 = {nid: "/".join(Path(nid).parts[-3:]) for nid in group}
        if len(set(cand2.values())) == len(cand2):
            labels.update({nid: shorten_label(v) for nid, v in cand2.items()})
            continue
        labels.update({
            nid: shorten_label(f"{basename}#{hex(abs(hash(nid)) % 0xfff)[2:]}")
            for nid in group
        })
    return labels


__all__ = [
    "MAX_LABEL_CHARS",
    "barycenter_orderings",
    "build_disambiguated_labels",
    "compute_layers",
    "compute_positions",
    "layout_graphviz",
    "layout_manual",
    "shorten_label",
]

# Backwards-compat alias for code_graph.py during the refactor.
MAX_LABEL_CHARS = _MAX_LABEL_CHARS
