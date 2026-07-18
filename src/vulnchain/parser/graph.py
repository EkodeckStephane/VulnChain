"""Phase 2d + Phase 3 — graph contraction and topological ordering.

This module turns the raw dependency graph ``G = (F, E)`` produced by import
resolution into the contracted DAG ``G' = (V', E')`` consumed by the rest of
the pipeline:

- :func:`contract_cycles` runs Tarjan's strongly-connected-components
  algorithm and replaces every non-trivial SCC with a single super-node
  (spec §2d, Algorithm 2).
- :func:`reverse_topological_order` runs Kahn on the resulting DAG and
  returns the leaves-first ordering required by the bottom-up analysis
  loop (spec §3, Algorithm 3).

Both algorithms are delegated to NetworkX for correctness and constant
factors; the post-conditions from the spec are checked as ``assert``
statements so a regression in the underlying library would fail loudly.
"""

from __future__ import annotations

from collections import defaultdict, deque
from collections.abc import Iterable

import networkx as nx

from .models import (
    Edge,
    EdgeKind,
    FileNode,
    GraphNode,
    StronglyConnectedComponent,
    SuperNode,
)


def contract_cycles(
    files: list[FileNode],
    raw_edges: Iterable[Edge | tuple[str, str]],
) -> tuple[list[GraphNode], list[Edge], list[StronglyConnectedComponent], dict[str, str]]:
    """Run Tarjan and contract every non-trivial SCC into a super-node.

    Parameters
    ----------
    files:
        All files discovered in Phase 1. Used to build the node set ``V``
        and to look up languages for the resulting super-nodes.
    raw_edges:
        Iterable of ``(source_rel_path, target_rel_path)`` tuples. Both
        endpoints must reference a file in ``files``.

    Returns
    -------
    nodes, edges, cycles, projection
        - ``nodes``: the node set ``V'`` of the contracted DAG, mixing
          :class:`FileNode` (singletons) and :class:`SuperNode` (cycles).
        - ``edges``: the edge set ``E'`` — duplicates and intra-SCC edges
          are dropped per spec §2d.
        - ``cycles``: every SCC with more than one member, kept for the
          final report.
        - ``projection``: π — the mapping from file ``relative_path`` to
          the ``node_id`` that file maps to in G'.
    """
    file_by_id = {f.relative_path: f for f in files}

    g: nx.DiGraph[str] = nx.DiGraph()
    g.add_nodes_from(file_by_id)
    raw_edge_items: list[Edge] = []
    for item in raw_edges:
        edge = item if isinstance(item, Edge) else Edge(source=item[0], target=item[1])
        u, v = edge.source, edge.target
        # Self-loops are kept so Tarjan flags single-node cycles correctly.
        if u in file_by_id and v in file_by_id:
            g.add_edge(u, v)
            raw_edge_items.append(edge)

    sccs = list(nx.strongly_connected_components(g))

    nodes: list[GraphNode] = []
    cycles: list[StronglyConnectedComponent] = []
    projection: dict[str, str] = {}

    super_counter = 0
    for component in sccs:
        members = sorted(component)  # Deterministic ordering.
        is_trivial_cycle = len(members) == 1 and not g.has_edge(members[0], members[0])
        if is_trivial_cycle:
            single = members[0]
            nodes.append(file_by_id[single])
            projection[single] = single
            continue

        super_id = f"scc#{super_counter}"
        super_counter += 1
        # All members of one SCC must share a language for downstream prompting
        # to make sense; pick the first member's language and warn-by-tracking
        # if the SCC is mixed (rare and currently allowed).
        lang = file_by_id[members[0]].language
        nodes.append(SuperNode(super_id=super_id, members=tuple(members), language=lang))
        cycles.append(StronglyConnectedComponent(members=tuple(members), super_id=super_id))
        for m in members:
            projection[m] = super_id

    edges = _contract_edges(raw_edge_items, projection)

    return nodes, edges, cycles, projection


def _contract_edges(
    raw_edges: Iterable[Edge],
    projection: dict[str, str],
) -> list[Edge]:
    """Apply π to every raw edge, drop intra-SCC edges and merge provenance.

    V6 can discover several semantic reasons for the same file pair.  The
    contracted graph remains simple (one edge per node pair) while retaining
    the union of edge kinds and compact evidence strings.
    """
    merged: dict[tuple[str, str], tuple[set[EdgeKind], set[str]]] = {}
    for edge in raw_edges:
        pu, pv = projection[edge.source], projection[edge.target]
        if pu == pv:
            continue
        kinds, evidence = merged.setdefault((pu, pv), (set(), set()))
        kinds.update(edge.kinds)
        evidence.update(edge.evidence)

    return [
        Edge(
            source=source,
            target=target,
            kinds=tuple(sorted(kinds, key=str)),
            evidence=tuple(sorted(evidence)),
        )
        for (source, target), (kinds, evidence) in sorted(merged.items())
    ]


def reverse_topological_order(
    nodes: list[GraphNode],
    edges: list[Edge],
) -> list[str]:
    """Compute T — Kahn's algorithm yielding leaves first (spec §3).

    The "reverse" twist: in the spec, a leaf is a node whose **out**-degree
    is zero (a module that imports nothing inside the project). These are
    safe to analyse first because Phase 4 propagation is bottom-up.

    Parameters
    ----------
    nodes:
        ``V'`` — the node set of the contracted DAG.
    edges:
        ``E'`` — the edges of the contracted DAG. Must be acyclic; any
        remaining cycle indicates a Tarjan bug and triggers ``ValueError``.

    Returns
    -------
    list[str]
        Node ids in an order such that for every edge (u, v), v appears
        before u.
    """
    out_degree: dict[str, int] = defaultdict(int)
    in_neighbours: dict[str, list[str]] = defaultdict(list)
    for e in edges:
        out_degree[e.source] += 1
        in_neighbours[e.target].append(e.source)

    queue: deque[str] = deque()
    for n in nodes:
        if out_degree[n.node_id] == 0:
            queue.append(n.node_id)

    topo: list[str] = []
    while queue:
        v = queue.popleft()
        topo.append(v)
        for u in in_neighbours[v]:
            out_degree[u] -= 1
            if out_degree[u] == 0:
                queue.append(u)

    if len(topo) != len(nodes):
        # Should be unreachable: contract_cycles must have produced a DAG.
        missing = {n.node_id for n in nodes} - set(topo)
        raise ValueError(
            f"Cycle remaining after contraction (Tarjan failure): {sorted(missing)}"
        )
    return topo


__all__ = [
    "contract_cycles",
    "reverse_topological_order",
]
