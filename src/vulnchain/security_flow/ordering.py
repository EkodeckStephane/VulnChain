"""Deterministic source-to-target scheduling for typed security-flow graphs."""

from __future__ import annotations

from collections.abc import Iterable

import networkx as nx

from .models import SecurityFlowGraph, normalize_project_path


def flow_processing_groups(
    graph: SecurityFlowGraph,
    files: Iterable[str],
) -> tuple[tuple[str, ...], ...]:
    """Return SCC groups in deterministic source-to-target order.

    Only edges whose endpoints are in ``files`` affect scheduling. Cycles are
    kept as sorted groups so every member can use the same local-pass snapshot.
    """

    known = tuple(sorted({normalize_project_path(file) for file in files}))
    known_set = set(known)
    directed: nx.DiGraph[str] = nx.DiGraph()
    directed.add_nodes_from(known)
    directed.add_edges_from(
        sorted(
            (edge.source.file, edge.target.file)
            for edge in graph.edges
            if edge.source.file in known_set and edge.target.file in known_set
        )
    )

    components = sorted(
        (tuple(sorted(component)) for component in nx.strongly_connected_components(directed)),
        key=lambda component: component,
    )
    component_for = {
        member: component_index
        for component_index, component in enumerate(components)
        for member in component
    }
    condensation: nx.DiGraph[int] = nx.DiGraph()
    condensation.add_nodes_from(range(len(components)))
    condensation.add_edges_from(
        (component_for[source], component_for[target])
        for source, target in directed.edges
        if component_for[source] != component_for[target]
    )
    order = nx.lexicographical_topological_sort(
        condensation, key=lambda component_index: components[component_index]
    )
    return tuple(components[component_index] for component_index in order)


__all__ = ["flow_processing_groups"]
