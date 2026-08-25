"""Tests for the graph layer introduced for V14 inter-file evidence."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from vulnchain.security_flow import (
    SecurityEdgeKind,
    SecurityFlowEdge,
    SecurityFlowGraph,
    SecurityFlowLocation,
)


def _edge() -> SecurityFlowEdge:
    return SecurityFlowEdge(
        source=SecurityFlowLocation(file="src/input.py", line=4, symbol="request.args"),
        target=SecurityFlowLocation(file="src/db.py", line=12, symbol="execute"),
        kind=SecurityEdgeKind.TAINT,
        provider="codeql",
        rule_id="py/sql-injection",
        cwe_ids=("cwe-089",),
        path_id="r0:q0:f0:t0",
    )


def test_security_flow_edge_is_typed_and_canonical() -> None:
    edge = _edge()

    assert edge.is_inter_file
    assert edge.cwe_ids == ("CWE-89",)
    assert edge.source.file == "src/input.py"


@pytest.mark.parametrize("path", ["/tmp/a.py", "../a.py", "src/../../a.py", ""])
def test_security_flow_location_rejects_nonportable_paths(path: str) -> None:
    with pytest.raises(ValidationError):
        SecurityFlowLocation(file=path)


def test_graph_queries_preserve_security_direction() -> None:
    edge = _edge()
    graph = SecurityFlowGraph(provider="codeql", edges=(edge,))

    assert graph.incoming("src/db.py") == (edge,)
    assert graph.outgoing("src/input.py") == (edge,)
    assert graph.inter_file_edges == (edge,)


def test_graph_rejects_mixed_provider_evidence() -> None:
    edge = _edge().model_copy(update={"provider": "other"})
    with pytest.raises(ValidationError):
        SecurityFlowGraph(provider="codeql", edges=(edge,))
