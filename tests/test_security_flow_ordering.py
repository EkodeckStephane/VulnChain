"""Tests for deterministic security-flow pathing and SCC scheduling."""

from vulnchain.security_flow import (
    SecurityEdgeKind,
    SecurityFlowEdge,
    SecurityFlowGraph,
    SecurityFlowLocation,
    flow_processing_groups,
)


def _edge(source: str, target: str) -> SecurityFlowEdge:
    return SecurityFlowEdge(
        source=SecurityFlowLocation(file=source),
        target=SecurityFlowLocation(file=target),
        kind=SecurityEdgeKind.TAINT,
        provider="codeql",
    )


def test_flow_groups_follow_source_to_target_and_include_isolates() -> None:
    graph = SecurityFlowGraph(
        provider="codeql",
        edges=(_edge("api.py", "service.py"), _edge("service.py", "db.py")),
    )

    groups = flow_processing_groups(
        graph, ("db.py", "unused.py", "service.py", "api.py")
    )

    assert groups.index(("api.py",)) < groups.index(("service.py",))
    assert groups.index(("service.py",)) < groups.index(("db.py",))
    assert ("unused.py",) in groups


def test_flow_groups_contract_cycles_deterministically() -> None:
    graph = SecurityFlowGraph(
        provider="codeql",
        edges=(
            _edge("a.py", "b.py"),
            _edge("b.py", "a.py"),
            _edge("b.py", "sink.py"),
        ),
    )

    first = flow_processing_groups(graph, ("sink.py", "b.py", "a.py"))
    second = flow_processing_groups(graph, ("a.py", "sink.py", "b.py"))

    assert first == second == (("a.py", "b.py"), ("sink.py",))


def test_graph_file_paths_are_simple_bounded_and_sorted() -> None:
    graph = SecurityFlowGraph(
        provider="codeql",
        edges=(
            _edge("source.py", "b.py"),
            _edge("b.py", "sink.py"),
            _edge("source.py", "a.py"),
            _edge("a.py", "sink.py"),
            _edge("a.py", "source.py"),
        ),
    )

    assert graph.file_paths("source.py", "sink.py") == (
        ("source.py", "a.py", "sink.py"),
        ("source.py", "b.py", "sink.py"),
    )
    assert graph.file_paths("source.py", "sink.py", max_paths=1) == (
        ("source.py", "a.py", "sink.py"),
    )
    assert graph.file_paths("source.py", "sink.py", max_depth=1) == ()
