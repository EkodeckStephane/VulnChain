"""Tests for vulnchain.agents.consolidation.compute_propagation_paths (Story S4.4)."""

from __future__ import annotations

from pathlib import Path

from vulnchain.agents import (
    Severity,
    VulnCluster,
    Vulnerability,
    compute_propagation_paths,
)
from vulnchain.agents.consolidation import FlatVuln
from vulnchain.parser.models import (
    Edge,
    FileNode,
    Language,
    ProjectGraph,
    SuperNode,
)

# ---------------------------------------------------------------------------
# Graph fixtures (built by hand to keep tests independent from the Parser)
# ---------------------------------------------------------------------------


_SHA = "0" * 64


def _file(rel: str, language: Language = Language.PYTHON) -> FileNode:
    return FileNode(
        path=Path("/tmp/project") / rel,
        relative_path=rel,
        language=language,
        size_bytes=10,
        sha256=_SHA,
    )


def _make_graph(
    *,
    nodes: list,
    edges: list[tuple[str, str]],
    topo: list[str] | None = None,
    projection: dict[str, str] | None = None,
) -> ProjectGraph:
    """Build a minimal ``ProjectGraph`` for tests."""
    files = [n for n in nodes if isinstance(n, FileNode)]
    if projection is None:
        projection = {}
        for n in nodes:
            if isinstance(n, FileNode):
                projection[n.relative_path] = n.node_id
            elif isinstance(n, SuperNode):
                for m in n.members:
                    projection[m] = n.node_id
    edge_objs = [Edge(source=u, target=v) for u, v in edges]
    return ProjectGraph(
        root=Path("/tmp/project"),
        files=files,
        nodes=nodes,
        edges=edge_objs,
        topo_order=topo or [n.node_id for n in nodes],
        cycles=[],
        unresolved=[],
        projection=projection,
    )


def _vuln(line: int = 10, cwe: str = "CWE-89") -> Vulnerability:
    return Vulnerability(
        line=line,
        cwe_id=cwe,
        cwe_name="SQL Injection",
        severity=Severity.HIGH,
        description="User input concatenated into the SQL query directly.",
        code_snippet="execute(...)",
        confidence=0.9,
    )


def _cluster(
    *,
    source_file: str,
    observed_in: set[str],
    vuln: Vulnerability | None = None,
) -> VulnCluster:
    v = vuln or _vuln()
    members = tuple(
        FlatVuln(vulnerability=v, source_file=source_file, observed_in_file=f, status=None)
        for f in sorted(observed_in)
    )
    return VulnCluster(
        representative=v,
        source_file=source_file,
        cwe_id=v.cwe_id,
        members=members,
        observed_in_files=frozenset(observed_in),
        statuses=frozenset(),
    )


# ---------------------------------------------------------------------------
# Trivial cases
# ---------------------------------------------------------------------------


def test_empty_observed_in_files_yields_only_source_path() -> None:
    graph = _make_graph(nodes=[_file("a.py")], edges=[])
    cluster = _cluster(source_file="a.py", observed_in={"a.py"})
    paths = compute_propagation_paths(cluster, graph)
    assert paths == (("a.py",),)


def test_source_file_not_in_graph_yields_only_source_path() -> None:
    graph = _make_graph(nodes=[_file("other.py")], edges=[])
    cluster = _cluster(source_file="not_in_graph.py", observed_in={"not_in_graph.py"})
    paths = compute_propagation_paths(cluster, graph)
    assert paths == (("not_in_graph.py",),)


# ---------------------------------------------------------------------------
# DAG simple — chaîne linéaire
# ---------------------------------------------------------------------------


def test_linear_dag_three_files() -> None:
    """a → b → c (a imports b, b imports c). Vuln in c, observed_in {a, b, c}."""
    a, b, c = _file("a.py"), _file("b.py"), _file("c.py")
    graph = _make_graph(
        nodes=[a, b, c],
        edges=[("a.py", "b.py"), ("b.py", "c.py")],
    )
    cluster = _cluster(source_file="c.py", observed_in={"a.py", "b.py", "c.py"})
    paths = compute_propagation_paths(cluster, graph)
    assert paths == (
        ("c.py",),
        ("c.py", "b.py"),
        ("c.py", "b.py", "a.py"),
    )


# ---------------------------------------------------------------------------
# DAG en losange
# ---------------------------------------------------------------------------


def test_diamond_dag_two_paths_to_root() -> None:
    """a → b, a → c, b → d, c → d. Vuln in d, observed_in {a, b, c, d}."""
    a, b, c, d = _file("a.py"), _file("b.py"), _file("c.py"), _file("d.py")
    graph = _make_graph(
        nodes=[a, b, c, d],
        edges=[("a.py", "b.py"), ("a.py", "c.py"), ("b.py", "d.py"), ("c.py", "d.py")],
    )
    cluster = _cluster(
        source_file="d.py",
        observed_in={"a.py", "b.py", "c.py", "d.py"},
    )
    paths = compute_propagation_paths(cluster, graph)
    assert ("d.py",) in paths
    assert ("d.py", "b.py") in paths
    assert ("d.py", "c.py") in paths
    # Two distinct paths to a.py.
    assert ("d.py", "b.py", "a.py") in paths
    assert ("d.py", "c.py", "a.py") in paths


def test_shortest_only_keeps_one_path_per_endpoint() -> None:
    """shortest_only collapses the two equal-length paths to a.py into one (S18.3)."""
    a, b, c, d = _file("a.py"), _file("b.py"), _file("c.py"), _file("d.py")
    graph = _make_graph(
        nodes=[a, b, c, d],
        edges=[("a.py", "b.py"), ("a.py", "c.py"), ("b.py", "d.py"), ("c.py", "d.py")],
    )
    cluster = _cluster(source_file="d.py", observed_in={"a.py", "b.py", "c.py", "d.py"})
    paths = compute_propagation_paths(cluster, graph, shortest_only=True)
    # Exactly one representative path reaching a.py (lexicographically smallest).
    to_a = [p for p in paths if p[-1] == "a.py"]
    assert to_a == [("d.py", "b.py", "a.py")]
    # One relation per endpoint: source + {b, c, a} = 4 paths total.
    assert len(paths) == 4


# ---------------------------------------------------------------------------
# SuperNode (cycle contracté)
# ---------------------------------------------------------------------------


def test_supernode_same_scc_observed_in_yields_single_source_path() -> None:
    """a.py and b.py share a SuperNode (SCC). Vuln in a, observed_in b → just (a,)."""
    super_node = SuperNode(
        super_id="scc#0",
        members=("a.py", "b.py"),
        language=Language.PYTHON,
    )
    graph = _make_graph(
        nodes=[super_node],
        edges=[],
        projection={"a.py": "scc#0", "b.py": "scc#0"},
    )
    cluster = _cluster(source_file="a.py", observed_in={"a.py", "b.py"})
    paths = compute_propagation_paths(cluster, graph)
    assert paths == (("a.py",),)


def test_supernode_external_observer_resolves_via_member() -> None:
    """SuperNode {a.py, b.py} ← c.py. Vuln in a, observed_in c → (a, c)."""
    super_node = SuperNode(
        super_id="scc#0",
        members=("a.py", "b.py"),
        language=Language.PYTHON,
    )
    c = _file("c.py")
    graph = _make_graph(
        nodes=[super_node, c],
        edges=[("c.py", "scc#0")],  # c imports the super-node
        projection={"a.py": "scc#0", "b.py": "scc#0", "c.py": "c.py"},
    )
    cluster = _cluster(source_file="a.py", observed_in={"a.py", "c.py"})
    paths = compute_propagation_paths(cluster, graph)
    assert ("a.py",) in paths
    assert ("a.py", "c.py") in paths


# ---------------------------------------------------------------------------
# Cible non atteignable
# ---------------------------------------------------------------------------


def test_unreachable_target_falls_back_to_source() -> None:
    """observed_in includes a file disconnected from source in the inverse graph."""
    a, b, c = _file("a.py"), _file("b.py"), _file("c.py")
    graph = _make_graph(
        nodes=[a, b, c],
        edges=[("a.py", "b.py")],  # c is disconnected from b
    )
    cluster = _cluster(source_file="b.py", observed_in={"b.py", "c.py"})
    paths = compute_propagation_paths(cluster, graph)
    # (b,) is always present; c is unreachable, no path to it.
    assert paths == (("b.py",),)


# ---------------------------------------------------------------------------
# Robustness limits
# ---------------------------------------------------------------------------


def test_max_depth_limits_path_length() -> None:
    """A 15-file linear chain with max_depth=5 yields no path of length > 5."""
    files = [_file(f"f{i}.py") for i in range(15)]
    edges = [(f"f{i}.py", f"f{i+1}.py") for i in range(14)]
    graph = _make_graph(nodes=files, edges=edges)
    cluster = _cluster(
        source_file="f14.py",
        observed_in={f"f{i}.py" for i in range(15)},
    )
    paths = compute_propagation_paths(cluster, graph, max_depth=5)
    for p in paths:
        assert len(p) <= 5


def test_max_paths_caps_total_count() -> None:
    """Pathological combinatorial graph capped by max_paths."""
    # leaf.py + 5 intermediate files all importing leaf, each connected to root.
    leaf = _file("leaf.py")
    root = _file("root.py")
    intermediates = [_file(f"mid{i}.py") for i in range(5)]
    nodes = [leaf, root, *intermediates]
    edges = []
    for mid in intermediates:
        edges.append((mid.relative_path, "leaf.py"))  # mid imports leaf
        edges.append(("root.py", mid.relative_path))  # root imports mid
    graph = _make_graph(nodes=nodes, edges=edges)
    cluster = _cluster(
        source_file="leaf.py",
        observed_in={"leaf.py", "root.py"},
    )
    paths = compute_propagation_paths(cluster, graph, max_paths=2)
    # At most max_paths node-level paths × re-projection (file-level may
    # collapse duplicates), plus the always-present (leaf,).
    assert len(paths) <= 3
    assert ("leaf.py",) in paths


# ---------------------------------------------------------------------------
# Determinism
# ---------------------------------------------------------------------------


def test_paths_are_sorted_deterministically() -> None:
    """Two runs on the same input produce identical tuples in the same order."""
    a, b, c = _file("a.py"), _file("b.py"), _file("c.py")
    graph = _make_graph(
        nodes=[a, b, c],
        edges=[("a.py", "b.py"), ("b.py", "c.py")],
    )
    cluster = _cluster(source_file="c.py", observed_in={"a.py", "b.py", "c.py"})
    paths_a = compute_propagation_paths(cluster, graph)
    paths_b = compute_propagation_paths(cluster, graph)
    assert paths_a == paths_b
    # Sorted by length then lexico: shortest first.
    assert paths_a[0] == ("c.py",)
    assert len(paths_a[1]) <= len(paths_a[2])


# ---------------------------------------------------------------------------
# Exposition
# ---------------------------------------------------------------------------


def test_compute_propagation_paths_exported() -> None:
    from vulnchain import agents

    assert hasattr(agents, "compute_propagation_paths")
    assert "compute_propagation_paths" in agents.__all__
