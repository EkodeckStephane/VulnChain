"""Tests for Phase 2d + Phase 3 — Tarjan contraction and Kahn topo sort."""

from __future__ import annotations

from pathlib import Path

from vulnchain.parser.graph import contract_cycles, reverse_topological_order
from vulnchain.parser.models import (
    FileNode,
    Language,
    SuperNode,
)


def _file(rel: str, root: Path) -> FileNode:
    return FileNode(
        path=root / rel,
        relative_path=rel,
        language=Language.PYTHON,
        size_bytes=0,
        sha256="0" * 64,
    )


def test_no_cycle_no_supernodes(tmp_path: Path) -> None:
    files = [_file("a.py", tmp_path), _file("b.py", tmp_path), _file("c.py", tmp_path)]
    edges = [("a.py", "b.py"), ("b.py", "c.py")]

    nodes, contracted, cycles, projection = contract_cycles(files, edges)

    assert {n.node_id for n in nodes} == {"a.py", "b.py", "c.py"}
    assert all(isinstance(n, FileNode) for n in nodes)
    assert cycles == []
    assert projection == {"a.py": "a.py", "b.py": "b.py", "c.py": "c.py"}
    assert {(e.source, e.target) for e in contracted} == {("a.py", "b.py"), ("b.py", "c.py")}


def test_cycle_creates_supernode(tmp_path: Path) -> None:
    files = [_file("a.py", tmp_path), _file("b.py", tmp_path), _file("main.py", tmp_path)]
    edges = [("a.py", "b.py"), ("b.py", "a.py"), ("main.py", "a.py")]

    nodes, contracted, cycles, projection = contract_cycles(files, edges)

    super_nodes = [n for n in nodes if isinstance(n, SuperNode)]
    assert len(super_nodes) == 1
    sn = super_nodes[0]
    assert set(sn.members) == {"a.py", "b.py"}
    # Both members project to the super-node id.
    assert projection["a.py"] == sn.super_id
    assert projection["b.py"] == sn.super_id
    # main.py stays as itself.
    assert projection["main.py"] == "main.py"
    # Edge main.py -> super-node, no edge inside the super-node.
    assert (("main.py", sn.super_id),) == tuple((e.source, e.target) for e in contracted)
    assert len(cycles) == 1
    assert set(cycles[0].members) == {"a.py", "b.py"}


def test_kahn_reverse_topological_order(tmp_path: Path) -> None:
    files = [_file("a.py", tmp_path), _file("b.py", tmp_path), _file("c.py", tmp_path)]
    # a -> b -> c   means c is the leaf (no out-edges).
    edges = [("a.py", "b.py"), ("b.py", "c.py")]
    nodes, contracted, _cycles, _proj = contract_cycles(files, edges)
    topo = reverse_topological_order(nodes, contracted)
    # Leaves first: c, then b, then a.
    assert topo == ["c.py", "b.py", "a.py"]


def test_kahn_invariants_hold(tmp_path: Path) -> None:
    files = [_file(f"{c}.py", tmp_path) for c in "abcd"]
    edges = [("a.py", "b.py"), ("a.py", "c.py"), ("b.py", "d.py"), ("c.py", "d.py")]
    nodes, contracted, _cycles, _proj = contract_cycles(files, edges)
    topo = reverse_topological_order(nodes, contracted)

    idx = {n: i for i, n in enumerate(topo)}
    # I1: every node appears exactly once.
    assert len(topo) == len(nodes)
    assert set(topo) == {n.node_id for n in nodes}
    # I2: for every edge u -> v, v precedes u.
    for e in contracted:
        assert idx[e.target] < idx[e.source]


def test_self_loop_is_cycle(tmp_path: Path) -> None:
    files = [_file("a.py", tmp_path)]
    edges = [("a.py", "a.py")]
    nodes, contracted, cycles, projection = contract_cycles(files, edges)
    # A self-loop is a non-trivial SCC and produces a super-node.
    assert len(nodes) == 1
    assert isinstance(nodes[0], SuperNode)
    assert nodes[0].members == ("a.py",)
    assert contracted == []
    assert len(cycles) == 1


def test_parallel_edges_dedup(tmp_path: Path) -> None:
    files = [_file("a.py", tmp_path), _file("b.py", tmp_path), _file("c.py", tmp_path)]
    # Both a and b are in the same SCC (cycle), and both import c.
    edges = [("a.py", "b.py"), ("b.py", "a.py"), ("a.py", "c.py"), ("b.py", "c.py")]
    nodes, contracted, _cycles, _proj = contract_cycles(files, edges)
    super_nodes = [n for n in nodes if isinstance(n, SuperNode)]
    assert len(super_nodes) == 1
    # Only one edge super -> c after dedup.
    assert len([e for e in contracted if e.target == "c.py"]) == 1
