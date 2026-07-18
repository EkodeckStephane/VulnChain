"""End-to-end tests for the Parser agent (Phases 1-3)."""

from __future__ import annotations

from pathlib import Path

from vulnchain.parser import Language, run_parser
from vulnchain.parser.models import SuperNode

FIXTURES = Path(__file__).parent / "fixtures"


def test_python_simple_pipeline() -> None:
    pg = run_parser(FIXTURES / "py_simple")

    assert {f.relative_path for f in pg.files} == {"main.py", "service.py", "utils.py"}
    # No cycles -> no super-nodes.
    assert pg.cycles == []
    assert all(n.node_id in {"main.py", "service.py", "utils.py"} for n in pg.nodes)

    # Edges: main -> service, service -> utils.
    edge_set = {(e.source, e.target) for e in pg.edges}
    assert edge_set == {("main.py", "service.py"), ("service.py", "utils.py")}

    # Topological order, leaves first: utils -> service -> main.
    assert pg.topo_order == ["utils.py", "service.py", "main.py"]

    # `import os` is unresolved as EXTERNAL.
    raw_modules = {u.raw_module for u in pg.unresolved}
    assert "os" in raw_modules


def test_python_cycle_pipeline() -> None:
    pg = run_parser(FIXTURES / "py_cycle")

    super_nodes = [n for n in pg.nodes if isinstance(n, SuperNode)]
    assert len(super_nodes) == 1
    sn = super_nodes[0]
    assert set(sn.members) == {"a.py", "b.py"}

    # main.py -> super-node, super-node has no out-edges (cycle was contracted).
    sources = {e.source for e in pg.edges}
    assert "main.py" in sources
    targets = {e.target for e in pg.edges}
    assert sn.super_id in targets

    # Invariants are checked inside run_parser, but re-assert here.
    pg.assert_invariants()


def test_javascript_simple_pipeline() -> None:
    pg = run_parser(FIXTURES / "js_simple")

    assert {f.relative_path for f in pg.files} == {"main.js", "service.js", "utils.js"}
    edge_set = {(e.source, e.target) for e in pg.edges}
    assert edge_set == {("main.js", "service.js"), ("service.js", "utils.js")}
    assert pg.topo_order == ["utils.js", "service.js", "main.js"]


def test_javascript_cycle_pipeline() -> None:
    pg = run_parser(FIXTURES / "js_cycle")
    super_nodes = [n for n in pg.nodes if isinstance(n, SuperNode)]
    assert len(super_nodes) == 1
    assert set(super_nodes[0].members) == {"a.js", "b.js"}
    pg.assert_invariants()


def test_language_filter_only_python() -> None:
    pg = run_parser(FIXTURES / "js_simple", languages=[Language.PYTHON])
    assert pg.files == []
    assert pg.nodes == []
    assert pg.edges == []
    assert pg.topo_order == []


def test_excludes_dependencies() -> None:
    pg = run_parser(FIXTURES / "mixed_excludes")
    rel = {f.relative_path for f in pg.files}
    assert "app.py" in rel
    assert not any("node_modules" in r for r in rel)
    assert not any("venv" in r for r in rel)


def test_serialisation_roundtrip() -> None:
    pg = run_parser(FIXTURES / "py_simple")
    payload = pg.model_dump(mode="json")
    # Sanity: everything is JSON-serialisable to the level expected by the CLI.
    import json

    blob = json.dumps(payload, default=str)
    assert "main.py" in blob
    assert "topo_order" in blob


def test_pipeline_is_deterministic() -> None:
    a = run_parser(FIXTURES / "py_simple")
    b = run_parser(FIXTURES / "py_simple")
    assert a.topo_order == b.topo_order
    assert {(e.source, e.target) for e in a.edges} == {(e.source, e.target) for e in b.edges}
    assert [f.sha256 for f in a.files] == [f.sha256 for f in b.files]
