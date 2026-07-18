from __future__ import annotations

import json
from pathlib import Path

from vulnchain.parser import GraphBackend, Language, run_parser
from vulnchain.parser.models import EdgeKind, SemanticFactKind
from vulnchain.parser.semantic import load_external_semantic_edges

LANGS = (Language.PYTHON, Language.JAVASCRIPT, Language.TEMPLATE)


def test_hybrid_backend_adds_middleware_edge_on_eta_fixture() -> None:
    root = Path(__file__).parents[1] / "test_data" / "webapp_eta"
    base = run_parser(root, languages=LANGS, graph_backend=GraphBackend.IMPORT)
    hybrid = run_parser(root, languages=LANGS, graph_backend=GraphBackend.HYBRID)

    base_pairs = {(e.source, e.target) for e in base.edges}
    hybrid_edges = {(e.source, e.target): e for e in hybrid.edges}

    pair = ("sqli/views.py", "sqli/middlewares.py")
    assert pair not in base_pairs
    assert pair in hybrid_edges
    assert EdgeKind.MIDDLEWARE in hybrid_edges[pair].kinds
    assert any(f.kind is SemanticFactKind.MIDDLEWARE for f in hybrid.semantic_facts)


def test_hybrid_backend_extracts_deterministic_taint_fact(tmp_path: Path) -> None:
    src = tmp_path / "app.py"
    src.write_text(
        "from flask import request\n"
        "import os\n"
        "def endpoint():\n"
        "    cmd = request.args.get('cmd')\n"
        "    os.system(cmd)\n",
        encoding="utf-8",
    )
    graph = run_parser(
        tmp_path,
        languages=(Language.PYTHON,),
        graph_backend=GraphBackend.HYBRID,
    )
    kinds = {fact.kind for fact in graph.semantic_facts}
    assert SemanticFactKind.SOURCE in kinds
    assert SemanticFactKind.SINK in kinds
    assert SemanticFactKind.TAINT_PATH in kinds


def test_external_semantic_edge_loader_accepts_jsonl(tmp_path: Path) -> None:
    p = tmp_path / "edges.jsonl"
    p.write_text(
        json.dumps(
            {
                "source": "a.py",
                "target": "b.py",
                "kind": "taint",
                "evidence": ["source:x", "sink:y"],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    edges = load_external_semantic_edges(p)
    assert len(edges) == 1
    assert edges[0].source == "a.py"
    assert edges[0].target == "b.py"
    assert edges[0].kinds == (EdgeKind.TAINT,)


def test_import_backend_remains_default() -> None:
    root = Path(__file__).parents[1] / "tests" / "fixtures" / "py_simple"
    implicit = run_parser(root)
    explicit = run_parser(root, graph_backend=GraphBackend.IMPORT)
    assert implicit.model_dump(mode="json") == explicit.model_dump(mode="json")
