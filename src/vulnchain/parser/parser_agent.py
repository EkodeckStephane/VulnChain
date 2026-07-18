"""Parser agent — orchestrates Phases 1 to 3 (spec §6.2, Algorithm 4).

Composition rather than inheritance: the work is delegated to focused
helpers (:mod:`discovery`, :mod:`ast_parser`, :mod:`imports`, :mod:`graph`)
and this module wires them together. The single entry point
:func:`run_parser` returns a fully populated :class:`ProjectGraph` that
satisfies the post-conditions I1 and I2.

The Parser is **deterministic**: no LLM call is involved. Calling
:func:`run_parser` twice on the same directory yields byte-identical output
(file ordering is sorted by relative path, super-node ids are assigned in
SCC discovery order which itself is deterministic from the sorted node
set).
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from .ast_parser import parse_file
from .discovery import discover_files
from .graph import contract_cycles, reverse_topological_order
from .imports import ImportResolver, extract_imports
from .models import (
    Edge,
    EdgeKind,
    FileNode,
    GraphBackend,
    Language,
    ProjectGraph,
    UnresolvedImport,
)
from .semantic import enrich_hybrid_edges, extract_semantic_facts, load_external_semantic_edges
from .template_links import extract_template_edges


def run_parser(
    root: Path,
    languages: Iterable[Language] = (Language.PYTHON, Language.JAVASCRIPT),
    *,
    exclude_tests: bool = False,
    exclude_patterns: Iterable[str] = (),
    graph_backend: GraphBackend | str = GraphBackend.IMPORT,
    external_semantic_edges: Path | None = None,
) -> ProjectGraph:
    """Run the full Parser pipeline on ``root`` and return a ProjectGraph.

    The pipeline:

    1. Phase 1 — :func:`discover_files` walks ``root`` and produces the file
       set ``F``.
    2. Phase 2 — for each file: parse with tree-sitter, extract imports,
       resolve them against ``F``. Yields the raw graph ``G = (F, E)``
       and the unresolved-imports record ``U``.
    3. Phase 2d — :func:`contract_cycles` runs Tarjan and produces ``G'``.
    4. Phase 3 — :func:`reverse_topological_order` runs Kahn on ``G'``
       and produces ``T``.

    Returns
    -------
    ProjectGraph
        Validated against invariants I1 and I2. A :class:`AssertionError`
        propagates if either is violated, which would indicate a bug.
    """
    languages = tuple(languages)
    backend = GraphBackend(graph_backend)

    # Phase 1.
    files = discover_files(
        root,
        languages=languages,
        exclude_tests=exclude_tests,
        exclude_patterns=exclude_patterns,
    )

    # Phase 2 — extraction + resolution.
    raw_edges: list[Edge] = []
    unresolved: list[UnresolvedImport] = []
    resolver = ImportResolver(files, root)
    for f in files:
        # Templates have no tree-sitter grammar and no import semantics: they
        # are leaf nodes (0 deps) — present in the graph (and its diagrams) and
        # analysed locally, but never import-parsed (Sprint 17).
        if f.language is Language.TEMPLATE:
            continue
        try:
            source, tree = parse_file(f.path, f.language)
        except OSError:
            # File became unreadable between discovery and parse; skip it.
            # No edge, no unresolved record — the file just contributes 0 deps.
            continue
        for imp in extract_imports(tree.root_node, source, f.language):
            outcome = resolver.resolve(imp, f)
            if isinstance(outcome, UnresolvedImport):
                unresolved.append(outcome)
            else:
                # No self-loop: ``a -> a`` is meaningless and would fool Tarjan.
                if outcome != f.relative_path:
                    raw_edges.append(Edge(source=f.relative_path, target=outcome, kinds=(EdgeKind.IMPORT,), evidence=(f"import:{imp.module}",)))
            # ``from PKG import sub`` — also link the imported submodule file(s),
            # not just the package (Story S17.9). Carries propagation edges the
            # package-only resolution would miss.
            for target in resolver.resolve_submodule_targets(imp, f):
                if target != f.relative_path:
                    raw_edges.append(Edge(source=f.relative_path, target=target, kinds=(EdgeKind.IMPORT,), evidence=(f"submodule:{imp.module}",)))

    # Phase 2e — view/template edges (render calls + template inheritance).
    # These are internal dependencies the import graph cannot see, so views are
    # no longer isolated. Only edges resolving to files in F are added.
    for src, dst in extract_template_edges(files, root):
        if src != dst:
            raw_edges.append(Edge(source=src, target=dst, kinds=(EdgeKind.TEMPLATE,), evidence=("template-link",)))

    # V6 semantic enrichment.  The default IMPORT backend is byte-for-byte
    # compatible with V5 graph topology.  HYBRID adds deterministic semantic
    # facts and conservative middleware relations; EXTERNAL additionally loads
    # file-level edges exported by a Joern/CodeQL adapter.
    semantic_facts = []
    if backend in {GraphBackend.HYBRID, GraphBackend.EXTERNAL}:
        semantic_facts = extract_semantic_facts(files)
        raw_edges = enrich_hybrid_edges(files, raw_edges, semantic_facts)
    if external_semantic_edges is not None:
        raw_edges.extend(load_external_semantic_edges(external_semantic_edges))

    # Phase 2d.
    nodes, edges, cycles, projection = contract_cycles(files, raw_edges)

    # Phase 3.
    topo = reverse_topological_order(nodes, edges)

    pg = ProjectGraph(
        root=root.resolve(),
        files=files,
        nodes=nodes,
        edges=edges,
        topo_order=topo,
        cycles=cycles,
        unresolved=_dedupe_unresolved(unresolved),
        projection=projection,
        backend=backend,
        semantic_facts=semantic_facts,
    )
    pg.assert_invariants()
    return pg


def _dedupe_unresolved(items: list[UnresolvedImport]) -> list[UnresolvedImport]:
    """Drop duplicates while preserving first-seen order.

    Useful in Python where ``import os`` may appear in many files; reporting
    it ``N`` times in the audit log adds noise without adding signal.
    """
    seen: set[tuple[str, str, str]] = set()
    out: list[UnresolvedImport] = []
    for u in items:
        key = (u.source_file, u.raw_module, u.reason.value)
        if key in seen:
            continue
        seen.add(key)
        out.append(u)
    return out


__all__ = ["run_parser"]


# Re-export commonly-used names for convenience.
def _convenience_exports() -> None:  # pragma: no cover
    """Documentation-only: list the symbols re-exported via ``from .parser import *``."""
    _ = FileNode
