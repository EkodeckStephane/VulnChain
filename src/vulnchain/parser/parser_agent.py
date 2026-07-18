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
    FileNode,
    Language,
    ProjectGraph,
    UnresolvedImport,
)
from .template_links import extract_template_edges


def run_parser(
    root: Path,
    languages: Iterable[Language] = (Language.PYTHON, Language.JAVASCRIPT),
    *,
    exclude_tests: bool = False,
    exclude_patterns: Iterable[str] = (),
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

    # Phase 1.
    files = discover_files(
        root,
        languages=languages,
        exclude_tests=exclude_tests,
        exclude_patterns=exclude_patterns,
    )

    # Phase 2 — extraction + resolution.
    raw_edges: list[tuple[str, str]] = []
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
                    raw_edges.append((f.relative_path, outcome))
            # ``from PKG import sub`` — also link the imported submodule file(s),
            # not just the package (Story S17.9). Carries propagation edges the
            # package-only resolution would miss.
            for target in resolver.resolve_submodule_targets(imp, f):
                if target != f.relative_path:
                    raw_edges.append((f.relative_path, target))

    # Phase 2e — view/template edges (render calls + template inheritance).
    # These are internal dependencies the import graph cannot see, so views are
    # no longer isolated. Only edges resolving to files in F are added.
    for src, dst in extract_template_edges(files, root):
        if src != dst:
            raw_edges.append((src, dst))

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
