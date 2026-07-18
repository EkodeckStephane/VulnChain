"""Parser agent — Phases 1 to 3 of the VulnChain pipeline.

Public API:

- :func:`run_parser` — full pipeline: discovery → AST → graph → topo order.
- :class:`ProjectGraph` — the typed output consumed by downstream agents.
- :class:`Language` — supported source languages (Python, JavaScript).
"""

from .models import (
    Edge,
    EdgeKind,
    FileNode,
    GraphBackend,
    GraphNode,
    Language,
    ProjectGraph,
    SemanticFact,
    SemanticFactKind,
    StronglyConnectedComponent,
    SuperNode,
    UnresolvedImport,
    UnresolvedReason,
)
from .parser_agent import run_parser

__all__ = [
    "Edge",
    "EdgeKind",
    "FileNode",
    "GraphBackend",
    "GraphNode",
    "Language",
    "SemanticFact",
    "SemanticFactKind",
    "ProjectGraph",
    "StronglyConnectedComponent",
    "SuperNode",
    "UnresolvedImport",
    "UnresolvedReason",
    "run_parser",
]
