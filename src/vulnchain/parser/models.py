"""Data models for the Parser agent.

Mirrors the formal output of the Parseur agent defined in the thesis spec
(approche-vulnchain.tex, §6.2): a ProjectGraph is the tuple
``<V, E, T, C, U>``.

- ``V``: nodes (files or super-nodes representing contracted SCCs)
- ``E``: directed dependency edges in the contracted DAG G'
- ``T``: reverse-topological order produced by Kahn (leaves first)
- ``C``: strongly-connected components originally detected
- ``U``: imports that could not be resolved to a file in the project
"""

from __future__ import annotations

from enum import StrEnum
from pathlib import Path

from pydantic import BaseModel, ConfigDict, Field


class Language(StrEnum):
    """Supported source languages (spec §1, hypothesis H-M1)."""

    PYTHON = "python"
    JAVASCRIPT = "javascript"
    # Sprint 17 — templates (HTML/Jinja/EJS/...) included as *leaf* nodes:
    # no import extraction (no tree-sitter grammar), but they appear in the
    # graph (and its diagrams) and are analysed locally by the Analyzer, where
    # XSS / hardcoded secrets frequently live.
    TEMPLATE = "template"


class EdgeKind(StrEnum):
    """Semantic provenance attached to a project-graph edge (V6)."""

    IMPORT = "import"
    TEMPLATE = "template"
    MIDDLEWARE = "middleware"
    ROUTE = "route"
    CALL = "call"
    DATA_FLOW = "data_flow"
    TAINT = "taint"
    EXTERNAL = "external"




class GraphBackend(StrEnum):
    """Graph-construction backend used by the parser (V6)."""

    IMPORT = "import"
    HYBRID = "hybrid"
    EXTERNAL = "external"


class SemanticFactKind(StrEnum):
    """Lightweight semantic facts extracted without an LLM (V6)."""

    SOURCE = "source"
    SINK = "sink"
    SANITIZER = "sanitizer"
    MIDDLEWARE = "middleware"
    ROUTE = "route"
    TAINT_PATH = "taint_path"


class SemanticFact(BaseModel):
    """Auditable semantic evidence attached to a source file."""

    model_config = ConfigDict(frozen=True)

    file: str
    kind: SemanticFactKind
    line: int = Field(ge=1)
    symbol: str
    evidence: str

class UnresolvedReason(StrEnum):
    """Why an import could not be resolved to a project file (spec §2c)."""

    EXTERNAL = "external"          # Third-party package, not in F.
    DYNAMIC = "dynamic"            # JS dynamic import() with non-literal arg.
    INVALID_RELATIVE = "invalid_relative"  # Relative path escaping the root.
    NOT_FOUND = "not_found"        # Looks internal but no matching file.


class FileNode(BaseModel):
    """A single source file discovered in the project root.

    Spec §1: discovery output. The ``sha256`` field provides traceability and
    deduplication across runs (used later by the experiment harness for cache
    hits).
    """

    model_config = ConfigDict(frozen=True)

    path: Path = Field(description="Absolute filesystem path.")
    relative_path: str = Field(description="POSIX path relative to project root.")
    language: Language
    size_bytes: int = Field(ge=0)
    sha256: str = Field(min_length=64, max_length=64, description="Hex digest of file bytes.")

    @property
    def node_id(self) -> str:
        """Stable identifier for graph operations (the relative path)."""
        return self.relative_path


class SuperNode(BaseModel):
    """A node aggregating files of a strongly-connected component.

    Created by Tarjan contraction (spec §2d). All files in the SCC will be
    concatenated and analysed in a single LLM call downstream.
    """

    model_config = ConfigDict(frozen=True)

    super_id: str = Field(description="Synthetic id, e.g. 'scc#3'.")
    members: tuple[str, ...] = Field(
        min_length=1,
        description="Relative paths of files in the SCC. Length 1 covers self-loops.",
    )
    language: Language

    @property
    def node_id(self) -> str:
        return self.super_id


GraphNode = FileNode | SuperNode


class Edge(BaseModel):
    """Directed dependency/semantic edge ``u -> v``.

    V5 used untyped file-level dependency edges.  V6 keeps the same direction
    convention (``u`` depends on ``v``) but records *why* the relation exists.
    This preserves backward compatibility for the orchestrator while allowing
    import, template, middleware, route and future data-flow/taint evidence to
    coexist in one graph.

    Edges in the contracted DAG G' satisfy ``π(u) ≠ π(v)`` (intra-SCC edges
    are removed by contraction).
    """

    model_config = ConfigDict(frozen=True)

    source: str = Field(description="node_id of the dependent/caller/consumer.")
    target: str = Field(description="node_id of the dependency/provider.")
    kinds: tuple[EdgeKind, ...] = Field(
        default=(EdgeKind.IMPORT,),
        description="One or more provenance kinds merged for this node pair.",
    )
    evidence: tuple[str, ...] = Field(
        default=(),
        description="Compact deterministic evidence strings explaining the relation.",
    )


class UnresolvedImport(BaseModel):
    """Record of an import that the resolver could not match to a project file.

    Kept for the audit trail and reported in the final summary; does **not**
    contribute edges to the graph (spec §2c, rule 5).
    """

    model_config = ConfigDict(frozen=True)

    source_file: str = Field(description="Relative path of the file containing the import.")
    raw_module: str = Field(description="Module name as written in the source.")
    reason: UnresolvedReason


class StronglyConnectedComponent(BaseModel):
    """A cycle detected during Tarjan contraction (informational).

    A trivial component (single node with no self-loop) is **not** stored
    here; only true cycles of size ≥ 2 (or a single node with a self-edge).
    """

    model_config = ConfigDict(frozen=True)

    members: tuple[str, ...] = Field(min_length=1)
    super_id: str = Field(description="Id of the super-node replacing this SCC.")


class ProjectGraph(BaseModel):
    """The full output of the Parser agent.

    Corresponds to ``P_G = <V, E, T, C, U>`` in the spec (§6.2).
    """

    model_config = ConfigDict(arbitrary_types_allowed=True)

    root: Path = Field(description="Absolute project root.")
    files: list[FileNode] = Field(description="All discovered files (Phase 1 output, before contraction).")
    nodes: list[GraphNode] = Field(description="V: nodes of the contracted DAG (files + super-nodes).")
    edges: list[Edge] = Field(description="E: edges of the contracted DAG.")
    topo_order: list[str] = Field(description="T: node_ids in reverse-topological order (leaves first).")
    cycles: list[StronglyConnectedComponent] = Field(description="C: SCCs detected before contraction.")
    unresolved: list[UnresolvedImport] = Field(description="U: imports not matched to a file in F.")
    projection: dict[str, str] = Field(
        description="π: file relative_path -> node_id in the contracted DAG."
    )
    backend: GraphBackend = Field(
        default=GraphBackend.IMPORT,
        description="Graph-construction backend used for this project graph.",
    )
    semantic_facts: list[SemanticFact] = Field(
        default_factory=list,
        description="Deterministic source/sink/sanitizer/middleware/taint evidence (V6).",
    )

    def node_by_id(self, node_id: str) -> GraphNode:
        """Look up a node (file or super-node) by its id."""
        for n in self.nodes:
            if n.node_id == node_id:
                return n
        raise KeyError(f"Unknown node_id: {node_id}")

    def out_neighbours(self, node_id: str) -> list[str]:
        """Direct dependencies of ``node_id`` in G' (modules it imports)."""
        return [e.target for e in self.edges if e.source == node_id]

    def in_neighbours(self, node_id: str) -> list[str]:
        """Reverse dependencies (modules that import ``node_id``)."""
        return [e.source for e in self.edges if e.target == node_id]

    def assert_invariants(self) -> None:
        """Check post-conditions I1 and I2 from spec §3 and §6.2.

        - I1: every node appears exactly once in ``topo_order``.
        - I2: for every edge (u, v), ``v`` precedes ``u`` (reverse-topo).

        Raises ``AssertionError`` on violation. Used as a cheap runtime gate
        between Phase 3 and Phase 4.
        """
        node_ids = {n.node_id for n in self.nodes}
        topo_set = set(self.topo_order)

        # I1: |T| = |V'| and same set.
        assert len(self.topo_order) == len(self.nodes), (
            f"I1 violated: |T|={len(self.topo_order)} vs |V'|={len(self.nodes)}"
        )
        assert topo_set == node_ids, "I1 violated: topo_order and nodes diverge"

        # I2: reverse topological order.
        idx = {nid: i for i, nid in enumerate(self.topo_order)}
        for e in self.edges:
            assert idx[e.target] < idx[e.source], (
                f"I2 violated: edge {e.source} -> {e.target} but "
                f"idx({e.target})={idx[e.target]} >= idx({e.source})={idx[e.source]}"
            )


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
]
