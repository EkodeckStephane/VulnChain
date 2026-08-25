"""Typed security-flow evidence, independent from the dependency DAG.

The parser's :class:`~vulnchain.parser.models.ProjectGraph` represents
``importer -> imported module`` dependencies and is used to schedule agents.
Security flow has different semantics: a value moves from a source location to
a target location, possibly through calls, routes, middleware and sanitizers.
Keeping both graphs separate prevents data-flow edges from changing parser
invariants or reverse-topological scheduling.
"""

from __future__ import annotations

from enum import StrEnum
from pathlib import PurePosixPath

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class SecurityEdgeKind(StrEnum):
    """Closed vocabulary for normalized security-flow relations."""

    DATA_FLOW = "data_flow"
    TAINT = "taint"
    CALL = "call"
    ROUTE = "route"
    MIDDLEWARE = "middleware"
    SANITIZER = "sanitizer"
    TEMPLATE = "template"
    OTHER = "other"


def normalize_project_path(value: str) -> str:
    """Return a canonical project-relative POSIX path.

    Absolute paths and parent traversal are rejected because persisted
    evidence must remain portable across replication environments.
    """

    candidate = value.strip().replace("\\", "/")
    path = PurePosixPath(candidate)
    if not candidate or candidate == ".":
        raise ValueError("security-flow file path must be non-empty")
    if path.is_absolute() or ".." in path.parts:
        raise ValueError(
            f"security-flow file path must be project-relative: {value!r}"
        )
    return path.as_posix()


class SecurityFlowLocation(BaseModel):
    """A source-code location referenced by external analysis evidence."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    file: str = Field(min_length=1)
    line: int | None = Field(default=None, ge=1)
    column: int | None = Field(default=None, ge=1)
    symbol: str | None = None

    @field_validator("file")
    @classmethod
    def _normalize_file(cls, value: str) -> str:
        return normalize_project_path(value)


class SecurityFlowEdge(BaseModel):
    """One directed, typed relation in a security-flow path."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    source: SecurityFlowLocation
    target: SecurityFlowLocation
    kind: SecurityEdgeKind
    provider: str = Field(min_length=1)
    rule_id: str | None = None
    cwe_ids: tuple[str, ...] = Field(default_factory=tuple)
    path_id: str | None = None
    message: str | None = None

    @field_validator("cwe_ids")
    @classmethod
    def _canonical_cwes(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        canonical: list[str] = []
        for value in values:
            item = value.strip().upper()
            if not item.startswith("CWE-") or not item[4:].isdigit():
                raise ValueError(f"invalid CWE identifier: {value!r}")
            normalized = f"CWE-{int(item[4:])}"
            if normalized not in canonical:
                canonical.append(normalized)
        return tuple(canonical)

    @property
    def is_inter_file(self) -> bool:
        return self.source.file != self.target.file


class SecurityFlowGraph(BaseModel):
    """Normalized external security evidence for one analyzed project."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    provider: str = Field(min_length=1)
    edges: tuple[SecurityFlowEdge, ...] = Field(default_factory=tuple)
    artifact_source: str | None = None
    results_seen: int = Field(default=0, ge=0)
    code_flows_seen: int = Field(default=0, ge=0)
    skipped_locations: int = Field(default=0, ge=0)

    @model_validator(mode="after")
    def _provider_consistency(self) -> SecurityFlowGraph:
        inconsistent = [edge.provider for edge in self.edges if edge.provider != self.provider]
        if inconsistent:
            raise ValueError("every security-flow edge must use the graph provider")
        return self

    @property
    def inter_file_edges(self) -> tuple[SecurityFlowEdge, ...]:
        return tuple(edge for edge in self.edges if edge.is_inter_file)

    def incoming(self, file: str) -> tuple[SecurityFlowEdge, ...]:
        """Return all normalized edges entering ``file``."""

        canonical = normalize_project_path(file)
        return tuple(edge for edge in self.edges if edge.target.file == canonical)

    def outgoing(self, file: str) -> tuple[SecurityFlowEdge, ...]:
        """Return all normalized edges leaving ``file``."""

        canonical = normalize_project_path(file)
        return tuple(edge for edge in self.edges if edge.source.file == canonical)

    def file_paths(
        self,
        source: str,
        target: str,
        *,
        max_depth: int = 10,
        max_paths: int = 50,
    ) -> tuple[tuple[str, ...], ...]:
        """Return deterministic simple file paths over typed flow edges."""

        start = normalize_project_path(source)
        end = normalize_project_path(target)
        if max_depth < 0 or max_paths < 1:
            raise ValueError("max_depth must be non-negative and max_paths positive")
        if start == end:
            return ((start,),)

        adjacency: dict[str, set[str]] = {}
        for edge in self.edges:
            adjacency.setdefault(edge.source.file, set()).add(edge.target.file)

        paths: list[tuple[str, ...]] = []

        def _visit(current: str, path: tuple[str, ...]) -> None:
            if len(paths) >= max_paths or len(path) - 1 >= max_depth:
                return
            for neighbour in sorted(adjacency.get(current, ())):
                if neighbour in path:
                    continue
                candidate = (*path, neighbour)
                if neighbour == end:
                    paths.append(candidate)
                    if len(paths) >= max_paths:
                        return
                else:
                    _visit(neighbour, candidate)

        _visit(start, (start,))
        return tuple(sorted(paths, key=lambda path: (len(path), path)))


__all__ = [
    "SecurityEdgeKind",
    "SecurityFlowEdge",
    "SecurityFlowGraph",
    "SecurityFlowLocation",
    "normalize_project_path",
]
