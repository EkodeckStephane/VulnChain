"""Reporter consolidation utilities — flatten + deduplicate (spec §6.5, §22.5).

Pure deterministic helpers consumed by the Reporter agent (S4.4-S4.7).
No LLM call, no I/O — just data shaping.

Pipeline (per spec §6.5 lines 1-2):

1. :func:`flatten_reports` — turn the per-file ``R : V → P_rep`` mapping
   into a flat list of :class:`FlatVuln` entries, each annotated with
   provenance: where the vulnerability originated (``source_file``),
   where it was seen this round (``observed_in_file``), and its
   propagation status when applicable.
2. :func:`deduplicate` — group equivalent entries by the ``~`` relation
   defined in spec §22.5 and pick a canonical representative per cluster.

The relation is reflexive and symmetric but **not transitive**, so the
deduplication is greedy: an entry joins the first cluster that contains
any equivalent member.
"""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING

from ..parser.models import FileNode, ProjectGraph, SuperNode
from .models import (
    LocalReport,
    PropagatedReport,
    PropagationStatus,
    ReportStatus,
    Vulnerability,
)

if TYPE_CHECKING:
    from ..security_flow import SecurityFlowGraph


def _normalize_path(file_path: str, project_root: Path | str) -> str:
    """Return ``file_path`` as POSIX relative to ``project_root`` when possible.

    The Propagator agent receives absolute paths and emits absolute paths
    back in its responses (``inherited.source_file``, ``propagation_path``).
    The ProjectGraph.projection, however, indexes files by their relative
    POSIX path. Without this normalisation, downstream lookups (notably
    :func:`compute_propagation_paths`) silently fall back to the trivial
    length-1 path, hiding all inter-file propagation.

    Returned value:

    - If ``file_path`` is already relative and resolvable inside
      ``project_root``, it is returned unchanged (POSIX-normalised).
    - If absolute and located inside ``project_root``, the relative
      POSIX path is returned.
    - Otherwise the input is returned verbatim (defensive: do not lose
      data for cross-project corner cases).
    """
    root = Path(project_root)
    try:
        p = Path(file_path)
        if p.is_absolute():
            try:
                root_resolved = root.resolve()
                if p.is_relative_to(root_resolved):
                    return p.relative_to(root_resolved).as_posix()
            except (OSError, ValueError):
                pass
        # Already relative: re-canonicalise to POSIX without leading "./".
        return Path(file_path).as_posix()
    except (TypeError, ValueError):
        return file_path


_LINE_DISTANCE_THRESHOLD = 2
_DEFAULT_MAX_DEPTH = 10
_DEFAULT_MAX_PATHS = 50

# Story S20.1 / S20.2 — Strict dedup mode.
# v6 alpha measurements (2026-05-28) showed that CWE-22 vulns on routes.py
# lines 68 and 71 were counted twice because line distance = 3 > 2 — but they
# were the *same* finding emitted at slightly different anchors. Conversely,
# legitimate distinct vulns on lines 10 and 12 should NOT be merged. The right
# threshold depends on the project's coding style; we expose it as a
# parameter to ``deduplicate(... , line_distance=N)`` so the runtime can pick
# the value that matches the experiment protocol. Default stays at 2 for
# backward compatibility with the existing Reporter contract; ``--dedup-lines 0``
# from the CLI activates the strict mode.


@dataclass(frozen=True)
class FlatVuln:
    """Flattened view of a single vulnerability with its provenance.

    Attributes
    ----------
    vulnerability:
        The 7-tuple :class:`Vulnerability` itself.
    source_file:
        File where the vulnerability was *originally* detected
        (``f_src(v)``). For local vulnerabilities this equals
        ``observed_in_file``; for inherited ones it points to the
        ancestor leaf where the issue was first flagged.
    observed_in_file:
        File whose report carried this entry — the path of the
        :class:`LocalReport` or :class:`PropagatedReport` it came from.
    status:
        Propagation status when the entry comes from
        :attr:`PropagatedReport.vulnerabilities_inherited`. ``None`` for
        locally-detected vulnerabilities (which carry no σ).
    """

    vulnerability: Vulnerability
    source_file: str
    observed_in_file: str
    status: PropagationStatus | None


@dataclass(frozen=True)
class VulnCluster:
    """Equivalence cluster of :class:`FlatVuln` under the ``~`` relation.

    The cluster aggregates every observation of "the same" vulnerability
    across the project, keeping a deterministic canonical
    :attr:`representative` (highest severity, then lowest line, then
    first encountered).

    The :attr:`statuses` set captures every propagation status seen for
    this cluster — used by the Reporter to project the ``N``
    (neutralized) and ``A`` (amplified) sub-sets in §6.5. ``None`` is
    filtered out at construction time since locally-detected
    vulnerabilities never contribute to N/A.
    """

    representative: Vulnerability
    source_file: str
    cwe_id: str
    members: tuple[FlatVuln, ...]
    observed_in_files: frozenset[str] = field(default_factory=frozenset)
    statuses: frozenset[PropagationStatus] = field(default_factory=frozenset)


def flatten_reports(
    reports: Mapping[str, LocalReport | PropagatedReport],
    *,
    project_root: Path | str | None = None,
) -> list[FlatVuln]:
    """Flatten ``reports`` into a deterministic list of :class:`FlatVuln`.

    Iteration order is the sorted order of the mapping's keys, so the
    output is reproducible across runs (helpful for the Reporter's
    snapshot tests). Reports whose ``status`` is ``ERROR`` are skipped
    silently — they carry no vulnerabilities by post-condition.

    When ``project_root`` is provided, all file paths (``source_file``,
    ``observed_in_file``) are normalised to POSIX paths relative to it
    via :func:`_normalize_path`. This is essential because the
    Propagator agent receives and emits absolute paths, while every
    downstream consumer (``ProjectGraph.projection``, the YAML ground
    truth, the matching machinery) operates in the relative-POSIX
    world. Without normalisation, clusters created from the
    Propagator's output never match clusters from the Analyzer's
    output (Story S14.4).
    """
    def _norm(s: str) -> str:
        return _normalize_path(s, project_root) if project_root is not None else s

    flat: list[FlatVuln] = []
    for file_path in sorted(reports):
        report = reports[file_path]
        if report.status is ReportStatus.ERROR:
            continue
        report_file = _norm(report.file_path)
        if isinstance(report, LocalReport):
            for vuln in report.vulnerabilities:
                flat.append(
                    FlatVuln(
                        vulnerability=vuln,
                        source_file=report_file,
                        observed_in_file=report_file,
                        status=None,
                    )
                )
        elif isinstance(report, PropagatedReport):
            for vuln in report.vulnerabilities_local:
                flat.append(
                    FlatVuln(
                        vulnerability=vuln,
                        source_file=report_file,
                        observed_in_file=report_file,
                        status=None,
                    )
                )
            for inherited in report.vulnerabilities_inherited:
                # A NOT_APPLICABLE inherited vulnerability does **not** propagate
                # to this file (the propagation gate, Story S18.2, decided the
                # vulnerable symbol is not used here). Skipping it removes the
                # file from the cluster's ``observed_in_files``, so it no longer
                # generates a propagation path/relation. The source detection is
                # unaffected (it comes from the origin's local vulnerabilities),
                # hence H1 (≡ C2) is preserved — only spurious propagation is cut.
                if inherited.status is PropagationStatus.NOT_APPLICABLE:
                    continue
                flat.append(
                    FlatVuln(
                        vulnerability=inherited.original,
                        source_file=_norm(inherited.source_file),
                        observed_in_file=report_file,
                        status=inherited.status,
                    )
                )
    return flat


def deduplicate(
    flat: Sequence[FlatVuln],
    *,
    line_distance: int = _LINE_DISTANCE_THRESHOLD,
) -> list[VulnCluster]:
    """Group ``flat`` into equivalence clusters using the ``~`` relation.

    The relation (spec §22.5, parameterised by S20.2) is::

        v_a ~ v_b ⇔ cwe_id(a) == cwe_id(b)
                  ∧ source_file(a) == source_file(b)
                  ∧ |line(a) - line(b)| ≤ line_distance

    With ``line_distance=2`` (default) the relation is reflexive and
    symmetric but **not transitive**: a member can act as a "bridge"
    between two entries (lines 10 and 14 with a 12 in between).
    ``line_distance=0`` activates the strict mode where only exact line
    matches collapse.

    Parameters
    ----------
    flat:
        Flattened :class:`FlatVuln` entries to cluster (typically produced
        by :func:`flatten_reports`).
    line_distance:
        Maximum line distance for two entries (same CWE, same source file)
        to be considered equivalent. Default ``2`` for backward
        compatibility with spec §22.5. Set ``0`` for strict dedup (exact
        line match only).
    """
    buckets: list[list[FlatVuln]] = []
    for entry in flat:
        for bucket in buckets:
            if any(_equivalent(entry, m, line_distance) for m in bucket):
                bucket.append(entry)
                break
        else:
            buckets.append([entry])
    return [_build_cluster(bucket) for bucket in buckets]


def _equivalent(a: FlatVuln, b: FlatVuln, line_distance: int = _LINE_DISTANCE_THRESHOLD) -> bool:
    """Test the ``~`` relation between two :class:`FlatVuln` entries.

    ``line_distance`` defaults to :data:`_LINE_DISTANCE_THRESHOLD` (2) for
    backward compatibility; strict mode passes ``line_distance=0``.
    """
    if a.vulnerability.cwe_id != b.vulnerability.cwe_id:
        return False
    if a.source_file != b.source_file:
        return False
    return abs(a.vulnerability.line - b.vulnerability.line) <= line_distance


def _build_cluster(members: list[FlatVuln]) -> VulnCluster:
    """Pack a list of equivalent ``FlatVuln`` into a :class:`VulnCluster`.

    The representative is picked by ``(severity desc, line asc, first
    encountered)`` — a fully deterministic tie-breaker.
    """
    representative_member = min(
        members,
        key=lambda fv: (-fv.vulnerability.severity.rank, fv.vulnerability.line),
    )
    return VulnCluster(
        representative=representative_member.vulnerability,
        source_file=representative_member.source_file,
        cwe_id=representative_member.vulnerability.cwe_id,
        members=tuple(members),
        observed_in_files=frozenset(m.observed_in_file for m in members),
        statuses=frozenset(m.status for m in members if m.status is not None),
    )


def compute_propagation_paths(
    cluster: VulnCluster,
    project_graph: ProjectGraph,
    *,
    security_flow: SecurityFlowGraph | None = None,
    max_depth: int = _DEFAULT_MAX_DEPTH,
    max_paths: int = _DEFAULT_MAX_PATHS,
    shortest_only: bool = False,
) -> tuple[tuple[str, ...], ...]:
    """Compute the set ``Π`` of propagation paths for a cluster (spec §6.5).

    Returns a deterministic tuple of file-level paths from ``cluster.source_file``
    to each ``observed_in_file``, walking the **inverse** dependency graph
    ("who imports me?"). The result always includes ``(source_file,)`` at
    minimum (the vulnerability is necessarily observed at its source).

    When ``shortest_only`` is True, only the single shortest path per observed
    endpoint is kept (Story S18.3). Enumerating *all* simple paths inflates the
    count combinatorially (293 "paths" for one ``config.py`` finding) without
    adding information: the propagation **relation** ``source → observer`` is
    what matters, and one representative (shortest) path documents it.

    Re-projection from contracted ``node_id`` to file path:

    - ``FileNode`` → its ``relative_path``.
    - ``SuperNode`` → ``source_file`` if member, else ``target_file`` if member,
      else ``members[0]`` (deterministic since the SuperNode tuple is sorted).

    Robustness limits ``max_depth`` and ``max_paths`` cap the search on
    pathological graphs (cliques, deep monorepos). Defaults: 10 / 50.
    """
    # Defensive normalisation — the Propagator agent emits absolute paths
    # in its responses, while ``project_graph.projection`` indexes files by
    # relative POSIX paths. Without this step the lookup below always misses
    # and the function silently degrades to the length-1 fallback, hiding
    # every inter-file propagation. See Story S14.4.
    f_src_raw = cluster.source_file
    f_src = _normalize_path(f_src_raw, project_graph.root)
    observed_files = {_normalize_path(f, project_graph.root) for f in cluster.observed_in_files}
    paths: set[tuple[str, ...]] = {(f_src,)}
    if security_flow is not None:
        for f_obs in sorted(observed_files):
            if f_obs == f_src:
                continue
            flow_paths = list(
                security_flow.file_paths(
                    f_src, f_obs, max_depth=max_depth, max_paths=max_paths
                )
            )
            if shortest_only and flow_paths:
                flow_paths = [min(flow_paths, key=lambda path: (len(path), path))]
            paths.update(flow_paths)

    if f_src not in project_graph.projection:
        return tuple(sorted(paths, key=lambda path: (len(path), path)))

    src_node_id = project_graph.projection[f_src]
    adjacency = _build_inverse_adjacency(project_graph)

    for f_obs in sorted(observed_files):
        if f_obs == f_src:
            continue
        if f_obs not in project_graph.projection:
            continue
        obs_node_id = project_graph.projection[f_obs]
        if src_node_id == obs_node_id:
            # Same SuperNode (SCC): no structural path between members.
            continue

        node_paths = _dfs_paths(
            src_node_id,
            obs_node_id,
            adjacency,
            max_depth=max_depth,
            max_paths=max_paths,
        )
        if not node_paths:
            continue
        file_paths = [
            fp
            for node_path in node_paths
            if (fp := _project_node_path_to_files(node_path, project_graph, f_src, f_obs))
        ]
        if shortest_only and file_paths:
            # One representative (shortest, then lexicographic) per endpoint.
            file_paths = [min(file_paths, key=lambda p: (len(p), p))]
        paths.update(file_paths)

    # Sort by length, then lexicographically for stable output.
    return tuple(sorted(paths, key=lambda p: (len(p), p)))


def _build_inverse_adjacency(project_graph: ProjectGraph) -> dict[str, frozenset[str]]:
    """Materialise the reverse adjacency at the ``node_id`` level.

    For each edge ``u → v`` (``u`` imports ``v``), we record ``u`` as an
    inverse neighbour of ``v``. Building the map once turns each DFS
    lookup from O(|E|) into O(1).
    """
    inverse: dict[str, set[str]] = {}
    for edge in project_graph.edges:
        inverse.setdefault(edge.target, set()).add(edge.source)
    return {node_id: frozenset(neighbours) for node_id, neighbours in inverse.items()}


def _dfs_paths(
    start: str,
    target: str,
    adjacency: dict[str, frozenset[str]],
    *,
    max_depth: int,
    max_paths: int,
) -> list[tuple[str, ...]]:
    """Iterative DFS collecting simple paths from ``start`` to ``target``.

    The graph is the contracted DAG, so simple paths are guaranteed by
    construction. The ``visited`` set is kept for defence in depth
    (and to handle a hypothetical self-loop on a SuperNode).
    """
    if start == target:
        return [(start,)]

    results: list[tuple[str, ...]] = []
    # Stack frames: (current_node, path_so_far, neighbours_iterator)
    frame_path: list[str] = [start]
    frame_visited: set[str] = {start}
    frame_iter: list[Iterator[str]] = [iter(sorted(adjacency.get(start, frozenset())))]

    while frame_iter:
        try:
            nxt = next(frame_iter[-1])
        except StopIteration:
            frame_iter.pop()
            popped = frame_path.pop()
            frame_visited.discard(popped)
            continue

        if nxt in frame_visited:
            continue
        if len(frame_path) >= max_depth:
            continue

        if nxt == target:
            results.append(tuple(frame_path) + (nxt,))
            if len(results) >= max_paths:
                return results
            continue

        frame_path.append(nxt)
        frame_visited.add(nxt)
        frame_iter.append(iter(sorted(adjacency.get(nxt, frozenset()))))

    return results


def _project_node_path_to_files(
    node_path: tuple[str, ...],
    project_graph: ProjectGraph,
    src_file: str,
    target_file: str,
) -> tuple[str, ...]:
    """Translate a node-level path back to file-level relative paths.

    For each ``SuperNode`` in the path, the chosen file is, in priority
    order: ``src_file`` if it belongs, else ``target_file``, else
    ``members[0]`` (deterministic by S1.4's tuple ordering).
    """
    nodes_by_id = {n.node_id: n for n in project_graph.nodes}
    files: list[str] = []
    for node_id in node_path:
        node = nodes_by_id.get(node_id)
        if node is None:
            return ()
        if isinstance(node, FileNode):
            files.append(node.relative_path)
        elif isinstance(node, SuperNode):
            if src_file in node.members:
                files.append(src_file)
            elif target_file in node.members:
                files.append(target_file)
            else:
                files.append(node.members[0])
        else:  # pragma: no cover - defensive
            return ()
    return tuple(files)


__all__ = [
    "FlatVuln",
    "VulnCluster",
    "compute_propagation_paths",
    "deduplicate",
    "flatten_reports",
]
