"""Reporter agent — final-report consolidation (spec §6.5).

Glues together the five deterministic helpers (S4.3 flatten + dedupe,
S4.4 propagation paths, S4.5 remediation table) plus a single LLM call
per critical/high vulnerability for the verification procedure (S4.5).

The agent itself contains **no retry logic** — that concern belongs to
the LLM layer. The verification call is gated strictly on severity,
honouring the §22.5 budget constraint (P5).
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping, Sequence

from pydantic import ValidationError

from ..llm.base import LLMClient, LLMError
from ..llm.cache import DiskCache
from ..llm.cost import TokenCounter
from ..llm.orchestrator import call_llm_validated
from ..parser.models import FileNode, ProjectGraph, SuperNode
from ..prompts import build_verification_prompt
from ..security_flow import SecurityFlowGraph
from .consolidation import (
    VulnCluster,
    compute_propagation_paths,
    deduplicate,
    flatten_reports,
)
from .models import (
    DetailedVulnerability,
    FinalReport,
    LocalReport,
    PropagatedReport,
    PropagationStatus,
    Severity,
    Summary,
    VerificationProcedure,
)
from .remediation import lookup_remediation

_VERIFICATION_SEVERITIES: frozenset[Severity] = frozenset(
    {Severity.CRITICAL, Severity.HIGH}
)
_MERMAID_ID_FORBIDDEN = re.compile(r"[^A-Za-z0-9_]")


class ReporterAgent:
    """Reporter agent (spec §6.5).

    Parameters
    ----------
    clients:
        Fallback chain of :class:`LLMClient` instances. Must contain at
        least one client.
    cache:
        Optional :class:`DiskCache` reused across verification calls.
    counter:
        Optional :class:`TokenCounter` for spend accounting.
    max_retries:
        Per-client retry budget (default 2, ``K_max`` from §6.6).
    """

    def __init__(
        self,
        clients: Sequence[LLMClient],
        *,
        cache: DiskCache | None = None,
        counter: TokenCounter | None = None,
        max_retries: int = 2,
    ) -> None:
        if not clients:
            raise ValueError("ReporterAgent requires at least one LLMClient")
        self._clients = tuple(clients)
        self._cache = cache
        self._counter = counter
        self._max_retries = max_retries

    def report(
        self,
        reports: Mapping[str, LocalReport | PropagatedReport],
        graph: ProjectGraph,
        project_name: str,
        *,
        line_distance: int = 2,
        security_flow: SecurityFlowGraph | None = None,
    ) -> FinalReport:
        """Consolidate ``reports`` into a typed :class:`FinalReport` (§6.5).

        Parameters
        ----------
        line_distance:
            Dedup line tolerance (Story S20.2). Default ``2`` is the spec
            §22.5 value; ``0`` activates strict dedup (exact line match
            only). Configurable from the CLI via ``--dedup-lines``.
        """
        if not project_name:
            raise ValueError("project_name must be a non-empty string")

        flat = flatten_reports(reports, project_root=graph.root)
        if not flat:
            return FinalReport(
                project_name=project_name,
                summary=Summary(total_vulnerabilities=0),
                warnings=["Aucun fichier source trouvé"],
            )

        clusters = deduplicate(flat, line_distance=line_distance)

        warnings: list[str] = []
        seen_ids: set[str] = set()
        detailed: list[DetailedVulnerability] = []
        cluster_by_id: dict[str, VulnCluster] = {}

        for cluster in clusters:
            # One representative (shortest) path per endpoint (Story S18.3):
            # enumerating every simple path inflates the count combinatorially
            # without adding information — the source→observer relation is what
            # matters for H2.
            paths = compute_propagation_paths(
                cluster,
                graph,
                security_flow=security_flow,
                shortest_only=True,
            )
            procedure: tuple[str, ...] = ()
            if cluster.representative.severity in _VERIFICATION_SEVERITIES:
                procedure, warning = self._call_verification(cluster, paths)
                if warning:
                    warnings.append(warning)
            remediation = lookup_remediation(cluster.cwe_id)
            dv = self._build_detailed(
                cluster=cluster,
                propagation_paths=paths,
                procedure=procedure,
                remediation=remediation,
                seen_ids=seen_ids,
            )
            detailed.append(dv)
            cluster_by_id[dv.id] = cluster

        detailed = _sort_lexicographic(detailed)
        neutralized = _project_status(
            detailed, cluster_by_id, PropagationStatus.NEUTRALIZED
        )
        amplified = _project_status(
            detailed, cluster_by_id, PropagationStatus.AMPLIFIED
        )

        return FinalReport(
            project_name=project_name,
            summary=_compute_summary(detailed),
            detailed_vulnerabilities=detailed,
            neutralized=neutralized,
            amplified=amplified,
            graph_visualization=_build_mermaid_graph(graph),
            warnings=warnings,
        )

    def _call_verification(
        self,
        cluster: VulnCluster,
        propagation_paths: tuple[tuple[str, ...], ...],
    ) -> tuple[tuple[str, ...], str | None]:
        """Run a single LLM verification call for one cluster.

        Returns the steps tuple and an optional warning string. On any
        LLM-layer failure the steps default to ``()`` and the warning
        carries the diagnostic — the report still ships, just without Θ.
        """
        request = build_verification_prompt(
            vulnerability=cluster.representative,
            source_file=cluster.source_file,
            propagation_paths=propagation_paths,
        )
        try:
            response = call_llm_validated(
                request,
                self._clients,
                cache=self._cache,
                counter=self._counter,
                max_retries=self._max_retries,
            )
        except LLMError as exc:
            warning = (
                f"Verification LLM call failed for {cluster.cwe_id} in "
                f"{cluster.source_file}: {exc}"
            )
            return (), warning

        try:
            procedure = VerificationProcedure.model_validate_json(response.content)
        except ValidationError as exc:
            warning = (
                f"Invalid VerificationProcedure JSON for {cluster.cwe_id} in "
                f"{cluster.source_file}: {exc}"
            )
            return (), warning
        return tuple(procedure.steps), None

    def _build_detailed(
        self,
        *,
        cluster: VulnCluster,
        propagation_paths: tuple[tuple[str, ...], ...],
        procedure: tuple[str, ...],
        remediation: str,
        seen_ids: set[str],
    ) -> DetailedVulnerability:
        """Assemble a :class:`DetailedVulnerability` from a cluster + Π + Θ + ρ."""
        v = cluster.representative
        vuln_id = _make_stable_id(
            cwe_id=v.cwe_id,
            source_file=cluster.source_file,
            line=v.line,
            seen=seen_ids,
        )
        return DetailedVulnerability(
            id=vuln_id,
            cwe_id=v.cwe_id,
            cwe_name=v.cwe_name,
            severity=v.severity,
            source_file=cluster.source_file,
            line=v.line,
            description=v.description,
            propagation_paths=propagation_paths,
            verification_procedure=procedure,
            remediation=remediation,
        )


# ---------------------------------------------------------------------------
# Module-level helpers
# ---------------------------------------------------------------------------


def _make_stable_id(
    *,
    cwe_id: str,
    source_file: str,
    line: int,
    seen: set[str],
) -> str:
    """Build a deterministic, kebab-case-ish id and resolve collisions."""
    slug = source_file.replace("/", "_").replace(".", "_")
    base = f"{cwe_id.lower()}-{slug}-{line}"
    candidate = base
    suffix = 2
    while candidate in seen:
        candidate = f"{base}-{suffix}"
        suffix += 1
    seen.add(candidate)
    return candidate


def _sort_lexicographic(
    detailed: list[DetailedVulnerability],
) -> list[DetailedVulnerability]:
    """Sort by (severity desc, |Π| desc, source_file asc). Spec §22.5."""
    return sorted(
        detailed,
        key=lambda dv: (
            -dv.severity.rank,
            -len(dv.propagation_paths),
            dv.source_file,
        ),
    )


def _project_status(
    detailed: list[DetailedVulnerability],
    cluster_by_id: dict[str, VulnCluster],
    status: PropagationStatus,
) -> list[DetailedVulnerability]:
    """Return the sub-list of ``detailed`` whose cluster carries ``status``."""
    return [dv for dv in detailed if status in cluster_by_id[dv.id].statuses]


def _compute_summary(detailed: list[DetailedVulnerability]) -> Summary:
    """Aggregate sufficient counters (Ω) for the FinalReport (§6.5)."""
    by_severity = Counter(dv.severity.value for dv in detailed)
    by_cwe = Counter(dv.cwe_id for dv in detailed)
    return Summary(
        total_vulnerabilities=len(detailed),
        by_severity=dict(by_severity),
        by_cwe=dict(by_cwe),
    )


def _build_mermaid_graph(graph: ProjectGraph) -> str:
    """Render the contracted DAG as a Mermaid ``graph TD`` block (Γ).

    Returns ``""`` when the graph has no edges. Node ids are sanitised
    to fit Mermaid's identifier grammar; the original label is kept in
    bracketed ``[label]`` form for readability.
    """
    if not graph.edges:
        return ""

    nodes_by_id = {n.node_id: n for n in graph.nodes}
    label_lines: list[str] = []
    edge_lines: list[str] = []
    seen_node_ids: set[str] = set()

    def _record_node(node_id: str) -> str:
        safe = _sanitise_mermaid_id(node_id)
        if node_id not in seen_node_ids:
            label = _node_label(nodes_by_id.get(node_id), node_id)
            label_lines.append(f"  {safe}[{label}];")
            seen_node_ids.add(node_id)
        return safe

    for edge in graph.edges:
        u_safe = _record_node(edge.source)
        v_safe = _record_node(edge.target)
        edge_lines.append(f"  {u_safe} --> {v_safe};")

    return "graph TD;\n" + "\n".join(label_lines + edge_lines)


def _sanitise_mermaid_id(node_id: str) -> str:
    """Replace forbidden characters so ``node_id`` is a valid Mermaid id."""
    return _MERMAID_ID_FORBIDDEN.sub("_", node_id)


def _node_label(node: FileNode | SuperNode | None, fallback: str) -> str:
    """Return a human-readable label for a Mermaid node."""
    if isinstance(node, FileNode):
        return node.relative_path
    if isinstance(node, SuperNode):
        return f"{node.super_id} ({len(node.members)} files)"
    return fallback


__all__ = ["ReporterAgent"]
