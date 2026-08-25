"""Full-pipeline scan orchestrator (spec §22.3 — Phase 4 main loop).

Wires the four agents into a single ``run(path, project_name) → FinalReport``
method. The flow follows the algorithm from §22.3 verbatim:

1. **Phase 1-3** — :func:`vulnchain.parser.run_parser` produces the
   ``ProjectGraph``.
2. **Phase 4** — for each ``node_id`` in ``graph.topo_order`` (leaves
   first), branch on ``out_neighbours``:

   - empty (leaf) → :class:`AnalyzerAgent.analyze` (mode local).
   - non-empty (depends on others) → **both** :class:`AnalyzerAgent.analyze`
     **and** :class:`PropagatorAgent.propagate`. **Only the Analyzer's
     locals are kept** (Story S19.3.2). The Propagator contributes
     ``vulnerabilities_inherited`` (with PROP/AMPL/NEUTR/NA classification)
     and ``linkages`` (re-indexed against the Analyzer's locals).

   **History** : S17.5 ran both agents but discarded everything the
   Propagator emitted (no inherited classification stored, no linkages).
   S19.3 went propagator-only on non-leaves and lost recall. S19.3.1
   union-merged the two local lists — but v6 measurements on alpha,
   epsilon and zeta (2026-05-28) showed the Propagator's locals add FPs
   that degrade precision by 2-4 %. **S19.3.2** keeps the Analyzer
   authoritative on locals (guaranteeing ``VC ≥ C2`` on local detection)
   while preserving the value-add of S19.x: inherited statuses + linkages.
3. **Phase 5** — :class:`ReporterAgent.report` consolidates everything
   into the final :class:`FinalReport`.

The orchestrator instantiates its three sub-agents with the same shared
config (clients, cache, counter, max_retries). SuperNodes (cycles
contracted by the Parser) are handled by issuing **one agent call per
member**, all with the same context — the simple option that preserves
the "one report per file" mental model.
"""

from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from pathlib import Path

from ..llm.base import LLMClient
from ..llm.cache import DiskCache
from ..llm.cost import TokenCounter
from ..parser import Language, run_parser
from ..parser.models import FileNode, ProjectGraph, SuperNode
from ..security_flow import SecurityFlowEdge, SecurityFlowGraph, flow_processing_groups
from .analyzer import AnalyzerAgent
from .local_auditor import LocalAuditor
from .models import (
    FinalReport,
    Linkage,
    LocalReport,
    PropagatedReport,
    ReportStatus,
    Vulnerability,
)
from .propagator import PropagatorAgent
from .reporter import ReporterAgent

# Same threshold as ``consolidation._LINE_DISTANCE_THRESHOLD`` so the merge
# discipline at the scan level matches what the Reporter would do downstream
# (kept as a local constant to avoid cross-module coupling at import time).
_MERGE_LINE_DISTANCE = 2


class ScanOrchestrator:
    """Full-pipeline orchestrator (spec §22.3).

    Parameters
    ----------
    clients:
        Fallback chain of :class:`LLMClient` instances. Must contain at
        least one client. Shared across the three sub-agents.
    cache, counter, max_retries:
        Forwarded to every sub-agent.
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
            raise ValueError("ScanOrchestrator requires at least one LLMClient")
        self._analyzer = AnalyzerAgent(
            clients=clients, cache=cache, counter=counter, max_retries=max_retries
        )
        self._propagator = PropagatorAgent(
            clients=clients, cache=cache, counter=counter, max_retries=max_retries
        )
        self._reporter = ReporterAgent(
            clients=clients, cache=cache, counter=counter, max_retries=max_retries
        )
        # S20.3 — opt-in LLM audit of low-confidence local vulns. Stays lazy
        # so the audit only fires when `verify_low_confidence` is set on .run().
        self._auditor = LocalAuditor(
            clients=clients, cache=cache, counter=counter, max_retries=max_retries
        )

    def run(
        self,
        path: str | Path,
        project_name: str,
        *,
        mode: str = "prop",
        languages: Iterable[Language] = (Language.PYTHON, Language.JAVASCRIPT),
        exclude_tests: bool = False,
        exclude_patterns: Iterable[str] = (),
        line_distance: int = 2,
        verify_low_confidence: float | None = None,
        propagator_local_threshold: float = 1.01,
        security_flow: SecurityFlowGraph | None = None,
        on_report: Callable[[str, LocalReport | PropagatedReport], None] | None = None,
    ) -> FinalReport:
        """Run the full pipeline (Phases 1-5) on ``path`` and return a FinalReport.

        Parameters
        ----------
        mode:
            Pipeline variant (Story S19.4):

            - ``"prop"`` (default) — augmented pipeline post-S19.3: Analyzer on
              leaves, Propagator on non-leaves (single LLM call carrying both
              local-detection-with-context and inherited classification).
            - ``"iso"`` — baseline-C2 pipeline: Analyzer on **every** file
              (leaf or not), no context propagation, no Propagator calls. Used
              for the paired H1 comparison (F1_prop vs F1_iso).
            - ``"flow"`` — two-pass V14 pipeline: isolated analysis on every
              file, followed by typed source-to-target propagation using the
              required ``security_flow`` graph.

        ``on_report`` (optional) is invoked as ``on_report(relative_path, report)``
        immediately after each module is analysed — used by the experiment runner
        to stream per-module reports to disk for full traceability and resume.
        Default ``None`` preserves the historical behaviour.
        """
        if not project_name:
            raise ValueError("project_name must be a non-empty string")
        if mode not in {"prop", "iso", "flow"}:
            raise ValueError(
                f"mode must be one of 'prop', 'iso' or 'flow'; got {mode!r}"
            )
        if mode == "flow" and security_flow is None:
            raise ValueError("mode='flow' requires a SecurityFlowGraph")

        root = Path(path)
        if not root.exists():
            raise ValueError(f"path does not exist: {root}")
        if not root.is_dir():
            raise ValueError(f"path must be a directory: {root}")

        # Phase 1-3: Parser.
        graph = run_parser(
            root,
            languages=languages,
            exclude_tests=exclude_tests,
            exclude_patterns=exclude_patterns,
        )

        # Phase 4: alternation Analyzer / Propagator in reverse-topo order.
        files_by_relpath = {f.relative_path: f for f in graph.files}
        reports: dict[str, LocalReport | PropagatedReport] = {}

        if mode == "flow":
            assert security_flow is not None  # narrowed by the validation above
            effective_flow = _scope_security_flow(security_flow, set(files_by_relpath))
            reports = self._run_flow_mode(
                root,
                files_by_relpath,
                effective_flow,
                propagator_local_threshold=propagator_local_threshold,
                on_report=on_report,
            )
            if verify_low_confidence is not None:
                reports = self._audit_low_confidence_locals(
                    reports, files_by_relpath, threshold=verify_low_confidence
                )
            return self._reporter.report(
                reports=reports,
                graph=graph,
                project_name=project_name,
                line_distance=line_distance,
                security_flow=effective_flow,
            )

        for node_id in graph.topo_order:
            node = graph.node_by_id(node_id)
            files = self._resolve_node_to_files(node, files_by_relpath)
            if not files:
                continue  # Defensive: SuperNode whose members are missing from F.

            deps_node_ids = graph.out_neighbours(node_id)
            # Branch on (mode, leaf-ness). In iso mode, every file goes through
            # the Analyzer regardless of its position in the dependency DAG —
            # that's the C2 baseline by construction.
            is_leaf = not deps_node_ids
            run_analyzer_only = is_leaf or mode == "iso"
            if run_analyzer_only:
                # Analyzer-only. On the RELATIVE path so the cache key matches
                # the C2 isolated baseline; VulnChain's iso run reuses any
                # leaf-Analyzer cache entries transparently.
                for file in files:
                    report = self._analyzer.analyze(
                        file.relative_path, _read_code(file.path)
                    )
                    reports[file.relative_path] = report
                    if on_report is not None:
                        on_report(file.relative_path, report)
            else:
                # Non-leaf, mode="prop" — S19.3.2 audit-first-with-inheritance:
                #   1. Analyzer detects local vulns (authoritative for locals).
                #   2. Propagator runs with inherited context, contributing
                #      ONLY classification of inherited vulns and linkages.
                #      Its `vulnerabilities_local` are dropped — they were
                #      adding FPs (+2 to +4 % precision loss measured on v6
                #      alpha/epsilon/zeta) without adding TPs.
                #   3. Linkages emitted by the Propagator are re-indexed
                #      against the Analyzer's locals (matched by cwe+line);
                #      those whose local target has no Analyzer equivalent
                #      are dropped.
                #   4. S20.4 — optionally surface code excerpts of each
                #      inherited vuln's surrounding lines to the propagator
                #      prompt. Falls back to summaries-only on read errors.
                ctx = self._collect_context(deps_node_ids, reports, graph)
                provider = self._make_dep_code_provider(root, files_by_relpath)
                for file in files:
                    code = _read_code(file.path)
                    local = self._analyzer.analyze(file.relative_path, code)
                    prop = self._propagator.propagate(
                        file.relative_path,
                        code,
                        context_reports=ctx,
                        dep_code_provider=provider,
                    )
                    merged = _audit_first_with_inheritance(
                        local,
                        prop,
                        file.relative_path,
                        propagator_local_threshold=propagator_local_threshold,
                    )
                    reports[file.relative_path] = merged
                    if on_report is not None:
                        on_report(file.relative_path, merged)

        # S20.3 — opt-in LLM audit of low-confidence local vulns.
        # When ``verify_low_confidence`` is set, every local vuln with
        # ``confidence < threshold`` is re-checked by a focussed LLM call.
        # Vulns the auditor rejects are dropped before consolidation; the
        # rest survive untouched. Default (None) preserves the historical
        # behaviour.
        if verify_low_confidence is not None:
            reports = self._audit_low_confidence_locals(
                reports, files_by_relpath, threshold=verify_low_confidence
            )

        # Phase 5: Reporter. ``line_distance`` (S20.2) forwarded so the strict
        # dedup mode (--dedup-lines 0) is honoured end-to-end.
        return self._reporter.report(
            reports=reports,
            graph=graph,
            project_name=project_name,
            line_distance=line_distance,
        )

    def _run_flow_mode(
        self,
        root: Path,
        files_by_relpath: dict[str, FileNode],
        security_flow: SecurityFlowGraph,
        *,
        propagator_local_threshold: float,
        on_report: Callable[[str, LocalReport | PropagatedReport], None] | None,
    ) -> dict[str, LocalReport | PropagatedReport]:
        """Run an isolated pass, then propagate along typed inter-file edges."""

        local_reports: dict[str, LocalReport] = {}
        for relative_path in sorted(files_by_relpath):
            file = files_by_relpath[relative_path]
            local_reports[relative_path] = self._analyzer.analyze(
                relative_path, _read_code(file.path)
            )

        reports: dict[str, LocalReport | PropagatedReport] = dict(local_reports)
        provider = self._make_dep_code_provider(root, files_by_relpath)
        known_files = set(files_by_relpath)
        incoming_by_target: dict[str, list[SecurityFlowEdge]] = {}
        for edge in security_flow.inter_file_edges:
            if edge.source.file in known_files and edge.target.file in known_files:
                incoming_by_target.setdefault(edge.target.file, []).append(edge)

        for group in flow_processing_groups(security_flow, known_files):
            group_members = set(group)
            for target in group:
                incoming = tuple(
                    sorted(
                        incoming_by_target.get(target, ()),
                        key=_security_edge_sort_key,
                    )
                )
                if not incoming:
                    continue

                context: list[LocalReport | PropagatedReport] = []
                seen_sources: set[str] = set()
                for edge in incoming:
                    source = edge.source.file
                    if source in seen_sources:
                        continue
                    seen_sources.add(source)
                    # Every member of a cycle reads the same isolated snapshot.
                    # This prevents member ordering from changing the result.
                    context.append(
                        local_reports[source]
                        if source in group_members
                        else reports[source]
                    )

                file = files_by_relpath[target]
                code = _read_code(file.path)
                propagated = self._propagator.propagate(
                    target,
                    code,
                    context_reports=context,
                    dep_code_provider=provider,
                    security_evidence=incoming,
                )
                reports[target] = _audit_first_with_inheritance(
                    local_reports[target],
                    propagated,
                    target,
                    propagator_local_threshold=propagator_local_threshold,
                )

        if on_report is not None:
            for relative_path in sorted(reports):
                on_report(relative_path, reports[relative_path])
        return reports

    def _audit_low_confidence_locals(
        self,
        reports: dict[str, LocalReport | PropagatedReport],
        files_by_relpath: dict[str, FileNode],
        *,
        threshold: float,
    ) -> dict[str, LocalReport | PropagatedReport]:
        """S20.3 — Filter each report's locals through ``LocalAuditor``.

        Vulns with ``confidence >= threshold`` are kept verbatim. Vulns with
        ``confidence < threshold`` are sent to the auditor; only those it
        confirms (``confirmed=true``) survive.
        """
        audited: dict[str, LocalReport | PropagatedReport] = {}
        for relpath, report in reports.items():
            file_node = files_by_relpath.get(relpath)
            if file_node is None:
                audited[relpath] = report
                continue
            code = _read_code(file_node.path)

            if isinstance(report, LocalReport):
                vulns = list(report.vulnerabilities)
                kept = self._filter_with_audit(relpath, code, vulns, threshold)
                if len(kept) == len(vulns):
                    audited[relpath] = report
                else:
                    audited[relpath] = report.model_copy(
                        update={"vulnerabilities": kept}
                    )
            elif isinstance(report, PropagatedReport):
                vulns = list(report.vulnerabilities_local)
                kept = self._filter_with_audit(relpath, code, vulns, threshold)
                if len(kept) == len(vulns):
                    audited[relpath] = report
                else:
                    audited[relpath] = report.model_copy(
                        update={"vulnerabilities_local": kept, "linkages": []}
                    )
            else:
                audited[relpath] = report
        return audited

    def _filter_with_audit(
        self,
        relpath: str,
        code: str,
        vulns: list[Vulnerability],
        threshold: float,
    ) -> list[Vulnerability]:
        """Keep high-confidence vulns; audit the rest, keep those confirmed."""
        high_conf = [v for v in vulns if v.confidence >= threshold]
        low_conf = [v for v in vulns if v.confidence < threshold]
        if not low_conf:
            return list(vulns)  # nothing to audit; preserve order
        confirmed_low = self._auditor.audit(relpath, code, low_conf)
        # Preserve the original ordering: walk the input list, keep entry if
        # high-conf OR confirmed by the auditor.
        confirmed_ids = {id(v) for v in confirmed_low}
        kept: list[Vulnerability] = []
        high_set = {id(v) for v in high_conf}
        for v in vulns:
            if id(v) in high_set or id(v) in confirmed_ids:
                kept.append(v)
        return kept

    @staticmethod
    def _resolve_node_to_files(
        node: FileNode | SuperNode,
        files_by_relpath: dict[str, FileNode],
    ) -> list[FileNode]:
        """Map a graph node to its concrete :class:`FileNode` members."""
        if isinstance(node, FileNode):
            return [node]
        if isinstance(node, SuperNode):
            return [
                files_by_relpath[m]
                for m in node.members
                if m in files_by_relpath
            ]
        return []

    @staticmethod
    def _make_dep_code_provider(
        project_root: Path,
        files_by_relpath: dict[str, FileNode],
    ) -> Callable[[str], str | None]:
        """Return a callable ``rel_path → source_str_or_None`` for S20.4.

        Resolves relative POSIX paths against ``project_root`` and reads the
        file with the same UTF-8 tolerance as :func:`_read_code`. Missing
        files or read errors → ``None`` (the prompt builder falls back to
        the summary-only behaviour for that entry).
        """
        def _provider(rel_path: str) -> str | None:
            node = files_by_relpath.get(rel_path)
            target = node.path if node is not None else project_root / rel_path
            try:
                return Path(target).read_text(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                return None
        return _provider

    @staticmethod
    def _collect_context(
        deps_node_ids: list[str],
        reports: dict[str, LocalReport | PropagatedReport],
        graph: ProjectGraph,
    ) -> list[LocalReport | PropagatedReport]:
        """Gather upstream reports for every dependency node id.

        For a SuperNode dependency, every member's report is included
        in the context (each was produced individually upstream).
        """
        context: list[LocalReport | PropagatedReport] = []
        for dep_id in deps_node_ids:
            try:
                dep_node = graph.node_by_id(dep_id)
            except KeyError:
                continue
            if isinstance(dep_node, FileNode):
                if dep_node.relative_path in reports:
                    context.append(reports[dep_node.relative_path])
            elif isinstance(dep_node, SuperNode):
                for member in dep_node.members:
                    if member in reports:
                        context.append(reports[member])
        return context


def _read_code(path: Path) -> str:
    """Read a source file as UTF-8, tolerant to undecodable bytes.

    Mirrors the C2 isolated baseline (``errors="replace"``) so the analyser
    receives byte-for-byte the same code, hence the same prompt and cache key.
    """
    return Path(path).read_text(encoding="utf-8", errors="replace")


def _security_edge_sort_key(edge: SecurityFlowEdge) -> tuple[object, ...]:
    """Stable key for prompt evidence and source-context collection."""

    return (
        edge.source.file,
        edge.source.line or 0,
        edge.target.file,
        edge.target.line or 0,
        edge.kind.value,
        edge.rule_id or "",
        edge.path_id or "",
    )


def _scope_security_flow(
    graph: SecurityFlowGraph, known_files: set[str]
) -> SecurityFlowGraph:
    """Restrict path evidence to the exact files selected by the parser."""

    edges = tuple(
        edge
        for edge in graph.edges
        if edge.source.file in known_files and edge.target.file in known_files
    )
    return graph if edges == graph.edges else graph.model_copy(update={"edges": edges})


def _audit_first_with_inheritance(
    local: LocalReport,
    prop: PropagatedReport,
    relative_path: str,
    *,
    propagator_local_threshold: float = 1.01,
) -> PropagatedReport:
    """Build the non-leaf report (Story S19.3.2 + S21.4 — audit-first + inheritance).

    The Analyzer is authoritative on local detection: by default
    ``vulnerabilities_local`` of the final report comes from
    ``local.vulnerabilities`` **only**. The Propagator's
    ``vulnerabilities_local`` are intentionally discarded — v6 measurements
    (alpha/epsilon/zeta, 2026-05-28) showed they add FPs without contributing
    new TPs in the general case.

    **Story S21.4** introduces ``propagator_local_threshold``: when set to a
    value ≤ 1.0, Propagator locals with ``confidence ≥ threshold`` are merged
    into the final ``vulnerabilities_local`` list, provided they do not
    duplicate an Analyzer entry (cwe_id + line ± ``_MERGE_LINE_DISTANCE``).
    This gives the Propagator a chance to contribute when it is **very**
    confident a context-aware finding exists that the Analyzer missed. The
    default (1.01) preserves S19.3.2 behaviour exactly (nothing kept).

    What the Propagator **always** contributes (regardless of threshold):

    - ``vulnerabilities_inherited`` — the classification of upstream vulns
      (PROP/AMPL/NEUTR/NA), the H2 mechanism. Preserved verbatim.
    - ``linkages`` — the relations between local and inherited vulns,
      re-indexed against the merged-local list.

    Error handling: if **both** agents failed, surface the Propagator's
    error report; otherwise the merge succeeds with whichever locals/
    inheritance exist (a single-agent failure does not lose the other
    agent's findings).
    """
    local_ok = local.status is ReportStatus.SUCCESS
    prop_ok = prop.status is ReportStatus.SUCCESS
    if not local_ok and not prop_ok:
        return prop.model_copy(update={"file_path": relative_path})

    analyzer_vulns: list[Vulnerability] = (
        list(local.vulnerabilities) if local_ok else []
    )

    # S21.4 — opt-in merge of high-confidence Propagator locals. Skipped when
    # threshold > 1.0 (impossible for a confidence value) which preserves the
    # historical S19.3.2 behaviour.
    final_locals: list[Vulnerability] = list(analyzer_vulns)
    if prop_ok and propagator_local_threshold <= 1.0:
        for pv in prop.vulnerabilities_local:
            if pv.confidence < propagator_local_threshold:
                continue
            if any(_local_equivalent(pv, av) for av in final_locals):
                continue
            final_locals.append(pv)

    inherited = list(prop.vulnerabilities_inherited) if prop_ok else []
    linkages = list(prop.linkages) if prop_ok else []
    if linkages and prop_ok:
        # Linkages may still target a Propagator local that survived the merge;
        # if not, drop them (cannot re-index against an absent entry).
        linkages = _reindex_linkages_against_analyzer(
            linkages, list(prop.vulnerabilities_local), final_locals
        )

    return PropagatedReport(
        file_path=relative_path,
        vulnerabilities_local=final_locals,
        vulnerabilities_inherited=inherited,
        linkages=linkages,
        status=ReportStatus.SUCCESS,
        error=None,
    )


def _local_equivalent(a: Vulnerability, b: Vulnerability) -> bool:
    """Equivalence used to match Propagator-emitted locals to Analyzer locals.

    Same shape as ``consolidation._equivalent`` but scoped to one file:
    ``cwe_id`` identical AND line distance within :data:`_MERGE_LINE_DISTANCE`.
    """
    return (
        a.cwe_id == b.cwe_id
        and abs(a.line - b.line) <= _MERGE_LINE_DISTANCE
    )


def _reindex_linkages_against_analyzer(
    linkages: list[Linkage],
    propagator_emitted: list[Vulnerability],
    analyzer_vulns: list[Vulnerability],
) -> list[Linkage]:
    """Re-target each linkage's ``local_index`` to the Analyzer's locals.

    The Propagator emitted linkages against indices into its own
    ``vulnerabilities_local`` list. Story S19.3.2 keeps only the Analyzer's
    locals, so each linkage must either be retargeted (when an equivalent
    Analyzer entry exists) or dropped (when it doesn't).
    """
    fixed: list[Linkage] = []
    for link in linkages:
        if link.local_index >= len(propagator_emitted):
            continue  # malformed — defensive
        original_target = propagator_emitted[link.local_index]
        new_index = next(
            (
                i
                for i, av in enumerate(analyzer_vulns)
                if _local_equivalent(av, original_target)
            ),
            None,
        )
        if new_index is None:
            continue  # no Analyzer equivalent — drop the linkage
        if new_index == link.local_index:
            fixed.append(link)
        else:
            fixed.append(link.model_copy(update={"local_index": new_index}))
    return fixed


__all__ = ["ScanOrchestrator"]
