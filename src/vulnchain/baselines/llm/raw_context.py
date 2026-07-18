"""Baseline ``C_3`` — LLM with raw dependency context (Story S9.3).

For each source file ``f`` of the project, the wrapper calls the
Analyser agent (:class:`vulnchain.agents.AnalyzerAgent`) on a prompt
that contains:

1. the code of ``f`` (the **target**),
2. concatenated with the raw code of every direct dependency
   ``d ∈ out_neighbours(f)`` in the contracted DAG ``G'`` produced by
   :func:`vulnchain.parser.run_parser`.

The agent is invoked **once per file**, with no top-down propagation
logic — that is precisely what VulnChain itself adds and what H1
measures (cf. ``output_raid/experiment-artifacts/experiment_protocol.md``
lines 116-130, fairness checklist).

Layout of the augmented prompt::

    # === TARGET FILE: api.py ===
    <target code>
    # === DEPENDENCY: utils.py ===
    <dep code>
    # === DEPENDENCY: helpers.py ===
    <dep code>

Detections whose line falls in the dependency portion are filtered
out before mapping: this baseline reports vulnerabilities **on the
target file**, like ``C_2`` and the SAST baselines, so the
``(file_path, line, cwe_id)`` matching key for H1 stays comparable.
"""

from __future__ import annotations

import warnings
from collections.abc import Sequence
from pathlib import Path
from typing import Literal

from ...agents.analyzer import AnalyzerAgent
from ...agents.models import LocalReport, ReportStatus, Vulnerability
from ...datasets.schema import (
    DatasetLanguage,
    SourceDataset,
    Tool,
    UniformDetection,
)
from ...llm.base import LLMClient
from ...llm.cache import DiskCache
from ...llm.cost import TokenCounter
from ...parser.models import FileNode, ProjectGraph, SuperNode
from ...parser.parser_agent import run_parser
from .._walk import iter_files_with_exts
from .mapping import local_report_to_detections

_DEFAULT_EXTS: tuple[str, ...] = (".py", ".pyi")
_DEFAULT_MAX_DEP_FILES = 8
_DEFAULT_MAX_TOTAL_CHARS = 80_000

_MARKER_TARGET = "# === TARGET FILE: {rel} ===\n"
_MARKER_DEP = "\n\n# === DEPENDENCY: {rel} ===\n"


def run_baseline_llm_raw_context(
    project_path: Path | str,
    *,
    project_id: str,
    clients: Sequence[LLMClient],
    source_dataset: SourceDataset = SourceDataset.CTF,
    cache: DiskCache | None = None,
    counter: TokenCounter | None = None,
    max_retries: int = 2,
    exts: tuple[str, ...] = _DEFAULT_EXTS,
    max_dep_files: int = _DEFAULT_MAX_DEP_FILES,
    max_total_chars: int = _DEFAULT_MAX_TOTAL_CHARS,
    on_error: Literal["raise", "skip"] = "raise",
) -> list[UniformDetection]:
    """Run the ``C_3`` baseline on ``project_path``.

    Parameters
    ----------
    project_path:
        Root of the project to scan.
    project_id:
        Identifier copied verbatim into every emitted detection.
    clients:
        Fallback chain handed to :class:`AnalyzerAgent`.
    cache, counter, max_retries:
        Passed through to :class:`AnalyzerAgent`.
    exts:
        Source extensions to enumerate. Default ``(".py", ".pyi")``.
    max_dep_files:
        Hard cap on the number of dependency files concatenated into
        the prompt. Direct dependencies beyond this count are dropped
        (in walk order, keeping the first ``max_dep_files``).
    max_total_chars:
        Hard cap on the total length of the augmented prompt. If
        exceeded, dependencies are dropped one by one **starting from
        the last** until the cap is satisfied; the target file is
        never truncated. A :class:`UserWarning` is issued whenever
        clipping occurs.
    on_error:
        ``"raise"`` (default) — first failure propagates as
        :class:`RuntimeError`. Failures include both
        :func:`run_parser` exceptions and ``LocalReport`` errors.
        ``"skip"`` — failures emit :class:`UserWarning` and the loop
        carries on. If :func:`run_parser` itself raises in skip mode,
        the wrapper degrades gracefully to ``C_2`` for every file.

    Returns
    -------
    list[UniformDetection]
        Flat list, ordered by walk order of the project tree.
    """
    project_path = Path(project_path)
    if not project_path.is_dir():
        raise ValueError(
            f"run_baseline_llm_raw_context: project_path must be an "
            f"existing directory; got {project_path!s}"
        )

    agent = AnalyzerAgent(
        clients=clients,
        cache=cache,
        counter=counter,
        max_retries=max_retries,
    )

    graph: ProjectGraph | None = _try_run_parser(project_path, on_error=on_error)

    detections: list[UniformDetection] = []
    for file_path in iter_files_with_exts(project_path, exts):
        target_rel = file_path.relative_to(project_path).as_posix()
        target_code = file_path.read_text(encoding="utf-8", errors="replace")

        dep_payloads = _gather_dep_payloads(
            project_path,
            graph,
            target_rel,
            max_dep_files=max_dep_files,
        )

        augmented_code, target_line_count = _build_augmented_code(
            target_rel,
            target_code,
            dep_payloads,
            max_total_chars=max_total_chars,
        )

        report = agent.analyze(target_rel, augmented_code)
        if report.status is ReportStatus.ERROR:
            _handle_error(report.error, rel_path=target_rel, on_error=on_error)
            continue

        filtered = _filter_target_vulns(report, target_line_count)
        detections.extend(
            local_report_to_detections(
                filtered,
                project_id=project_id,
                source_dataset=source_dataset,
                language=DatasetLanguage.PYTHON,
                tool=Tool.LLM_RAW_CONTEXT,
                file_path_override=target_rel,
            )
        )
    return detections


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _try_run_parser(
    project_path: Path, *, on_error: Literal["raise", "skip"]
) -> ProjectGraph | None:
    """Run the parser, applying the configured error policy on failure.

    On success returns the :class:`ProjectGraph`. On failure with
    ``on_error="skip"``, emits a warning and returns ``None`` so the
    wrapper degrades to ``C_2``-equivalent behaviour for every file.
    """
    try:
        return run_parser(project_path)
    except Exception as exc:  # noqa: BLE001 — parser surfaces many concrete types
        if on_error == "raise":
            raise
        warnings.warn(
            f"run_baseline_llm_raw_context: run_parser failed on "
            f"{project_path} ({type(exc).__name__}: {exc}); "
            f"degrading to C_2 (no dependency context).",
            stacklevel=3,
        )
        return None


def _resolve_dep_paths(
    graph: ProjectGraph, target_rel: str
) -> list[str]:
    """Return relative paths of direct dependencies of ``target_rel``.

    A dependency that is a :class:`SuperNode` (SCC) contributes all
    its members. A target file that is unknown to the graph
    (``target_rel`` not in :attr:`ProjectGraph.projection`) yields
    ``[]`` — the caller falls back to ``C_2``-equivalent behaviour.
    """
    target_node_id = graph.projection.get(target_rel)
    if target_node_id is None:
        return []
    paths: list[str] = []
    for dep_id in graph.out_neighbours(target_node_id):
        try:
            dep_node = graph.node_by_id(dep_id)
        except KeyError:
            continue
        if isinstance(dep_node, FileNode):
            paths.append(dep_node.relative_path)
        elif isinstance(dep_node, SuperNode):
            paths.extend(dep_node.members)
    return paths


def _gather_dep_payloads(
    project_path: Path,
    graph: ProjectGraph | None,
    target_rel: str,
    *,
    max_dep_files: int,
) -> list[tuple[str, str]]:
    """Return ``[(rel_path, code), ...]`` for the direct deps of ``target_rel``.

    Files referenced by the graph but missing from the filesystem are
    silently skipped (the graph may point at a file outside ``exts``
    that wasn't walked, or that was deleted between parse and read).
    """
    if graph is None:
        return []
    rels = _resolve_dep_paths(graph, target_rel)[:max_dep_files]
    out: list[tuple[str, str]] = []
    for rel in rels:
        dep_path = project_path / rel
        try:
            code = dep_path.read_text(encoding="utf-8", errors="replace")
        except (FileNotFoundError, IsADirectoryError, OSError):
            continue
        out.append((rel, code))
    return out


def _build_augmented_code(
    target_rel: str,
    target_code: str,
    dep_payloads: list[tuple[str, str]],
    *,
    max_total_chars: int,
) -> tuple[str, int]:
    """Concatenate target + deps with markers, return ``(text, target_lines)``.

    The target portion (marker + target code) is always preserved
    intact. Deps are appended one by one in the order given; any dep
    that would push the total length past ``max_total_chars`` causes
    the remaining deps to be dropped. A :class:`UserWarning` is issued
    when at least one dep is dropped.
    """
    target_block = _MARKER_TARGET.format(rel=target_rel) + target_code
    target_line_count = target_block.count("\n") + (
        0 if target_block.endswith("\n") else 1
    )

    parts: list[str] = [target_block]
    running_len = len(target_block)
    dropped = 0
    for rel, code in dep_payloads:
        chunk = _MARKER_DEP.format(rel=rel) + code
        if running_len + len(chunk) > max_total_chars:
            dropped = len(dep_payloads) - len(parts) + 1
            break
        parts.append(chunk)
        running_len += len(chunk)

    if dropped > 0:
        warnings.warn(
            f"_build_augmented_code: dropped {dropped} dependency file(s) "
            f"to keep prompt under {max_total_chars} chars (target {target_rel}).",
            stacklevel=3,
        )

    return "".join(parts), target_line_count


def _filter_target_vulns(
    report: LocalReport, target_line_count: int
) -> LocalReport:
    """Return a new report with only the vulns inside the target portion.

    Vulns whose ``line`` is greater than ``target_line_count`` were
    found inside the dependency code and are not the responsibility of
    this baseline (the dep file gets analysed in its own iteration of
    the outer loop). On an ``ERROR`` report the input is returned as
    is — no filtering needed because there are no vulns.
    """
    if report.status is ReportStatus.ERROR:
        return report
    kept = [v for v in report.vulnerabilities if v.line <= target_line_count]
    if len(kept) == len(report.vulnerabilities):
        return report
    return _replace_vulns(report, kept)


def _replace_vulns(
    report: LocalReport, vulns: list[Vulnerability]
) -> LocalReport:
    """Return a copy of ``report`` whose ``vulnerabilities`` is ``vulns``.

    :class:`LocalReport` is not frozen but ``model_copy`` keeps the
    other invariants (status/error consistency) intact and is the
    idiomatic way to amend pydantic models.
    """
    return report.model_copy(update={"vulnerabilities": vulns})


def _handle_error(
    error: str | None,
    *,
    rel_path: str,
    on_error: Literal["raise", "skip"],
) -> None:
    msg = f"AnalyzerAgent failed on {rel_path}: {error or '<no message>'}"
    if on_error == "raise":
        raise RuntimeError(msg)
    warnings.warn(msg, stacklevel=3)


__all__ = ["run_baseline_llm_raw_context"]
