"""Baseline ``C_2`` — LLM isolated (Story S9.2).

The Analyser agent (:class:`vulnchain.agents.AnalyzerAgent`) is
invoked file by file with **no** dependency context. The output of
each call is mapped through :func:`local_report_to_detections` so the
result joins the same :class:`UniformDetection` JSONL pipeline as the
SAST baselines (S8.x) and the future VulnChain wrapper.

This is the ``C_2`` baseline of the experimentation guide (§3.2,
``output_raid/experiment-artifacts/experiment_protocol.md`` lines
104-130). It serves as the floor in the H1 comparison: if VulnChain
isn't significantly better than ``C_2`` no claim about the
propagation architecture survives.
"""

from __future__ import annotations

import warnings
from collections.abc import Sequence
from pathlib import Path
from typing import Literal

from ...agents.analyzer import AnalyzerAgent
from ...agents.models import LocalReport, ReportStatus
from ...datasets.schema import (
    DatasetLanguage,
    SourceDataset,
    Tool,
    UniformDetection,
)
from ...llm.base import LLMClient
from ...llm.cache import DiskCache
from ...llm.cost import TokenCounter
from .._walk import iter_files_with_exts
from .mapping import local_report_to_detections

_DEFAULT_EXTS: tuple[str, ...] = (".py", ".pyi")


def run_baseline_llm_isolated(
    project_path: Path | str,
    *,
    project_id: str,
    clients: Sequence[LLMClient],
    source_dataset: SourceDataset = SourceDataset.CTF,
    cache: DiskCache | None = None,
    counter: TokenCounter | None = None,
    max_retries: int = 2,
    exts: tuple[str, ...] = _DEFAULT_EXTS,
    on_error: Literal["raise", "skip"] = "raise",
) -> list[UniformDetection]:
    """Run the ``C_2`` baseline on ``project_path``.

    Parameters
    ----------
    project_path:
        Root of the project to scan. Must exist and be a directory.
    project_id:
        Identifier copied verbatim into every emitted detection.
    clients:
        Fallback chain handed to :class:`AnalyzerAgent`. Must contain
        at least one client.
    source_dataset:
        Dataset of origin (default :attr:`SourceDataset.CTF`).
    cache, counter, max_retries:
        Passed through to :class:`AnalyzerAgent` for replay
        idempotence (cache) and spend accounting (counter). ``T = 0``
        and ``max_retries = 2`` align with protocol §3.
    exts:
        Source extensions to enumerate. Default ``(".py", ".pyi")`` —
        the M2 evaluation is Python-only (external validity threat
        documented in protocol §3).
    on_error:
        ``"raise"`` (default, strict CI) — the first
        ``LocalReport(status=ERROR)`` raises ``RuntimeError``.
        ``"skip"`` — every failure emits a :class:`UserWarning` and
        the loop carries on. Recommended for batch runs in the
        experiment notebook where a single broken file shouldn't abort
        the whole baseline.

    Returns
    -------
    list[UniformDetection]
        Flat list, ordered by walk order (DFS) of the project tree.
    """
    project_path = Path(project_path)
    if not project_path.is_dir():
        raise ValueError(
            f"run_baseline_llm_isolated: project_path must be an existing "
            f"directory; got {project_path!s}"
        )
    agent = AnalyzerAgent(
        clients=clients,
        cache=cache,
        counter=counter,
        max_retries=max_retries,
    )

    detections: list[UniformDetection] = []
    for file_path in iter_files_with_exts(project_path, exts):
        rel_path = file_path.relative_to(project_path).as_posix()
        code = file_path.read_text(encoding="utf-8", errors="replace")
        report = agent.analyze(rel_path, code)
        if report.status is ReportStatus.ERROR:
            _handle_analyzer_error(report, rel_path=rel_path, on_error=on_error)
            continue
        detections.extend(
            local_report_to_detections(
                report,
                project_id=project_id,
                source_dataset=source_dataset,
                language=DatasetLanguage.PYTHON,
                tool=Tool.LLM_ISOLATED,
            )
        )
    return detections


def _handle_analyzer_error(
    report: LocalReport,
    *,
    rel_path: str,
    on_error: Literal["raise", "skip"],
) -> None:
    """Apply the ``on_error`` policy to a failed Analyser call."""
    msg = (
        f"AnalyzerAgent failed on {rel_path}: "
        f"{report.error or '<no message>'}"
    )
    if on_error == "raise":
        raise RuntimeError(msg)
    warnings.warn(msg, stacklevel=3)


__all__ = ["run_baseline_llm_isolated"]
