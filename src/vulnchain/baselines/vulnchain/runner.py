"""Baseline VulnChain — full pipeline → ``UniformDetection`` (Story S10.2).

The :class:`ScanOrchestrator` runs the four-agent pipeline (Parser →
Analyser → Propagator → Reporter) and returns a :class:`FinalReport`;
this wrapper converts the report through :func:`final_report_to_detections`
so the result joins the same JSONL pipeline as the SAST baselines (S8.x)
and the LLM baselines C₂/C₃ (S9.x).

Mirrors the signature of :func:`run_baseline_llm_isolated` (same params:
``clients``, ``cache``, ``counter``, ``max_retries``, ``on_error``,
``source_dataset``) so the cellule N6 can drive the four wrappers with
a single helper loop.
"""

from __future__ import annotations

import warnings
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Literal

from ...agents.scan import ScanOrchestrator
from ...datasets.schema import (
    DatasetLanguage,
    SourceDataset,
    UniformDetection,
)
from ...llm.base import LLMClient
from ...llm.cache import DiskCache
from ...llm.cost import TokenCounter
from ...parser.models import Language
from .mapping import final_report_to_detections

_DEFAULT_LANGUAGES: tuple[Language, ...] = (Language.PYTHON,)


def run_vulnchain_baseline(
    project_path: Path | str,
    *,
    project_id: str,
    clients: Sequence[LLMClient],
    source_dataset: SourceDataset = SourceDataset.CTF,
    languages: Iterable[Language] = _DEFAULT_LANGUAGES,
    cache: DiskCache | None = None,
    counter: TokenCounter | None = None,
    max_retries: int = 2,
    exclude_tests: bool = False,
    exclude_patterns: Iterable[str] = (),
    on_error: Literal["raise", "skip"] = "raise",
) -> list[UniformDetection]:
    """Run the full VulnChain pipeline on ``project_path``.

    Parameters
    ----------
    project_path:
        Root of the project to scan. Must exist and be a directory.
    project_id:
        Identifier copied verbatim into every emitted detection and
        used as the ``project_name`` field of the underlying
        :class:`FinalReport`.
    clients:
        Fallback chain handed to :class:`ScanOrchestrator`. Must
        contain at least one client.
    source_dataset:
        Dataset of origin (default :attr:`SourceDataset.CTF`).
    languages:
        Source languages to scan. Default ``(Language.PYTHON,)`` — the
        M2 evaluation is Python-only (external validity threat
        documented in protocol §3). Note: stricter than the CLI default
        which scans Python+JavaScript.
    cache, counter, max_retries:
        Pass-through to :class:`ScanOrchestrator`. ``T = 0`` and
        ``max_retries = 2`` align with protocol §3.
    exclude_tests:
        Forwarded to the parser. Default ``False`` keeps test files in
        scope (the M2 evaluation considers them legitimate sinks).
    on_error:
        ``"raise"`` (default, strict CI) — any orchestrator failure
        propagates immediately. ``"skip"`` — emit a :class:`UserWarning`
        and return ``[]`` instead. Recommended for batch runs in the
        experiment notebook where a single broken project shouldn't
        abort the whole baseline.

    Returns
    -------
    list[UniformDetection]
        Same shape as the LLM/SAST wrappers — directly consumable by
        :func:`vulnchain.datasets.io.write_jsonl`.
    """
    project_path = Path(project_path)
    if not project_path.is_dir():
        raise ValueError(
            f"run_vulnchain_baseline: project_path must be an existing "
            f"directory; got {project_path!s}"
        )

    orchestrator = ScanOrchestrator(
        clients=clients,
        cache=cache,
        counter=counter,
        max_retries=max_retries,
    )
    try:
        report = orchestrator.run(
            project_path,
            project_name=project_id,
            languages=tuple(languages),
            exclude_tests=exclude_tests,
            exclude_patterns=tuple(exclude_patterns),
        )
    except Exception as exc:
        if on_error == "raise":
            raise
        warnings.warn(
            f"run_vulnchain_baseline: ScanOrchestrator failed on "
            f"{project_path!s}: {exc!r}",
            stacklevel=2,
        )
        return []

    return final_report_to_detections(
        report,
        project_id=project_id,
        source_dataset=source_dataset,
        language=DatasetLanguage.PYTHON,
        project_root=project_path,
    )


__all__ = ["run_vulnchain_baseline"]
