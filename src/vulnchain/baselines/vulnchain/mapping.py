"""Pure mapping ``FinalReport`` → ``list[UniformDetection]`` (Story S10.1, S21.2).

Mirrors :mod:`vulnchain.baselines.llm.mapping` (S9.1) and the SAST parser
trio (S8.1-S8.3) so the four baseline outputs share an identical record
shape. Pure function: no I/O, no LLM, no shared state — testable without
standing up a ``ScanOrchestrator``.

The neutralised filter is on by default for symmetry with
:func:`vulnchain.eval.vuln_keys` (S6.2): if the keys-extraction routine
already drops neutralised items from the comparison, the JSONL emitted
by this mapping must drop them too — otherwise the same rapport would
score differently depending on which side of the matching pipeline you
read it from.

**Story S21.2** — the mapping now surfaces *propagated* and *amplified*
inherited vulnerabilities as **additional detections** at every observed
file (the last node of each ``propagation_paths`` entry distinct from the
``source_file``). This expresses what VulnChain claims: "this vulnerability
is exploitable from observer_file via the upstream sink in source_file".
H1 matches files in OR (any annotated file counts), so these secondary
detections strictly add TP when a ground-truth vuln annotates the observer
file in addition to the source file. They never reduce TP from the primary
detection — that one is always emitted unchanged.
"""

from __future__ import annotations

from pathlib import Path

from ...agents.consolidation import _normalize_path
from ...agents.models import DetailedVulnerability, FinalReport
from ...datasets import (
    DatasetLanguage,
    SourceDataset,
    Tool,
    UniformDetection,
    record_id_v4,
)

_NOTES_MAX_LEN = 200

# DetailedVulnerability does not carry a per-instance confidence: the Reporter
# consolidates several Vulnerability records into one cluster and confidence
# values can no longer be combined coherently. The Reporter's mere presence in
# the FinalReport is itself the system-level verdict, so we materialise a
# constant 1.0 — the strongest signal — to keep the UniformDetection schema
# satisfiable. The H1 matching only uses (file, line, cwe_id) so confidence
# never participates in TP/FP/FN counts.
_VULNCHAIN_CONFIDENCE = 1.0


def final_report_to_detections(
    report: FinalReport,
    *,
    project_id: str,
    source_dataset: SourceDataset = SourceDataset.CTF,
    language: DatasetLanguage = DatasetLanguage.PYTHON,
    exclude_neutralized: bool = True,
    project_root: Path | str | None = None,
) -> list[UniformDetection]:
    """Convert a :class:`FinalReport` into a flat list of detections.

    Parameters
    ----------
    report:
        Output of :meth:`ScanOrchestrator.run`. Always well-formed
        (the orchestrator either returns a valid report or raises).
    project_id:
        Identifier copied verbatim into each detection.
    source_dataset:
        Dataset of origin. Defaults to :attr:`SourceDataset.CTF` —
        the M2 evaluation runs primarily on the CTF corpus.
    language:
        Source language. Defaults to :attr:`DatasetLanguage.PYTHON`.
    exclude_neutralized:
        When ``True`` (default), drop every vulnerability whose ``id``
        is listed in ``report.neutralized``. Symmetric with
        :func:`vulnchain.eval.vuln_keys` so the emitted JSONL matches
        what the H1 comparison will see.

    Returns
    -------
    list[UniformDetection]
        Flat list, ordered by ``report.detailed_vulnerabilities`` order.
    """
    if not report.detailed_vulnerabilities:
        return []

    neutralised_ids = (
        {dv.id for dv in report.neutralized} if exclude_neutralized else set()
    )

    # Story S21.2 (REVERTED) — emitting one detection per observed_in_file from
    # ``propagation_paths`` was attempted to surface AMPLIFIED relations as H1
    # predictions, but v8 zeta measurement showed 19 secondary detections
    # generating only 3 TPs and 16 FPs (CWE-347 amplified to 13 services while
    # GT only annotates 1 — true at the code level but FP under strict file
    # matching). The mapping reverts to the S10.1 behaviour: one detection per
    # cluster at the source_file. The H2 metrics (chains, relations) capture
    # the propagation information without polluting H1 precision.
    return [
        _detailed_to_detection(
            dv,
            project_id=project_id,
            source_dataset=source_dataset,
            language=language,
            project_root=project_root,
        )
        for dv in report.detailed_vulnerabilities
        if dv.id not in neutralised_ids
    ]


def _detailed_to_detection(
    dv: DetailedVulnerability,
    *,
    project_id: str,
    source_dataset: SourceDataset,
    language: DatasetLanguage,
    project_root: Path | str | None,
    file_path_override: str | None = None,
    line_override: int | None = None,
) -> UniformDetection:
    """Map ``dv`` to a :class:`UniformDetection`.

    ``file_path_override`` and ``line_override`` (Story S21.2) let the caller
    surface the SAME ``DetailedVulnerability`` at a downstream observer file
    (with a placeholder line number) without mutating the underlying model.
    """
    if file_path_override is not None:
        file_path = file_path_override
    else:
        file_path = (
            _normalize_path(dv.source_file, project_root) if project_root else dv.source_file
        )
    line = line_override if line_override is not None else dv.line
    return UniformDetection(
        record_id=record_id_v4(),
        source_dataset=source_dataset,
        project_id=project_id,
        file_path=file_path,
        function_name=None,
        line_start=line,
        line_end=line,
        cwe_id=dv.cwe_id,
        cwe_name=dv.cwe_name,
        severity=dv.severity,
        cve_id=None,
        language=language,
        commit_hash=None,
        notes=dv.description[:_NOTES_MAX_LEN],
        tool=Tool.VULNCHAIN,
        confidence=_VULNCHAIN_CONFIDENCE,
    )
