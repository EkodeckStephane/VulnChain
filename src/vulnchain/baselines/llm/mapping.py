"""Pure mapping ``LocalReport`` → ``list[UniformDetection]`` (Story S9.1).

Isolated from the wrappers (S9.2 / S9.3) so the transformation can
be unit-tested without standing up an :class:`AnalyzerAgent`, an LLM
client, or a project tree. Same pattern as the SAST parsers in
S8.1-S8.3 (``parse_bandit_output``, ``parse_semgrep_output``,
``parse_eslint_output``).
"""

from __future__ import annotations

from ...agents.models import LocalReport, ReportStatus, Vulnerability
from ...datasets import (
    DatasetLanguage,
    SourceDataset,
    Tool,
    UniformDetection,
    record_id_v4,
)

_NOTES_MAX_LEN = 200


def local_report_to_detections(
    report: LocalReport,
    *,
    project_id: str,
    tool: Tool,
    source_dataset: SourceDataset = SourceDataset.CTF,
    language: DatasetLanguage = DatasetLanguage.PYTHON,
    file_path_override: str | None = None,
) -> list[UniformDetection]:
    """Convert a :class:`LocalReport` into a flat list of detections.

    The mapping is total: a report whose status is ``ERROR`` or whose
    ``vulnerabilities`` list is empty yields ``[]`` without raising.

    Parameters
    ----------
    report:
        Output of :meth:`AnalyzerAgent.analyze`. Always well-formed
        (the agent never raises; on failure it returns
        ``LocalReport(status=ERROR, vulnerabilities=[])``).
    project_id:
        Project identifier copied verbatim into each detection.
    tool:
        Either :attr:`Tool.LLM_ISOLATED` (baseline ``C_2``) or
        :attr:`Tool.LLM_RAW_CONTEXT` (baseline ``C_3``). The caller
        chooses depending on which wrapper invoked the agent.
    source_dataset:
        Dataset of origin for the analysed file. Defaults to
        :attr:`SourceDataset.CTF` because the M2 evaluation runs
        primarily on the CTF corpus (cf. protocol §3 fairness
        checklist).
    language:
        Language of the analysed file. Defaults to
        :attr:`DatasetLanguage.PYTHON` — the only language the M2
        evaluation covers (external validity threat documented in
        protocol §3).
    file_path_override:
        If provided, replaces ``report.file_path`` in the resulting
        detections. Used by the ``C_3`` wrapper when the prompt
        contains concatenated dependency code: detections must point
        to the target file, not to the augmented blob.
    """
    if report.status is ReportStatus.ERROR or not report.vulnerabilities:
        return []
    file_path = file_path_override or report.file_path
    return [
        _vuln_to_detection(
            vuln,
            project_id=project_id,
            tool=tool,
            source_dataset=source_dataset,
            language=language,
            file_path=file_path,
        )
        for vuln in report.vulnerabilities
    ]


def _vuln_to_detection(
    vuln: Vulnerability,
    *,
    project_id: str,
    tool: Tool,
    source_dataset: SourceDataset,
    language: DatasetLanguage,
    file_path: str,
) -> UniformDetection:
    return UniformDetection(
        record_id=record_id_v4(),
        source_dataset=source_dataset,
        project_id=project_id,
        file_path=file_path,
        function_name=None,
        line_start=vuln.line,
        line_end=vuln.line,
        cwe_id=vuln.cwe_id,
        cwe_name=vuln.cwe_name,
        severity=vuln.severity,
        cve_id=None,
        language=language,
        commit_hash=None,
        notes=vuln.description[:_NOTES_MAX_LEN],
        tool=tool,
        confidence=vuln.confidence,
    )
