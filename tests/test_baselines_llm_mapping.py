"""Tests for vulnchain.baselines.llm.mapping (Story S9.1)."""

from __future__ import annotations

import pytest

from vulnchain.agents.models import (
    LocalReport,
    ReportStatus,
    Severity,
    Vulnerability,
)
from vulnchain.baselines.llm import local_report_to_detections
from vulnchain.datasets import DatasetLanguage, SourceDataset, Tool

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_vuln(
    *,
    line: int = 10,
    cwe_id: str = "CWE-89",
    cwe_name: str = "SQL Injection",
    severity: Severity = Severity.HIGH,
    description: str = "x" * 30,
    code_snippet: str = "cursor.execute(query)",
    confidence: float = 0.8,
) -> Vulnerability:
    return Vulnerability(
        line=line,
        cwe_id=cwe_id,
        cwe_name=cwe_name,
        severity=severity,
        description=description,
        code_snippet=code_snippet,
        confidence=confidence,
    )


def _make_report(
    *,
    file_path: str = "src/api.py",
    vulns: list[Vulnerability] | None = None,
    status: ReportStatus = ReportStatus.SUCCESS,
    error: str | None = None,
) -> LocalReport:
    return LocalReport(
        file_path=file_path,
        vulnerabilities=vulns or [],
        status=status,
        error=error,
    )


# ---------------------------------------------------------------------------
# Empty / error short-circuits
# ---------------------------------------------------------------------------


def test_mapping_returns_empty_for_error_report() -> None:
    report = _make_report(status=ReportStatus.ERROR, error="quota exhausted")
    out = local_report_to_detections(
        report, project_id="proj", tool=Tool.LLM_ISOLATED
    )
    assert out == []


def test_mapping_returns_empty_for_no_vulns() -> None:
    report = _make_report(vulns=[])
    out = local_report_to_detections(
        report, project_id="proj", tool=Tool.LLM_ISOLATED
    )
    assert out == []


# ---------------------------------------------------------------------------
# Single-vuln field-by-field mapping
# ---------------------------------------------------------------------------


def test_mapping_single_vuln_all_fields() -> None:
    vuln = _make_vuln(
        line=42,
        cwe_id="CWE-89",
        cwe_name="SQL Injection",
        severity=Severity.HIGH,
        description="Tainted input flows into cursor.execute().",
        confidence=0.95,
    )
    report = _make_report(file_path="src/api.py", vulns=[vuln])
    out = local_report_to_detections(
        report, project_id="proj/x", tool=Tool.LLM_ISOLATED
    )
    assert len(out) == 1
    d = out[0]
    assert d.project_id == "proj/x"
    assert d.file_path == "src/api.py"
    assert d.function_name is None
    assert d.line_start == 42
    assert d.line_end == 42
    assert d.cwe_id == "CWE-89"
    assert d.cwe_name == "SQL Injection"
    assert d.severity is Severity.HIGH
    assert d.cve_id is None
    assert d.language is DatasetLanguage.PYTHON
    assert d.commit_hash is None
    assert d.notes == "Tainted input flows into cursor.execute()."
    assert d.tool is Tool.LLM_ISOLATED
    assert d.confidence == 0.95


def test_mapping_line_start_equals_line_end() -> None:
    vuln = _make_vuln(line=42)
    out = local_report_to_detections(
        _make_report(vulns=[vuln]),
        project_id="proj",
        tool=Tool.LLM_ISOLATED,
    )
    assert out[0].line_start == out[0].line_end == 42


def test_mapping_function_name_is_none() -> None:
    out = local_report_to_detections(
        _make_report(vulns=[_make_vuln()]),
        project_id="proj",
        tool=Tool.LLM_ISOLATED,
    )
    assert out[0].function_name is None


def test_mapping_cve_id_and_commit_hash_are_none() -> None:
    out = local_report_to_detections(
        _make_report(vulns=[_make_vuln()]),
        project_id="proj",
        tool=Tool.LLM_ISOLATED,
    )
    assert out[0].cve_id is None
    assert out[0].commit_hash is None


def test_mapping_confidence_passthrough() -> None:
    vuln = _make_vuln(confidence=0.73)
    out = local_report_to_detections(
        _make_report(vulns=[vuln]),
        project_id="proj",
        tool=Tool.LLM_ISOLATED,
    )
    assert out[0].confidence == 0.73


# ---------------------------------------------------------------------------
# Multiple vulns
# ---------------------------------------------------------------------------


def test_mapping_multiple_vulns_preserves_order() -> None:
    vulns = [
        _make_vuln(line=10, cwe_id="CWE-22"),
        _make_vuln(line=20, cwe_id="CWE-78"),
        _make_vuln(line=30, cwe_id="CWE-89"),
    ]
    out = local_report_to_detections(
        _make_report(vulns=vulns),
        project_id="proj",
        tool=Tool.LLM_ISOLATED,
    )
    assert [d.line_start for d in out] == [10, 20, 30]
    assert [d.cwe_id for d in out] == ["CWE-22", "CWE-78", "CWE-89"]


def test_mapping_emits_distinct_record_ids() -> None:
    # Two structurally identical vulnerabilities must still get distinct IDs.
    vulns = [_make_vuln(line=10), _make_vuln(line=10)]
    out = local_report_to_detections(
        _make_report(vulns=vulns),
        project_id="proj",
        tool=Tool.LLM_ISOLATED,
    )
    assert out[0].record_id != out[1].record_id


# ---------------------------------------------------------------------------
# file_path_override
# ---------------------------------------------------------------------------


def test_mapping_uses_file_path_override_when_provided() -> None:
    out = local_report_to_detections(
        _make_report(file_path="concat_blob", vulns=[_make_vuln()]),
        project_id="proj",
        tool=Tool.LLM_RAW_CONTEXT,
        file_path_override="src/api.py",
    )
    assert out[0].file_path == "src/api.py"


def test_mapping_uses_report_path_when_no_override() -> None:
    out = local_report_to_detections(
        _make_report(file_path="src/api.py", vulns=[_make_vuln()]),
        project_id="proj",
        tool=Tool.LLM_ISOLATED,
    )
    assert out[0].file_path == "src/api.py"


# ---------------------------------------------------------------------------
# Notes truncation
# ---------------------------------------------------------------------------


def test_mapping_truncates_long_description_to_200_chars() -> None:
    long_desc = "A" * 500
    out = local_report_to_detections(
        _make_report(vulns=[_make_vuln(description=long_desc)]),
        project_id="proj",
        tool=Tool.LLM_ISOLATED,
    )
    assert out[0].notes == "A" * 200
    assert len(out[0].notes) == 200


def test_mapping_keeps_short_description_intact() -> None:
    short_desc = "Tainted input reaches eval()."  # 30 chars
    out = local_report_to_detections(
        _make_report(vulns=[_make_vuln(description=short_desc)]),
        project_id="proj",
        tool=Tool.LLM_ISOLATED,
    )
    assert out[0].notes == short_desc


# ---------------------------------------------------------------------------
# Tool / language / source_dataset arguments
# ---------------------------------------------------------------------------


def test_mapping_assigns_tool_argument() -> None:
    report = _make_report(vulns=[_make_vuln()])
    iso = local_report_to_detections(
        report, project_id="proj", tool=Tool.LLM_ISOLATED
    )
    raw = local_report_to_detections(
        report, project_id="proj", tool=Tool.LLM_RAW_CONTEXT
    )
    assert iso[0].tool is Tool.LLM_ISOLATED
    assert raw[0].tool is Tool.LLM_RAW_CONTEXT


def test_mapping_default_language_is_python() -> None:
    out = local_report_to_detections(
        _make_report(vulns=[_make_vuln()]),
        project_id="proj",
        tool=Tool.LLM_ISOLATED,
    )
    assert out[0].language is DatasetLanguage.PYTHON


def test_mapping_default_source_dataset_is_ctf() -> None:
    out = local_report_to_detections(
        _make_report(vulns=[_make_vuln()]),
        project_id="proj",
        tool=Tool.LLM_ISOLATED,
    )
    assert out[0].source_dataset is SourceDataset.CTF


@pytest.mark.parametrize(
    "language",
    [DatasetLanguage.PYTHON, DatasetLanguage.JAVASCRIPT, DatasetLanguage.OTHER],
)
def test_mapping_language_argument_propagates(
    language: DatasetLanguage,
) -> None:
    out = local_report_to_detections(
        _make_report(vulns=[_make_vuln()]),
        project_id="proj",
        tool=Tool.LLM_ISOLATED,
        language=language,
    )
    assert out[0].language is language


@pytest.mark.parametrize(
    "ds",
    [SourceDataset.CTF, SourceDataset.CVE, SourceDataset.CVEFIXES],
)
def test_mapping_source_dataset_argument_propagates(
    ds: SourceDataset,
) -> None:
    out = local_report_to_detections(
        _make_report(vulns=[_make_vuln()]),
        project_id="proj",
        tool=Tool.LLM_ISOLATED,
        source_dataset=ds,
    )
    assert out[0].source_dataset is ds


# ---------------------------------------------------------------------------
# project_id passthrough
# ---------------------------------------------------------------------------


def test_mapping_project_id_passthrough() -> None:
    out = local_report_to_detections(
        _make_report(vulns=[_make_vuln(), _make_vuln()]),
        project_id="org/repo",
        tool=Tool.LLM_ISOLATED,
    )
    assert all(d.project_id == "org/repo" for d in out)
