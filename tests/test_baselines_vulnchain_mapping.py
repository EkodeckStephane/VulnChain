"""Tests for vulnchain.baselines.vulnchain.mapping (Story S10.1)."""

from __future__ import annotations

from vulnchain.agents.models import (
    DetailedVulnerability,
    FinalReport,
    Severity,
    Summary,
)
from vulnchain.baselines.vulnchain import final_report_to_detections
from vulnchain.datasets import DatasetLanguage, SourceDataset, Tool

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _make_dv(
    *,
    id: str = "vc-001",
    line: int = 10,
    cwe_id: str = "CWE-89",
    cwe_name: str = "SQL Injection",
    severity: Severity = Severity.HIGH,
    source_file: str = "src/db.py",
    description: str = "Tainted query interpolated into SQL string.",
    propagation_paths: tuple[tuple[str, ...], ...] = (),
    remediation: str = "Use parameterised queries.",
) -> DetailedVulnerability:
    return DetailedVulnerability(
        id=id,
        cwe_id=cwe_id,
        cwe_name=cwe_name,
        severity=severity,
        source_file=source_file,
        line=line,
        description=description,
        propagation_paths=propagation_paths,
        verification_procedure=(),
        remediation=remediation,
    )


def _make_report(
    *,
    project_name: str = "demo",
    detailed: list[DetailedVulnerability] | None = None,
    neutralized: list[DetailedVulnerability] | None = None,
    amplified: list[DetailedVulnerability] | None = None,
) -> FinalReport:
    detailed = detailed or []
    by_severity: dict[str, int] = {}
    by_cwe: dict[str, int] = {}
    for dv in detailed:
        by_severity[dv.severity.value] = by_severity.get(dv.severity.value, 0) + 1
        by_cwe[dv.cwe_id] = by_cwe.get(dv.cwe_id, 0) + 1
    summary = Summary(
        total_vulnerabilities=len(detailed),
        by_severity=by_severity,
        by_cwe=by_cwe,
    )
    return FinalReport(
        project_name=project_name,
        summary=summary,
        detailed_vulnerabilities=detailed,
        neutralized=neutralized or [],
        amplified=amplified or [],
    )


# ---------------------------------------------------------------------------
# Empty / short-circuit
# ---------------------------------------------------------------------------


def test_empty_report_yields_empty_list() -> None:
    report = _make_report(detailed=[])
    assert final_report_to_detections(report, project_id="p1") == []


def test_report_with_only_neutralized_returns_empty_list() -> None:
    dv = _make_dv()
    report = _make_report(detailed=[dv], neutralized=[dv])
    assert final_report_to_detections(report, project_id="p1") == []


# ---------------------------------------------------------------------------
# Mapping fidelity
# ---------------------------------------------------------------------------


def test_single_vuln_maps_to_single_detection() -> None:
    dv = _make_dv()
    report = _make_report(detailed=[dv])
    out = final_report_to_detections(report, project_id="p1")
    assert len(out) == 1


def test_multiple_vulns_distinct_record_ids() -> None:
    dvs = [
        _make_dv(id=f"vc-{i:03d}", line=i + 1, cwe_id="CWE-89")
        for i in range(5)
    ]
    report = _make_report(detailed=dvs)
    out = final_report_to_detections(report, project_id="p1")
    record_ids = {d.record_id for d in out}
    assert len(record_ids) == 5


def test_tool_is_always_vulnchain() -> None:
    dv = _make_dv()
    report = _make_report(detailed=[dv])
    out = final_report_to_detections(report, project_id="p1")
    assert all(d.tool is Tool.VULNCHAIN for d in out)


def test_file_path_uses_source_file_not_propagation_path() -> None:
    dv = _make_dv(
        source_file="src/db.py",
        propagation_paths=(("src/db.py", "src/api.py", "src/main.py"),),
    )
    report = _make_report(detailed=[dv])
    out = final_report_to_detections(report, project_id="p1")
    assert out[0].file_path == "src/db.py"


def test_line_start_equals_line_end() -> None:
    dv = _make_dv(line=42)
    report = _make_report(detailed=[dv])
    out = final_report_to_detections(report, project_id="p1")
    assert out[0].line_start == 42
    assert out[0].line_end == 42


def test_severity_passes_through() -> None:
    dv = _make_dv(severity=Severity.CRITICAL)
    report = _make_report(detailed=[dv])
    out = final_report_to_detections(report, project_id="p1")
    assert out[0].severity is Severity.CRITICAL


def test_cwe_id_and_name_pass_through() -> None:
    dv = _make_dv(cwe_id="CWE-22", cwe_name="Path Traversal")
    report = _make_report(detailed=[dv])
    out = final_report_to_detections(report, project_id="p1")
    assert out[0].cwe_id == "CWE-22"
    assert out[0].cwe_name == "Path Traversal"


def test_notes_truncated_at_200() -> None:
    long_desc = "x" * 500
    dv = _make_dv(description=long_desc)
    report = _make_report(detailed=[dv])
    out = final_report_to_detections(report, project_id="p1")
    assert len(out[0].notes) == 200
    assert out[0].notes == "x" * 200


def test_notes_short_unchanged() -> None:
    desc = "Short description that fits below the cap."
    dv = _make_dv(description=desc)
    report = _make_report(detailed=[dv])
    out = final_report_to_detections(report, project_id="p1")
    assert out[0].notes == desc


def test_confidence_is_one() -> None:
    dv = _make_dv()
    report = _make_report(detailed=[dv])
    out = final_report_to_detections(report, project_id="p1")
    assert out[0].confidence == 1.0


# ---------------------------------------------------------------------------
# Filtering
# ---------------------------------------------------------------------------


def test_exclude_neutralized_default_filters_neutralized_ids() -> None:
    dv1 = _make_dv(id="vc-001", line=10)
    dv2 = _make_dv(id="vc-002", line=20)
    dv3 = _make_dv(id="vc-003", line=30)
    report = _make_report(detailed=[dv1, dv2, dv3], neutralized=[dv2])
    out = final_report_to_detections(report, project_id="p1")
    assert len(out) == 2
    assert {d.line_start for d in out} == {10, 30}


def test_exclude_neutralized_false_keeps_all() -> None:
    dv1 = _make_dv(id="vc-001", line=10)
    dv2 = _make_dv(id="vc-002", line=20)
    report = _make_report(detailed=[dv1, dv2], neutralized=[dv2])
    out = final_report_to_detections(
        report, project_id="p1", exclude_neutralized=False
    )
    assert len(out) == 2


def test_amplified_kept_in_output() -> None:
    """Amplified vulns stay in detailed_vulnerabilities — they must be mapped."""
    dv = _make_dv(id="vc-001", line=10)
    report = _make_report(detailed=[dv], amplified=[dv])
    out = final_report_to_detections(report, project_id="p1")
    assert len(out) == 1


# ---------------------------------------------------------------------------
# Parameter propagation
# ---------------------------------------------------------------------------


def test_project_id_propagated() -> None:
    dv = _make_dv()
    report = _make_report(detailed=[dv])
    out = final_report_to_detections(report, project_id="my_project")
    assert out[0].project_id == "my_project"


def test_source_dataset_default_ctf() -> None:
    dv = _make_dv()
    report = _make_report(detailed=[dv])
    out = final_report_to_detections(report, project_id="p1")
    assert out[0].source_dataset is SourceDataset.CTF


def test_source_dataset_param_propagated() -> None:
    dv = _make_dv()
    report = _make_report(detailed=[dv])
    out = final_report_to_detections(
        report, project_id="p1", source_dataset=SourceDataset.CVE
    )
    assert out[0].source_dataset is SourceDataset.CVE


def test_language_default_python() -> None:
    dv = _make_dv()
    report = _make_report(detailed=[dv])
    out = final_report_to_detections(report, project_id="p1")
    assert out[0].language is DatasetLanguage.PYTHON


def test_record_id_is_uuid_v4() -> None:
    """Spot-check: record_id matches the UUID v4 format enforced by the schema."""
    dv = _make_dv()
    report = _make_report(detailed=[dv])
    out = final_report_to_detections(report, project_id="p1")
    assert len(out[0].record_id) == 36
    # 4xxx version nibble is at position 14 of a v4 uuid
    assert out[0].record_id[14] == "4"
