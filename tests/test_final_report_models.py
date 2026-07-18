"""Tests for the FinalReport model layer (Story S4.1)."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from vulnchain.agents import (
    DetailedVulnerability,
    FinalReport,
    Severity,
    Summary,
)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


def _detailed(
    *,
    vuln_id: str = "cwe-89-src-db.py-12",
    cwe: str = "CWE-89",
    severity: Severity = Severity.HIGH,
    source_file: str = "src/db.py",
    line: int = 12,
    paths: tuple[tuple[str, ...], ...] | None = None,
    procedure: tuple[str, ...] = (),
    remediation: str = "Use parameterised queries (cursor.execute(sql, params)).",
) -> DetailedVulnerability:
    return DetailedVulnerability(
        id=vuln_id,
        cwe_id=cwe,
        cwe_name="SQL Injection",
        severity=severity,
        source_file=source_file,
        line=line,
        description="User input concatenated directly into the SQL query.",
        propagation_paths=paths if paths is not None else ((source_file, "src/api.py"),),
        verification_procedure=procedure,
        remediation=remediation,
    )


def _summary(total: int = 0, by_severity: dict | None = None, by_cwe: dict | None = None) -> Summary:
    return Summary(
        total_vulnerabilities=total,
        by_severity=by_severity or {},
        by_cwe=by_cwe or {},
    )


# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------


def test_summary_constructed_with_consistent_counters() -> None:
    s = Summary(
        total_vulnerabilities=3,
        by_severity={"high": 2, "low": 1},
        by_cwe={"CWE-89": 2, "CWE-22": 1},
    )
    assert s.total_vulnerabilities == 3
    assert s.by_severity["high"] == 2


def test_summary_rejects_inconsistent_severity_count() -> None:
    with pytest.raises(ValidationError):
        Summary(
            total_vulnerabilities=2,
            by_severity={"high": 1},
            by_cwe={"CWE-89": 2},
        )


def test_summary_rejects_inconsistent_cwe_count() -> None:
    with pytest.raises(ValidationError):
        Summary(
            total_vulnerabilities=2,
            by_severity={"high": 2},
            by_cwe={"CWE-89": 1},
        )


def test_summary_rejects_invalid_severity_key() -> None:
    with pytest.raises(ValidationError):
        Summary(
            total_vulnerabilities=1,
            by_severity={"weird": 1},
            by_cwe={"CWE-89": 1},
        )


def test_summary_rejects_invalid_cwe_key() -> None:
    with pytest.raises(ValidationError):
        Summary(
            total_vulnerabilities=1,
            by_severity={"high": 1},
            by_cwe={"foo": 1},
        )


def test_summary_accepts_empty() -> None:
    s = _summary(total=0)
    assert s.total_vulnerabilities == 0
    assert s.by_severity == {}
    assert s.by_cwe == {}


# ---------------------------------------------------------------------------
# DetailedVulnerability
# ---------------------------------------------------------------------------


def test_detailed_vuln_constructed_with_minimal_fields() -> None:
    dv = _detailed(paths=())
    assert dv.id == "cwe-89-src-db.py-12"
    assert dv.cwe_id == "CWE-89"
    assert dv.severity is Severity.HIGH
    assert dv.propagation_paths == ()
    assert dv.verification_procedure == ()


def test_detailed_vuln_is_frozen() -> None:
    dv = _detailed()
    with pytest.raises(ValidationError):
        dv.line = 99  # type: ignore[misc]


def test_detailed_vuln_rejects_path_not_starting_with_source_file() -> None:
    with pytest.raises(ValidationError):
        _detailed(paths=(("src/api.py", "src/db.py"),))


def test_detailed_vuln_rejects_cyclic_path() -> None:
    with pytest.raises(ValidationError):
        _detailed(paths=(("src/db.py", "src/mid.py", "src/db.py"),))


def test_detailed_vuln_rejects_empty_path() -> None:
    with pytest.raises(ValidationError):
        _detailed(paths=((),))


def test_detailed_vuln_accepts_single_file_path() -> None:
    """Vulns local to source_file (no propagation) are length-1 paths."""
    dv = _detailed(paths=(("src/db.py",),))
    assert dv.propagation_paths == (("src/db.py",),)


# ---------------------------------------------------------------------------
# FinalReport
# ---------------------------------------------------------------------------


def test_final_report_minimal() -> None:
    final = FinalReport(project_name="Empty", summary=_summary(total=0))
    assert final.detailed_vulnerabilities == []
    assert final.warnings == []
    assert final.graph_visualization == ""


def test_final_report_with_one_vulnerability() -> None:
    dv = _detailed()
    final = FinalReport(
        project_name="MyApp",
        summary=_summary(total=1, by_severity={"high": 1}, by_cwe={"CWE-89": 1}),
        detailed_vulnerabilities=[dv],
    )
    assert len(final.detailed_vulnerabilities) == 1


def test_final_report_rejects_summary_count_mismatch() -> None:
    dv = _detailed()
    with pytest.raises(ValidationError):
        FinalReport(
            project_name="MyApp",
            summary=_summary(total=5, by_severity={"high": 5}, by_cwe={"CWE-89": 5}),
            detailed_vulnerabilities=[dv],
        )


def test_final_report_rejects_neutralized_not_in_detailed() -> None:
    dv1 = _detailed(vuln_id="cwe-89-src-db.py-12")
    dv2 = _detailed(vuln_id="cwe-22-src-fs.py-7", cwe="CWE-22")
    with pytest.raises(ValidationError):
        FinalReport(
            project_name="MyApp",
            summary=_summary(total=1, by_severity={"high": 1}, by_cwe={"CWE-89": 1}),
            detailed_vulnerabilities=[dv1],
            neutralized=[dv2],  # id absent from detailed
        )


def test_final_report_rejects_amplified_not_in_detailed() -> None:
    dv1 = _detailed(vuln_id="cwe-89-src-db.py-12")
    dv2 = _detailed(vuln_id="cwe-22-src-fs.py-7", cwe="CWE-22")
    with pytest.raises(ValidationError):
        FinalReport(
            project_name="MyApp",
            summary=_summary(total=1, by_severity={"high": 1}, by_cwe={"CWE-89": 1}),
            detailed_vulnerabilities=[dv1],
            amplified=[dv2],
        )


def test_final_report_allows_n_and_a_overlap() -> None:
    """A vulnerability may belong to both projections (different paths)."""
    dv = _detailed()
    final = FinalReport(
        project_name="MyApp",
        summary=_summary(total=1, by_severity={"high": 1}, by_cwe={"CWE-89": 1}),
        detailed_vulnerabilities=[dv],
        neutralized=[dv],
        amplified=[dv],
    )
    assert final.neutralized[0].id == final.amplified[0].id == dv.id


def test_final_report_warnings_default_empty() -> None:
    final = FinalReport(project_name="Empty", summary=_summary(total=0))
    assert final.warnings == []


def test_final_report_accepts_warnings_for_empty_project() -> None:
    """Spec §22 mandates a warnings entry for empty projects."""
    final = FinalReport(
        project_name="Empty",
        summary=_summary(total=0),
        warnings=["Aucun fichier source trouvé"],
    )
    assert final.warnings == ["Aucun fichier source trouvé"]


# ---------------------------------------------------------------------------
# JSON round-trip
# ---------------------------------------------------------------------------


def test_final_report_json_round_trip() -> None:
    dv = _detailed(
        paths=(
            ("src/db.py", "src/api.py"),
            ("src/db.py", "src/cli.py"),
        ),
        procedure=("Send a payload via /users/<id>", "Observe SQL error"),
    )
    original = FinalReport(
        project_name="MyApp",
        summary=_summary(total=1, by_severity={"high": 1}, by_cwe={"CWE-89": 1}),
        detailed_vulnerabilities=[dv],
        neutralized=[dv],
        graph_visualization="graph TD; A --> B;",
        warnings=[],
    )
    payload = original.model_dump_json()
    restored = FinalReport.model_validate_json(payload)
    assert restored == original
    # Tuples-of-tuples survive the round-trip.
    assert restored.detailed_vulnerabilities[0].propagation_paths == (
        ("src/db.py", "src/api.py"),
        ("src/db.py", "src/cli.py"),
    )


# ---------------------------------------------------------------------------
# Exposition
# ---------------------------------------------------------------------------


def test_final_report_models_exported_from_agents_package() -> None:
    from vulnchain import agents

    assert hasattr(agents, "DetailedVulnerability")
    assert hasattr(agents, "FinalReport")
    assert hasattr(agents, "Summary")
    assert "DetailedVulnerability" in agents.__all__
    assert "FinalReport" in agents.__all__
    assert "Summary" in agents.__all__
