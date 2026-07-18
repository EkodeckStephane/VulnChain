"""Tests for propagated-report models (Story S3.1)."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from vulnchain.agents import (
    InheritedVuln,
    PropagatedReport,
    PropagationStatus,
    ReportStatus,
    Severity,
    Vulnerability,
)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


def _vuln(line: int = 12, cwe: str = "CWE-89") -> Vulnerability:
    return Vulnerability(
        line=line,
        cwe_id=cwe,
        cwe_name="SQL Injection",
        severity=Severity.CRITICAL,
        description="User input concatenated directly into the SQL query.",
        code_snippet='cursor.execute(f"SELECT * FROM u WHERE id={uid}")',
        confidence=0.95,
    )


def _inherited(
    *,
    source_file: str = "src/db.py",
    status: PropagationStatus = PropagationStatus.PROPAGATED,
    path: tuple[str, ...] = ("src/db.py", "src/api.py"),
    confidence: float = 0.85,
) -> InheritedVuln:
    return InheritedVuln(
        original=_vuln(),
        source_file=source_file,
        status=status,
        justification="The dangerous sink is now reachable via an HTTP route.",
        propagation_path=path,
        confidence=confidence,
    )


# ---------------------------------------------------------------------------
# PropagationStatus
# ---------------------------------------------------------------------------


def test_propagation_status_has_exactly_four_values() -> None:
    assert {s.value for s in PropagationStatus} == {
        "neutralized",
        "amplified",
        "propagated",
        "not_applicable",
    }
    assert len(PropagationStatus) == 4


def test_propagation_status_str_values() -> None:
    assert PropagationStatus.NOT_APPLICABLE.value == "not_applicable"
    assert PropagationStatus.NEUTRALIZED.value == "neutralized"
    assert PropagationStatus.AMPLIFIED.value == "amplified"
    assert PropagationStatus.PROPAGATED.value == "propagated"


# ---------------------------------------------------------------------------
# InheritedVuln — happy path
# ---------------------------------------------------------------------------


def test_inherited_vuln_constructed() -> None:
    w = _inherited()
    assert isinstance(w.original, Vulnerability)
    assert w.source_file == "src/db.py"
    assert w.status is PropagationStatus.PROPAGATED
    assert w.propagation_path == ("src/db.py", "src/api.py")


def test_inherited_vuln_is_frozen() -> None:
    w = _inherited()
    with pytest.raises(ValidationError):
        w.confidence = 0.1  # type: ignore[misc]


# ---------------------------------------------------------------------------
# InheritedVuln — invariants
# ---------------------------------------------------------------------------


def test_inherited_vuln_path_must_start_with_source_file() -> None:
    with pytest.raises(ValidationError):
        _inherited(
            source_file="src/db.py",
            path=("src/api.py", "src/db.py"),  # wrong order
        )


def test_inherited_vuln_path_min_length_2() -> None:
    with pytest.raises(ValidationError):
        _inherited(path=("src/db.py",))  # length 1


def test_inherited_vuln_path_no_cycle() -> None:
    with pytest.raises(ValidationError):
        _inherited(path=("src/db.py", "src/api.py", "src/db.py"))


def test_inherited_vuln_justification_min_length_10() -> None:
    with pytest.raises(ValidationError):
        InheritedVuln(
            original=_vuln(),
            source_file="src/db.py",
            status=PropagationStatus.PROPAGATED,
            justification="short",  # 5 chars
            propagation_path=("src/db.py", "src/api.py"),
            confidence=0.5,
        )


def test_inherited_vuln_confidence_range() -> None:
    with pytest.raises(ValidationError):
        _inherited(confidence=1.5)
    with pytest.raises(ValidationError):
        _inherited(confidence=-0.1)


def test_inherited_vuln_status_required_in_sigma() -> None:
    """I4 by typing: arbitrary strings can never reach an InheritedVuln."""
    with pytest.raises(ValidationError):
        InheritedVuln(
            original=_vuln(),
            source_file="src/db.py",
            status="weird",  # type: ignore[arg-type]
            justification="A very long justification text.",
            propagation_path=("src/db.py", "src/api.py"),
            confidence=0.5,
        )


# ---------------------------------------------------------------------------
# PropagatedReport — happy path
# ---------------------------------------------------------------------------


def test_propagated_report_success_minimal() -> None:
    report = PropagatedReport(file_path="src/api.py")
    assert report.status is ReportStatus.SUCCESS
    assert report.error is None
    assert report.vulnerabilities_local == []
    assert report.vulnerabilities_inherited == []


def test_propagated_report_with_local_and_inherited() -> None:
    report = PropagatedReport(
        file_path="src/api.py",
        vulnerabilities_local=[_vuln(line=42)],
        vulnerabilities_inherited=[_inherited()],
    )
    assert len(report.vulnerabilities_local) == 1
    assert len(report.vulnerabilities_inherited) == 1
    assert report.status is ReportStatus.SUCCESS


# ---------------------------------------------------------------------------
# PropagatedReport — cross-field invariants
# ---------------------------------------------------------------------------


def test_propagated_report_error_status_requires_message() -> None:
    with pytest.raises(ValidationError):
        PropagatedReport(
            file_path="src/api.py",
            status=ReportStatus.ERROR,
            error=None,
        )
    with pytest.raises(ValidationError):
        PropagatedReport(
            file_path="src/api.py",
            status=ReportStatus.ERROR,
            error="",
        )


def test_propagated_report_error_status_forbids_local_vulns() -> None:
    with pytest.raises(ValidationError):
        PropagatedReport(
            file_path="src/api.py",
            vulnerabilities_local=[_vuln()],
            status=ReportStatus.ERROR,
            error="boom",
        )


def test_propagated_report_error_status_forbids_inherited_vulns() -> None:
    with pytest.raises(ValidationError):
        PropagatedReport(
            file_path="src/api.py",
            vulnerabilities_inherited=[_inherited()],
            status=ReportStatus.ERROR,
            error="boom",
        )


def test_propagated_report_success_forbids_error_message() -> None:
    with pytest.raises(ValidationError):
        PropagatedReport(
            file_path="src/api.py",
            status=ReportStatus.SUCCESS,
            error="boom",
        )


# ---------------------------------------------------------------------------
# JSON round-trip
# ---------------------------------------------------------------------------


def test_propagated_report_json_round_trip() -> None:
    original = PropagatedReport(
        file_path="src/api.py",
        vulnerabilities_local=[_vuln(line=10), _vuln(line=20, cwe="CWE-22")],
        vulnerabilities_inherited=[_inherited()],
    )
    payload = original.model_dump_json()
    restored = PropagatedReport.model_validate_json(payload)
    assert restored == original
    # Tuples survive the round-trip.
    assert restored.vulnerabilities_inherited[0].propagation_path == (
        "src/db.py",
        "src/api.py",
    )


# ---------------------------------------------------------------------------
# Exposition
# ---------------------------------------------------------------------------


def test_propagation_models_exported_from_agents_package() -> None:
    from vulnchain import agents

    assert hasattr(agents, "PropagationStatus")
    assert hasattr(agents, "InheritedVuln")
    assert hasattr(agents, "PropagatedReport")
    # And reachable via the explicit __all__.
    assert "PropagationStatus" in agents.__all__
    assert "InheritedVuln" in agents.__all__
    assert "PropagatedReport" in agents.__all__
