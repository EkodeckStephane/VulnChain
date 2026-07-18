"""Tests for the agent layer models and schemas (Story S2.1)."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from vulnchain.agents.models import (
    LocalReport,
    ReportStatus,
    Severity,
    Vulnerability,
)
from vulnchain.agents.schemas import (
    DRAFT_7_URI,
    local_report_schema,
    vulnerability_schema,
)


def _valid_vuln(**overrides: object) -> Vulnerability:
    """Build a valid Vulnerability, with optional field overrides."""
    fields: dict[str, object] = {
        "line": 12,
        "cwe_id": "CWE-79",
        "cwe_name": "Cross-site Scripting",
        "severity": Severity.HIGH,
        "description": "Unsanitised user input rendered into the DOM.",
        "code_snippet": 'document.body.innerHTML = req.body.x;',
        "confidence": 0.85,
    }
    fields.update(overrides)
    return Vulnerability(**fields)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# Vulnerability — constraints
# ---------------------------------------------------------------------------


def test_vulnerability_line_must_be_positive() -> None:
    with pytest.raises(ValidationError):
        _valid_vuln(line=0)
    # Boundary case: line 1 must be accepted.
    assert _valid_vuln(line=1).line == 1


def test_vulnerability_cwe_pattern() -> None:
    # Valid forms.
    assert _valid_vuln(cwe_id="CWE-79").cwe_id == "CWE-79"
    assert _valid_vuln(cwe_id="CWE-1").cwe_id == "CWE-1"
    # Invalid forms.
    for bad in ["CWE-XYZ", "cwe-79", "79", "CWE-", "CWE-79a", "CWE 79"]:
        with pytest.raises(ValidationError):
            _valid_vuln(cwe_id=bad)


def test_vulnerability_severity_enum() -> None:
    for sev in [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]:
        assert _valid_vuln(severity=sev).severity is sev
    with pytest.raises(ValidationError):
        _valid_vuln(severity="urgent")


def test_vulnerability_confidence_range() -> None:
    for ok in [0.0, 0.5, 1.0]:
        assert _valid_vuln(confidence=ok).confidence == ok
    for bad in [-0.1, 1.5, 2.0]:
        with pytest.raises(ValidationError):
            _valid_vuln(confidence=bad)


def test_vulnerability_required_fields() -> None:
    # Drop one required field at a time and verify validation rejects it.
    full = {
        "line": 12,
        "cwe_id": "CWE-79",
        "cwe_name": "XSS",
        "severity": Severity.HIGH,
        "description": "Cross-site scripting via user input.",
        "code_snippet": "innerHTML = x",
        "confidence": 0.5,
    }
    for key in full:
        partial = dict(full)
        del partial[key]
        with pytest.raises(ValidationError):
            Vulnerability(**partial)  # type: ignore[arg-type]


def test_vulnerability_is_frozen() -> None:
    v = _valid_vuln()
    with pytest.raises(ValidationError):
        v.confidence = 0.1  # type: ignore[misc]


# ---------------------------------------------------------------------------
# LocalReport — cross-field validators
# ---------------------------------------------------------------------------


def test_local_report_success_requires_no_error() -> None:
    with pytest.raises(ValidationError):
        LocalReport(
            file_path="x.py",
            vulnerabilities=[],
            status=ReportStatus.SUCCESS,
            error="should not be set",
        )
    # Default (no error, no vulns) is fine.
    assert LocalReport(file_path="x.py").status is ReportStatus.SUCCESS


def test_local_report_error_requires_message() -> None:
    with pytest.raises(ValidationError):
        LocalReport(file_path="x.py", status=ReportStatus.ERROR, error=None)
    with pytest.raises(ValidationError):
        LocalReport(file_path="x.py", status=ReportStatus.ERROR, error="")
    # With a message it is accepted.
    r = LocalReport(file_path="x.py", status=ReportStatus.ERROR, error="boom")
    assert r.status is ReportStatus.ERROR


def test_local_report_error_forbids_vulns() -> None:
    v = _valid_vuln()
    with pytest.raises(ValidationError):
        LocalReport(
            file_path="x.py",
            vulnerabilities=[v],
            status=ReportStatus.ERROR,
            error="boom",
        )


def test_local_report_empty_vulns_is_valid() -> None:
    r = LocalReport(file_path="x.py", vulnerabilities=[])
    assert r.vulnerabilities == []
    assert r.status is ReportStatus.SUCCESS
    assert r.error is None


# ---------------------------------------------------------------------------
# Severity — total order
# ---------------------------------------------------------------------------


def test_severity_strict_total_order() -> None:
    assert Severity.CRITICAL > Severity.HIGH
    assert Severity.HIGH > Severity.MEDIUM
    assert Severity.MEDIUM > Severity.LOW
    # Antisymmetry.
    assert not (Severity.LOW > Severity.LOW)
    assert Severity.LOW <= Severity.LOW
    assert Severity.HIGH != Severity.LOW


def test_severity_sortable() -> None:
    assert sorted([Severity.HIGH, Severity.LOW, Severity.CRITICAL]) == [
        Severity.LOW,
        Severity.HIGH,
        Severity.CRITICAL,
    ]


# ---------------------------------------------------------------------------
# JSON Schema
# ---------------------------------------------------------------------------


def test_vulnerability_json_schema_draft7() -> None:
    schema = vulnerability_schema()
    assert schema["$schema"] == DRAFT_7_URI
    assert schema["type"] == "object"
    assert "properties" in schema
    assert "required" in schema
    expected = {
        "line",
        "cwe_id",
        "cwe_name",
        "severity",
        "description",
        "code_snippet",
        "confidence",
    }
    assert expected.issubset(set(schema["required"]))


def test_local_report_json_schema_draft7() -> None:
    schema = local_report_schema()
    assert schema["$schema"] == DRAFT_7_URI
    assert schema["type"] == "object"
    props = set(schema["properties"].keys())
    assert {"file_path", "vulnerabilities", "status", "error"}.issubset(props)


# ---------------------------------------------------------------------------
# Round-trip
# ---------------------------------------------------------------------------


def test_local_report_roundtrip() -> None:
    original = LocalReport(
        file_path="src/auth.py",
        vulnerabilities=[
            _valid_vuln(line=42, cwe_id="CWE-89", severity=Severity.CRITICAL),
            _valid_vuln(line=88, cwe_id="CWE-22", severity=Severity.MEDIUM),
        ],
    )
    restored = LocalReport.model_validate_json(original.model_dump_json())
    assert restored == original
