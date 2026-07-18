"""Tests for vulnchain.datasets.schema (Story S7.1)."""

from __future__ import annotations

import re

import pytest

from vulnchain.datasets import (
    AnnotationOrigin,
    DatasetLanguage,
    Severity,
    SourceDataset,
    Tool,
    UniformDetection,
    UniformVulnRecord,
    record_id_v4,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


_VALID_RID = "12345678-1234-4abc-89de-0123456789ab"  # canonical UUID v4
_UUID_V4_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)


def _record(**overrides):
    base = dict(
        record_id=_VALID_RID,
        source_dataset=SourceDataset.CVEFIXES,
        project_id="pyload/pyload",
        file_path="src/auth.py",
        function_name="login",
        line_start=42,
        line_end=45,
        cwe_id="CWE-89",
        cwe_name="SQL Injection",
        severity=Severity.HIGH,
        label=1,
        cve_id="CVE-2024-12345",
        language=DatasetLanguage.PYTHON,
        commit_hash="a3e7f12",
        annotation_origin=AnnotationOrigin.HUMAN,
        notes="",
    )
    base.update(overrides)
    return UniformVulnRecord(**base)


def _detection(**overrides):
    base = dict(
        record_id=_VALID_RID,
        source_dataset=SourceDataset.CVEFIXES,
        project_id="pyload/pyload",
        file_path="src/auth.py",
        function_name="login",
        line_start=42,
        line_end=45,
        cwe_id="CWE-89",
        cwe_name="SQL Injection",
        severity=Severity.HIGH,
        cve_id=None,
        language=DatasetLanguage.PYTHON,
        commit_hash=None,
        notes="",
        tool=Tool.VULNCHAIN,
        confidence=0.85,
    )
    base.update(overrides)
    return UniformDetection(**base)


# ---------------------------------------------------------------------------
# Construction valide — UniformVulnRecord
# ---------------------------------------------------------------------------


def test_minimal_valid_record() -> None:
    """Record built with only required fields (optionals at None / default)."""
    r = UniformVulnRecord(
        record_id=record_id_v4(),
        source_dataset=SourceDataset.VUDENC,
        project_id="proj",
        file_path="a.py",
        line_start=1,
        line_end=1,
        cwe_id="CWE-NONE",
        cwe_name="No CWE assigned",
        severity=Severity.LOW,
        label=0,
        language=DatasetLanguage.PYTHON,
        annotation_origin=AnnotationOrigin.AUTOMATIC,
    )
    assert r.function_name is None
    assert r.cve_id is None
    assert r.commit_hash is None
    assert r.notes == ""


def test_record_with_all_optional_fields() -> None:
    r = _record()
    assert r.function_name == "login"
    assert r.cve_id == "CVE-2024-12345"
    assert r.commit_hash == "a3e7f12"


def test_record_id_default_is_valid_uuid() -> None:
    rid = record_id_v4()
    assert _UUID_V4_RE.match(rid), f"{rid} is not a UUID v4"
    r = _record(record_id=rid)
    assert r.record_id == rid


# ---------------------------------------------------------------------------
# Champs invalides — UniformVulnRecord
# ---------------------------------------------------------------------------


def test_rejects_blank_project_id() -> None:
    with pytest.raises(Exception):
        _record(project_id="")


def test_rejects_invalid_cwe_id() -> None:
    with pytest.raises(Exception):
        _record(cwe_id="89")  # missing "CWE-" prefix
    with pytest.raises(Exception):
        _record(cwe_id="CWE-")  # empty number
    # Valid: "CWE-89" and the special "CWE-NONE"
    assert _record(cwe_id="CWE-89").cwe_id == "CWE-89"
    assert _record(cwe_id="CWE-NONE").cwe_id == "CWE-NONE"


def test_rejects_invalid_cve_id() -> None:
    with pytest.raises(Exception):
        _record(cve_id="invalid")
    with pytest.raises(Exception):
        _record(cve_id="CVE-2024-12")  # < 4 digits in tail
    # Valid forms (None or canonical pattern)
    assert _record(cve_id=None).cve_id is None
    assert _record(cve_id="CVE-2024-12345").cve_id == "CVE-2024-12345"


def test_rejects_negative_line_numbers() -> None:
    with pytest.raises(Exception):
        _record(line_start=0)
    with pytest.raises(Exception):
        _record(line_end=0)


def test_rejects_line_end_less_than_start() -> None:
    with pytest.raises(Exception):
        _record(line_start=20, line_end=10)


def test_rejects_invalid_label() -> None:
    with pytest.raises(Exception):
        _record(label=2)
    with pytest.raises(Exception):
        _record(label=-1)
    # Valid binary
    assert _record(label=0).label == 0
    assert _record(label=1).label == 1


def test_rejects_invalid_commit_hash() -> None:
    with pytest.raises(Exception):
        _record(commit_hash="abc")  # too short
    with pytest.raises(Exception):
        _record(commit_hash="GGGGGGG")  # not hex
    # Valid
    assert _record(commit_hash="a3e7f12").commit_hash == "a3e7f12"
    assert _record(commit_hash=None).commit_hash is None


def test_rejects_invalid_record_id() -> None:
    """Non-UUID-v4 strings of the right length must still be rejected."""
    with pytest.raises(Exception):
        _record(record_id="x" * 36)  # right length, wrong pattern


# ---------------------------------------------------------------------------
# Frozen / extra
# ---------------------------------------------------------------------------


def test_record_is_frozen() -> None:
    r = _record()
    with pytest.raises(Exception):
        r.label = 0  # type: ignore[misc]


def test_record_rejects_extra_fields() -> None:
    with pytest.raises(Exception):
        UniformVulnRecord(
            record_id=_VALID_RID,
            source_dataset=SourceDataset.CVEFIXES,
            project_id="p",
            file_path="a.py",
            line_start=1,
            line_end=1,
            cwe_id="CWE-89",
            cwe_name="SQLi",
            severity=Severity.LOW,
            label=0,
            language=DatasetLanguage.PYTHON,
            annotation_origin=AnnotationOrigin.HUMAN,
            extra_field="not allowed",  # type: ignore[arg-type]
        )


# ---------------------------------------------------------------------------
# Sérialisation
# ---------------------------------------------------------------------------


def test_record_serializes_to_json_roundtrip() -> None:
    r = _record()
    rebuilt = UniformVulnRecord.model_validate_json(r.model_dump_json())
    assert rebuilt == r


def test_record_dump_keys_are_deterministic() -> None:
    """Two dumps of the same record must produce byte-identical JSON."""
    r = _record()
    assert r.model_dump_json() == r.model_dump_json()


# ---------------------------------------------------------------------------
# UniformDetection
# ---------------------------------------------------------------------------


def test_detection_has_tool_and_confidence_no_label() -> None:
    d = _detection()
    assert d.tool is Tool.VULNCHAIN
    assert d.confidence == 0.85
    assert not hasattr(d, "label")
    assert not hasattr(d, "annotation_origin")


def test_detection_rejects_label_field() -> None:
    """Adding a 'label' field on a detection must be rejected (extra=forbid)."""
    with pytest.raises(Exception):
        UniformDetection(
            record_id=_VALID_RID,
            source_dataset=SourceDataset.CVEFIXES,
            project_id="p",
            file_path="a.py",
            line_start=1,
            line_end=1,
            cwe_id="CWE-89",
            cwe_name="SQLi",
            severity=Severity.LOW,
            language=DatasetLanguage.PYTHON,
            tool=Tool.BANDIT,
            confidence=0.5,
            label=1,  # type: ignore[arg-type]
        )


def test_detection_confidence_bounds() -> None:
    with pytest.raises(Exception):
        _detection(confidence=-0.1)
    with pytest.raises(Exception):
        _detection(confidence=1.1)
    # Valid bounds
    assert _detection(confidence=0.0).confidence == 0.0
    assert _detection(confidence=1.0).confidence == 1.0


# ---------------------------------------------------------------------------
# Exposition
# ---------------------------------------------------------------------------


def test_datasets_namespace_exposes_uniform_models() -> None:
    import vulnchain

    assert hasattr(vulnchain, "datasets")
    assert vulnchain.datasets.UniformVulnRecord is UniformVulnRecord
    assert vulnchain.datasets.UniformDetection is UniformDetection
