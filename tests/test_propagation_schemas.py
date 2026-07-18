"""Tests for vulnchain.agents.schemas — propagation schemas (Story S3.2)."""

from __future__ import annotations

import json

from vulnchain.agents import (
    InheritedVuln,
    PropagatedReport,
    PropagationStatus,
    Severity,
    Vulnerability,
)
from vulnchain.agents.schemas import (
    DRAFT_7_URI,
    inherited_vuln_schema,
    propagated_report_schema,
)
from vulnchain.llm.validation import validate_json_against

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


VULN_DICT = {
    "line": 12,
    "cwe_id": "CWE-89",
    "cwe_name": "SQL Injection",
    "severity": "critical",
    "description": "User input concatenated directly into the SQL query.",
    "code_snippet": 'cursor.execute(f"SELECT * FROM u WHERE id={uid}")',
    "confidence": 0.95,
}

INHERITED_DICT = {
    "original": VULN_DICT,
    "source_file": "src/db.py",
    "status": "propagated",
    "justification": "The dangerous sink is now reachable via an HTTP route.",
    "propagation_path": ["src/db.py", "src/api.py"],
    "confidence": 0.85,
}


def _defs(schema: dict) -> dict:
    """Lookup the ``$defs`` (Pydantic v2) or ``definitions`` (older) section."""
    return schema.get("$defs", schema.get("definitions", {}))


# ---------------------------------------------------------------------------
# inherited_vuln_schema — structure
# ---------------------------------------------------------------------------


def test_inherited_vuln_schema_has_draft_7_uri() -> None:
    schema = inherited_vuln_schema()
    assert schema["$schema"] == DRAFT_7_URI
    assert schema["$schema"] == "http://json-schema.org/draft-07/schema#"


def test_inherited_vuln_schema_has_required_fields() -> None:
    schema = inherited_vuln_schema()
    required = set(schema["required"])
    assert required == {
        "original",
        "source_file",
        "status",
        "justification",
        "propagation_path",
        "confidence",
    }


def test_inherited_vuln_schema_status_is_enum_of_sigma() -> None:
    """Invariant I4 encoded as a JSON Schema ``enum`` over Σ."""
    schema = inherited_vuln_schema()
    status_enum = _defs(schema)["PropagationStatus"]["enum"]
    assert set(status_enum) == {s.value for s in PropagationStatus}
    assert set(status_enum) == {
        "neutralized",
        "amplified",
        "propagated",
        "not_applicable",
    }


def test_inherited_vuln_schema_propagation_path_min_items_2() -> None:
    schema = inherited_vuln_schema()
    path_schema = schema["properties"]["propagation_path"]
    assert path_schema["minItems"] == 2


# ---------------------------------------------------------------------------
# propagated_report_schema — structure
# ---------------------------------------------------------------------------


def test_propagated_report_schema_has_draft_7_uri() -> None:
    schema = propagated_report_schema()
    assert schema["$schema"] == DRAFT_7_URI


def test_propagated_report_schema_has_file_path_required() -> None:
    schema = propagated_report_schema()
    assert "file_path" in schema["required"]


def test_propagated_report_schema_defines_inherited_vuln() -> None:
    schema = propagated_report_schema()
    assert "InheritedVuln" in _defs(schema)


def test_propagated_report_schema_defines_vulnerability() -> None:
    schema = propagated_report_schema()
    defs = _defs(schema)
    assert "Vulnerability" in defs
    assert "Severity" in defs
    assert "PropagationStatus" in defs
    assert "ReportStatus" in defs


# ---------------------------------------------------------------------------
# Validation positive — payloads conformes au schéma
# ---------------------------------------------------------------------------


def test_propagated_report_schema_accepts_minimal_success() -> None:
    payload = json.dumps({"file_path": "src/api.py"})
    assert validate_json_against(propagated_report_schema(), payload) is True


def test_propagated_report_schema_accepts_full_payload() -> None:
    payload = json.dumps(
        {
            "file_path": "src/api.py",
            "vulnerabilities_local": [VULN_DICT],
            "vulnerabilities_inherited": [INHERITED_DICT],
            "status": "success",
            "error": None,
        }
    )
    assert validate_json_against(propagated_report_schema(), payload) is True


def test_inherited_vuln_schema_accepts_valid_payload() -> None:
    payload = json.dumps(INHERITED_DICT)
    assert validate_json_against(inherited_vuln_schema(), payload) is True


# ---------------------------------------------------------------------------
# Validation négative — la couche LLM rejettera ces payloads
# ---------------------------------------------------------------------------


def test_propagated_report_schema_rejects_unknown_status() -> None:
    payload = json.dumps(
        {
            "file_path": "src/api.py",
            "status": "weird",
            "error": "boom",
        }
    )
    assert validate_json_against(propagated_report_schema(), payload) is False


def test_propagated_report_schema_rejects_extra_property() -> None:
    payload = json.dumps(
        {
            "file_path": "src/api.py",
            "additional_explanation": "the LLM added a field",
        }
    )
    assert validate_json_against(propagated_report_schema(), payload) is False


def test_inherited_vuln_schema_rejects_status_outside_sigma() -> None:
    """British spelling slips past type validation but not the enum."""
    payload = json.dumps({**INHERITED_DICT, "status": "neutralised"})
    assert validate_json_against(inherited_vuln_schema(), payload) is False


def test_inherited_vuln_schema_rejects_short_path() -> None:
    payload = json.dumps({**INHERITED_DICT, "propagation_path": ["src/db.py"]})
    assert validate_json_against(inherited_vuln_schema(), payload) is False


# ---------------------------------------------------------------------------
# Cohérence avec les modèles Pydantic
# ---------------------------------------------------------------------------


def test_inherited_vuln_schema_is_consistent_with_pydantic_model() -> None:
    """A payload that validates the schema also instantiates the model."""
    payload = json.dumps(INHERITED_DICT)
    assert validate_json_against(inherited_vuln_schema(), payload) is True
    instance = InheritedVuln.model_validate_json(payload)
    assert isinstance(instance.original, Vulnerability)
    assert instance.status is PropagationStatus.PROPAGATED


def test_propagated_report_schema_is_consistent_with_pydantic_model() -> None:
    payload = json.dumps(
        {
            "file_path": "src/api.py",
            "vulnerabilities_local": [VULN_DICT],
            "vulnerabilities_inherited": [INHERITED_DICT],
            "status": "success",
            "error": None,
        }
    )
    assert validate_json_against(propagated_report_schema(), payload) is True
    instance = PropagatedReport.model_validate_json(payload)
    assert len(instance.vulnerabilities_local) == 1
    assert instance.vulnerabilities_local[0].severity is Severity.CRITICAL
    assert len(instance.vulnerabilities_inherited) == 1
