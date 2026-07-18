"""Tests for vulnchain.agents.schemas — FinalReport family (Story S4.2)."""

from __future__ import annotations

import json

from vulnchain.agents import (
    DetailedVulnerability,
    FinalReport,
    Severity,
    Summary,
)
from vulnchain.agents.schemas import (
    DRAFT_7_URI,
    detailed_vulnerability_schema,
    final_report_schema,
    summary_schema,
)
from vulnchain.llm.validation import validate_json_against

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


DETAILED_DICT = {
    "id": "cwe-89-src-db.py-12",
    "cwe_id": "CWE-89",
    "cwe_name": "SQL Injection",
    "severity": "high",
    "source_file": "src/db.py",
    "line": 12,
    "description": "User input concatenated directly into the SQL query.",
    "propagation_paths": [["src/db.py", "src/api.py"]],
    "verification_procedure": ["Send a payload via /users/<id>"],
    "remediation": "Use parameterised queries.",
}


def _defs(schema: dict) -> dict:
    return schema.get("$defs", schema.get("definitions", {}))


# ---------------------------------------------------------------------------
# summary_schema — structure
# ---------------------------------------------------------------------------


def test_summary_schema_has_draft_7_uri() -> None:
    schema = summary_schema()
    assert schema["$schema"] == DRAFT_7_URI


def test_summary_schema_has_required_total() -> None:
    schema = summary_schema()
    assert "total_vulnerabilities" in schema["required"]


# ---------------------------------------------------------------------------
# detailed_vulnerability_schema — structure
# ---------------------------------------------------------------------------


def test_detailed_vuln_schema_has_draft_7_uri() -> None:
    schema = detailed_vulnerability_schema()
    assert schema["$schema"] == DRAFT_7_URI


def test_detailed_vuln_schema_has_required_fields() -> None:
    schema = detailed_vulnerability_schema()
    required = set(schema["required"])
    expected = {
        "id",
        "cwe_id",
        "cwe_name",
        "severity",
        "source_file",
        "line",
        "description",
        "remediation",
    }
    assert expected <= required
    # Fields with defaults should not be required.
    assert "propagation_paths" not in required
    assert "verification_procedure" not in required


def test_detailed_vuln_schema_severity_is_enum() -> None:
    schema = detailed_vulnerability_schema()
    severity_def = _defs(schema)["Severity"]
    assert set(severity_def["enum"]) == {s.value for s in Severity}


def test_detailed_vuln_schema_cwe_id_is_pattern() -> None:
    schema = detailed_vulnerability_schema()
    assert schema["properties"]["cwe_id"]["pattern"] == r"^CWE-\d+$"


# ---------------------------------------------------------------------------
# final_report_schema — structure
# ---------------------------------------------------------------------------


def test_final_report_schema_has_draft_7_uri() -> None:
    schema = final_report_schema()
    assert schema["$schema"] == DRAFT_7_URI


def test_final_report_schema_has_project_name_and_summary_required() -> None:
    schema = final_report_schema()
    required = set(schema["required"])
    assert "project_name" in required
    assert "summary" in required


def test_final_report_schema_defines_detailed_vulnerability() -> None:
    schema = final_report_schema()
    assert "DetailedVulnerability" in _defs(schema)


def test_final_report_schema_defines_summary() -> None:
    schema = final_report_schema()
    defs = _defs(schema)
    assert "Summary" in defs
    assert "Severity" in defs


# ---------------------------------------------------------------------------
# Validation positive
# ---------------------------------------------------------------------------


def test_summary_schema_accepts_valid_payload() -> None:
    payload = json.dumps({"total_vulnerabilities": 0})
    assert validate_json_against(summary_schema(), payload) is True


def test_detailed_vuln_schema_accepts_minimal_payload() -> None:
    minimal = {
        "id": "x-1",
        "cwe_id": "CWE-89",
        "cwe_name": "SQL Injection",
        "severity": "high",
        "source_file": "src/db.py",
        "line": 12,
        "description": "User input concatenated directly into the SQL query.",
        "remediation": "Use parameterised queries.",
    }
    assert validate_json_against(detailed_vulnerability_schema(), json.dumps(minimal)) is True


def test_final_report_schema_accepts_minimal_payload() -> None:
    payload = json.dumps(
        {
            "project_name": "X",
            "summary": {"total_vulnerabilities": 0},
        }
    )
    assert validate_json_against(final_report_schema(), payload) is True


def test_final_report_schema_accepts_full_payload() -> None:
    payload = json.dumps(
        {
            "project_name": "MyApp",
            "summary": {
                "total_vulnerabilities": 1,
                "by_severity": {"high": 1},
                "by_cwe": {"CWE-89": 1},
            },
            "detailed_vulnerabilities": [DETAILED_DICT],
            "neutralized": [],
            "amplified": [DETAILED_DICT],
            "graph_visualization": "graph TD; A --> B;",
            "warnings": [],
        }
    )
    assert validate_json_against(final_report_schema(), payload) is True


# ---------------------------------------------------------------------------
# Validation négative
# ---------------------------------------------------------------------------


def test_final_report_schema_rejects_extra_property() -> None:
    payload = json.dumps(
        {
            "project_name": "X",
            "summary": {"total_vulnerabilities": 0},
            "additional_field": "the consumer added something",
        }
    )
    assert validate_json_against(final_report_schema(), payload) is False


def test_detailed_vuln_schema_rejects_invalid_cwe_id() -> None:
    bad = {**DETAILED_DICT, "cwe_id": "not-a-cwe"}
    assert validate_json_against(detailed_vulnerability_schema(), json.dumps(bad)) is False


def test_detailed_vuln_schema_rejects_invalid_severity() -> None:
    bad = {**DETAILED_DICT, "severity": "weird"}
    assert validate_json_against(detailed_vulnerability_schema(), json.dumps(bad)) is False


def test_summary_schema_rejects_negative_total() -> None:
    payload = json.dumps({"total_vulnerabilities": -1})
    assert validate_json_against(summary_schema(), payload) is False


# ---------------------------------------------------------------------------
# Cohérence avec les modèles Pydantic
# ---------------------------------------------------------------------------


def test_final_report_schema_consistent_with_pydantic_model() -> None:
    payload = json.dumps(
        {
            "project_name": "MyApp",
            "summary": {
                "total_vulnerabilities": 1,
                "by_severity": {"high": 1},
                "by_cwe": {"CWE-89": 1},
            },
            "detailed_vulnerabilities": [DETAILED_DICT],
            "neutralized": [DETAILED_DICT],
        }
    )
    assert validate_json_against(final_report_schema(), payload) is True
    instance = FinalReport.model_validate_json(payload)
    assert isinstance(instance, FinalReport)
    assert isinstance(instance.detailed_vulnerabilities[0], DetailedVulnerability)
    assert isinstance(instance.summary, Summary)


def test_detailed_vuln_schema_consistent_with_pydantic_model() -> None:
    payload = json.dumps(DETAILED_DICT)
    assert validate_json_against(detailed_vulnerability_schema(), payload) is True
    instance = DetailedVulnerability.model_validate_json(payload)
    assert instance.severity is Severity.HIGH
