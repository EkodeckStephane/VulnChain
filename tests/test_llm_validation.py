"""Tests for vulnchain.llm.validation (Story S2.2)."""

from __future__ import annotations

import json

import pytest

from vulnchain.agents.schemas import local_report_schema
from vulnchain.llm.base import LLMSchemaInvalid
from vulnchain.llm.validation import explain_validation, validate_json_against

SIMPLE_SCHEMA = {
    "$schema": "http://json-schema.org/draft-07/schema#",
    "type": "object",
    "properties": {
        "name": {"type": "string"},
        "age": {"type": "integer", "minimum": 0},
    },
    "required": ["name", "age"],
    "additionalProperties": False,
}


def test_validate_accepts_conforming_payload() -> None:
    payload = json.dumps({"name": "Alice", "age": 30})
    assert validate_json_against(SIMPLE_SCHEMA, payload) is True


def test_validate_rejects_missing_required() -> None:
    payload = json.dumps({"name": "Alice"})
    assert validate_json_against(SIMPLE_SCHEMA, payload) is False


def test_validate_rejects_wrong_type() -> None:
    payload = json.dumps({"name": "Alice", "age": "thirty"})
    assert validate_json_against(SIMPLE_SCHEMA, payload) is False


def test_validate_raises_on_non_json_payload() -> None:
    with pytest.raises(LLMSchemaInvalid):
        validate_json_against(SIMPLE_SCHEMA, "not json at all")


def test_validate_against_local_report_schema() -> None:
    schema = local_report_schema()
    valid = json.dumps(
        {
            "file_path": "src/auth.py",
            "vulnerabilities": [],
            "status": "success",
            "error": None,
        }
    )
    assert validate_json_against(schema, valid) is True

    invalid_status = json.dumps(
        {
            "file_path": "src/auth.py",
            "vulnerabilities": [],
            "status": "unknown",
            "error": None,
        }
    )
    assert validate_json_against(schema, invalid_status) is False


def test_explain_validation_lists_errors() -> None:
    payload = json.dumps({"age": -1})
    msgs = explain_validation(SIMPLE_SCHEMA, payload)
    assert msgs  # at least one error
    assert any("age" in m for m in msgs) or any("name" in m for m in msgs)


def test_explain_validation_empty_on_valid_payload() -> None:
    payload = json.dumps({"name": "Alice", "age": 30})
    assert explain_validation(SIMPLE_SCHEMA, payload) == []
