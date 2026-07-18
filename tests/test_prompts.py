"""Tests for vulnchain.prompts (Story S2.3)."""

from __future__ import annotations

import json
import re

import pytest
from pydantic import ValidationError

from vulnchain.agents.models import Vulnerability
from vulnchain.agents.schemas import local_report_schema
from vulnchain.llm.base import LLMRequest
from vulnchain.llm.validation import validate_json_against
from vulnchain.prompts import (
    ANALYZER_PROMPT_VERSION,
    PromptTemplate,
    build_analyzer_prompt,
    load_analyzer_prompt,
)

PRIORITY_CWES: list[str] = [
    "CWE-79",
    "CWE-89",
    "CWE-22",
    "CWE-78",
    "CWE-94",
    "CWE-117",
    "CWE-307",
    "CWE-352",
    "CWE-502",
    "CWE-732",
    "CWE-798",
    "CWE-918",
]


# ---------------------------------------------------------------------------
# Loading
# ---------------------------------------------------------------------------


def test_load_analyzer_prompt_returns_template() -> None:
    template = load_analyzer_prompt()
    assert isinstance(template, PromptTemplate)
    assert template.name == "analyzer_prompt"
    assert template.version == ANALYZER_PROMPT_VERSION
    assert template.content


def test_load_analyzer_prompt_is_cached() -> None:
    a = load_analyzer_prompt()
    b = load_analyzer_prompt()
    assert a is b


# ---------------------------------------------------------------------------
# Prompt content
# ---------------------------------------------------------------------------


def test_prompt_has_required_sections() -> None:
    content = load_analyzer_prompt().content
    for header in [
        "## ROLE",
        "## OBJECTIVE",
        "## PRIORITY CWEs",
        "## INSTRUCTIONS",
        "## OUTPUT FORMAT",
        "## EXAMPLES",
    ]:
        assert header in content, f"Missing section header: {header}"


def test_prompt_lists_priority_cwes() -> None:
    content = load_analyzer_prompt().content
    for cwe in PRIORITY_CWES:
        assert cwe in content, f"Priority CWE missing from prompt: {cwe}"


def test_prompt_mentions_role() -> None:
    content = load_analyzer_prompt().content.lower()
    assert "expert" in content
    assert "security" in content


def test_prompt_examples_are_valid_local_reports() -> None:
    """Every embedded JSON sample must validate against the LocalReport schema."""
    content = load_analyzer_prompt().content
    schema = local_report_schema()
    json_blocks = re.findall(r"```json\s*(\{.*?\})\s*```", content, flags=re.DOTALL)
    assert len(json_blocks) >= 3, "Expected at least 3 JSON examples"
    for block in json_blocks:
        # Sanity: each block parses as JSON.
        decoded = json.loads(block)
        assert "file_path" in decoded
        # And conforms to the schema.
        assert validate_json_against(schema, block), (
            f"JSON example does not validate against LocalReport schema:\n{block}"
        )


# ---------------------------------------------------------------------------
# build_analyzer_prompt — request shape
# ---------------------------------------------------------------------------


def test_build_analyzer_prompt_returns_llm_request() -> None:
    request = build_analyzer_prompt("src/auth.py", "def login(): pass\n")
    assert isinstance(request, LLMRequest)


def test_build_analyzer_prompt_temperature_zero() -> None:
    request = build_analyzer_prompt("x.py", "x = 1\n")
    assert request.temperature == 0.0


def test_build_analyzer_prompt_includes_file_path_and_code() -> None:
    request = build_analyzer_prompt("src/auth.py", "MARKER_42 = 1\n")
    assert "src/auth.py" in request.user
    assert "MARKER_42" in request.user


def test_build_analyzer_prompt_uses_local_report_schema() -> None:
    request = build_analyzer_prompt("x.py", "x = 1\n")
    assert request.schema == local_report_schema()


def test_build_analyzer_prompt_system_is_non_empty_and_role() -> None:
    request = build_analyzer_prompt("x.py", "x = 1\n")
    assert request.system
    assert "expert" in request.system.lower()


# ---------------------------------------------------------------------------
# Regression on the model (S2.1 alignment fix)
# ---------------------------------------------------------------------------


def test_description_min_length_is_20() -> None:
    base = {
        "line": 1,
        "cwe_id": "CWE-79",
        "cwe_name": "XSS",
        "severity": "high",
        "code_snippet": "x",
        "confidence": 0.5,
    }
    # 19 characters → rejected.
    with pytest.raises(ValidationError):
        Vulnerability(**base, description="x" * 19)  # type: ignore[arg-type]
    # 20 characters → accepted.
    v = Vulnerability(**base, description="x" * 20)  # type: ignore[arg-type]
    assert len(v.description) == 20


def test_field_is_named_code_snippet() -> None:
    fields = set(Vulnerability.model_fields.keys())
    assert "code_snippet" in fields
    assert "snippet" not in fields
