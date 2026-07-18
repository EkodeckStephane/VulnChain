"""Tests for the Verification prompt and request builder (Story S4.5)."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from vulnchain.agents import (
    Severity,
    VerificationProcedure,
    Vulnerability,
)
from vulnchain.agents.schemas import verification_procedure_schema
from vulnchain.llm.base import LLMRequest
from vulnchain.prompts import (
    VERIFICATION_PROMPT_VERSION,
    PromptTemplate,
    build_verification_prompt,
    load_verification_prompt,
)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


def _vuln() -> Vulnerability:
    return Vulnerability(
        line=12,
        cwe_id="CWE-89",
        cwe_name="SQL Injection",
        severity=Severity.HIGH,
        description="User input concatenated directly into the SQL query.",
        code_snippet='cursor.execute(f"SELECT * FROM users WHERE id={uid}")',
        confidence=0.95,
    )


# ---------------------------------------------------------------------------
# VerificationProcedure model
# ---------------------------------------------------------------------------


def test_verification_procedure_constructed() -> None:
    proc = VerificationProcedure(
        steps=("Step 1: launch the server locally and observe a response.",)
    )
    assert len(proc.steps) == 1


def test_verification_procedure_rejects_empty() -> None:
    with pytest.raises(ValidationError):
        VerificationProcedure(steps=())


def test_verification_procedure_rejects_too_many() -> None:
    with pytest.raises(ValidationError):
        VerificationProcedure(
            steps=tuple(f"Step {i}: do meaningful action here." for i in range(11))
        )


def test_verification_procedure_rejects_short_step() -> None:
    with pytest.raises(ValidationError):
        VerificationProcedure(steps=("short",))


def test_verification_procedure_rejects_whitespace_only_step() -> None:
    """Padding with spaces must not bypass the 10-char constraint."""
    with pytest.raises(ValidationError):
        VerificationProcedure(steps=("          ",))


def test_verification_procedure_is_frozen() -> None:
    proc = VerificationProcedure(
        steps=("Step 1: launch the server locally and observe a response.",)
    )
    with pytest.raises(ValidationError):
        proc.steps = ()  # type: ignore[misc]


# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------


def test_verification_procedure_schema_has_draft_7_uri() -> None:
    schema = verification_procedure_schema()
    assert schema["$schema"] == "http://json-schema.org/draft-07/schema#"


def test_verification_procedure_schema_has_required_steps() -> None:
    schema = verification_procedure_schema()
    assert "steps" in schema["required"]


# ---------------------------------------------------------------------------
# Prompt loading
# ---------------------------------------------------------------------------


def test_load_verification_prompt_returns_template() -> None:
    template = load_verification_prompt()
    assert isinstance(template, PromptTemplate)
    assert template.name == "verification_prompt"
    assert template.version == VERIFICATION_PROMPT_VERSION
    assert template.content


def test_load_verification_prompt_is_cached() -> None:
    a = load_verification_prompt()
    b = load_verification_prompt()
    assert a is b


# ---------------------------------------------------------------------------
# Prompt content
# ---------------------------------------------------------------------------


def test_prompt_has_required_sections() -> None:
    content = load_verification_prompt().content
    for header in [
        "## ROLE",
        "## INPUT",
        "## OBJECTIVE",
        "## CAUTION RULES",
        "## OUTPUT FORMAT",
        "## EXAMPLES",
    ]:
        assert header in content, f"Missing section header: {header}"


def test_prompt_mentions_role_and_security() -> None:
    content = load_verification_prompt().content.lower()
    assert "expert" in content
    assert "security" in content


def test_prompt_mentions_no_destructive_action() -> None:
    """Spec §6.5: the verification procedure must never destroy state."""
    content = load_verification_prompt().content
    assert "destructive" in content.lower() or "DROP TABLE" in content


# ---------------------------------------------------------------------------
# build_verification_prompt
# ---------------------------------------------------------------------------


def test_build_request_returns_llm_request() -> None:
    request = build_verification_prompt(
        vulnerability=_vuln(),
        source_file="src/db.py",
        propagation_paths=(("src/db.py", "src/api.py"),),
    )
    assert isinstance(request, LLMRequest)


def test_build_request_temperature_zero() -> None:
    request = build_verification_prompt(
        vulnerability=_vuln(),
        source_file="src/db.py",
        propagation_paths=(),
    )
    assert request.temperature == 0.0


def test_build_request_uses_verification_procedure_schema() -> None:
    request = build_verification_prompt(
        vulnerability=_vuln(),
        source_file="src/db.py",
        propagation_paths=(),
    )
    assert request.schema == verification_procedure_schema()


def test_build_request_includes_cwe_severity_file_line() -> None:
    request = build_verification_prompt(
        vulnerability=_vuln(),
        source_file="src/db.py",
        propagation_paths=(),
    )
    assert "CWE-89" in request.user
    assert "high" in request.user
    assert "src/db.py:12" in request.user


def test_build_request_includes_code_snippet() -> None:
    request = build_verification_prompt(
        vulnerability=_vuln(),
        source_file="src/db.py",
        propagation_paths=(),
    )
    assert "SELECT * FROM users" in request.user


def test_build_request_includes_propagation_paths() -> None:
    request = build_verification_prompt(
        vulnerability=_vuln(),
        source_file="src/db.py",
        propagation_paths=(
            ("src/db.py", "src/api.py"),
            ("src/db.py", "src/cli.py"),
        ),
    )
    assert "src/db.py → src/api.py" in request.user
    assert "src/db.py → src/cli.py" in request.user


def test_build_request_handles_empty_propagation_paths() -> None:
    request = build_verification_prompt(
        vulnerability=_vuln(),
        source_file="src/db.py",
        propagation_paths=(),
    )
    assert "no propagation path" in request.user
