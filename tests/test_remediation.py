"""Tests for the per-CWE remediation table (Story S4.5)."""

from __future__ import annotations

import pytest

from vulnchain.agents import CWE_REMEDIATION, lookup_remediation

PRIORITY_CWES = [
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


def test_lookup_known_cwe_returns_specific() -> None:
    advice = lookup_remediation("CWE-89")
    lower = advice.lower()
    assert "parameterised" in lower or "orm" in lower


def test_lookup_unknown_cwe_returns_fallback() -> None:
    advice = lookup_remediation("CWE-9999")
    assert "CWE-9999" in advice
    assert "refer" in advice.lower()


def test_lookup_invalid_cwe_format_raises() -> None:
    with pytest.raises(ValueError):
        lookup_remediation("not-a-cwe")


def test_all_priority_cwes_have_specific_remediation() -> None:
    """Every Analyser-priority CWE must carry a calibrated remediation."""
    for cwe in PRIORITY_CWES:
        assert cwe in CWE_REMEDIATION, f"Missing CWE in remediation table: {cwe}"


def test_remediation_messages_are_non_empty() -> None:
    for cwe, advice in CWE_REMEDIATION.items():
        assert len(advice) >= 20, f"Remediation for {cwe} too short: {advice!r}"


def test_remediation_exports_via_agents_package() -> None:
    from vulnchain import agents

    assert hasattr(agents, "CWE_REMEDIATION")
    assert hasattr(agents, "lookup_remediation")
    assert "CWE_REMEDIATION" in agents.__all__
    assert "lookup_remediation" in agents.__all__
