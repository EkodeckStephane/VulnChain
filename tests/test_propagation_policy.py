"""Tests for the CWE-family propagability filter (Story S18.1)."""

from __future__ import annotations

import pytest

from vulnchain.agents.propagation_policy import PROPAGABLE_CWES, is_propagable


@pytest.mark.parametrize(
    "cwe",
    ["CWE-78", "CWE-89", "CWE-918", "CWE-502", "CWE-22", "CWE-79", "CWE-94"],
)
def test_sink_cwes_are_propagable(cwe: str) -> None:
    assert is_propagable(cwe)


@pytest.mark.parametrize(
    "cwe",
    # Module properties / missing controls — never propagate by import.
    ["CWE-798", "CWE-338", "CWE-306", "CWE-307", "CWE-614", "CWE-942",
     "CWE-532", "CWE-200", "CWE-287", "CWE-352", "CWE-693", "CWE-521"],
)
def test_local_property_cwes_are_not_propagable(cwe: str) -> None:
    assert not is_propagable(cwe)


def test_is_propagable_tolerant_to_none_and_case() -> None:
    assert not is_propagable(None)
    assert not is_propagable("")
    assert is_propagable("  cwe-78 ")  # whitespace + lower-case


def test_propagable_set_is_uppercase_canonical() -> None:
    assert all(c == c.upper() and c.startswith("CWE-") for c in PROPAGABLE_CWES)


# ---------------------------------------------------------------------------
# S19.6 — extension of PROPAGABLE_CWES (data-flow sinks for authz / authn / sig)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "cwe",
    [
        # Authentication bypass via spoofable client data
        "CWE-290",
        "CWE-302",
        # Authorization bypass on user-controlled identifiers
        "CWE-285",
        "CWE-639",
        "CWE-862",
        "CWE-863",
        # Improper signature verification (e.g. JWT verify=False)
        "CWE-347",
    ],
)
def test_S19_6_data_flow_sinks_are_propagable(cwe: str) -> None:
    """S19.6 — the 7 new CWE families must now propagate."""
    assert is_propagable(cwe), f"S19.6: {cwe} should be propagable"


@pytest.mark.parametrize(
    "cwe",
    # The S19.6 audit consciously kept these as **local module properties**.
    # Adding any of them here in the future would re-flood transitive
    # importers (the whole point of S18 + S19.6).
    [
        # Secrets at rest
        "CWE-256",
        "CWE-312",
        # Weak / broken crypto config
        "CWE-326",
        "CWE-327",
        "CWE-330",
        # Debug / verbose errors
        "CWE-489",
        "CWE-209",
        # Sensitive info in logs / insufficient logging
        "CWE-532",
        "CWE-778",
        # CSRF (property of the route)
        "CWE-352",
        # Permissive CORS (usually static config)
        "CWE-942",
    ],
)
def test_S19_6_local_properties_stay_non_propagable(cwe: str) -> None:
    """S19.6 — the audit explicitly excluded these; ensure they stay excluded."""
    assert not is_propagable(cwe), (
        f"S19.6: {cwe} must remain a LOCAL module property — adding it would "
        f"reintroduce the S18 over-propagation noise"
    )


def test_S19_6_propagable_set_size_frozen() -> None:
    """S19.6 — freeze the set size so any future change must go through a story.

    Pre-S19.6: 28 entries (S18.1 baseline). After S19.6: 28 + 7 = 35. This test
    deliberately pins the cardinality to prevent silent drive-by additions.
    """
    assert len(PROPAGABLE_CWES) == 35, (
        f"PROPAGABLE_CWES has size {len(PROPAGABLE_CWES)}; expected 35 after S19.6. "
        "Any change must come with a story and a documented rationale."
    )
