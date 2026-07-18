"""Tests for the Linkage / LinkageKind model and PropagatedReport.linkages
cross-field invariants (Story S19.1 — propagateur augmenté)."""

from __future__ import annotations

import pytest
from pydantic import ValidationError

from vulnchain.agents import (
    InheritedVuln,
    Linkage,
    LinkageKind,
    PropagatedReport,
    PropagationStatus,
    ReportStatus,
    Severity,
    Vulnerability,
)
from vulnchain.agents.schemas import linkage_schema, propagated_report_schema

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
) -> InheritedVuln:
    return InheritedVuln(
        original=_vuln(),
        source_file=source_file,
        status=status,
        justification="The dangerous sink is now reachable via an HTTP route.",
        propagation_path=(source_file, "src/api.py"),
        confidence=0.85,
    )


def _link(
    *,
    local_index: int = 0,
    inherited_index: int = 0,
    kind: LinkageKind = LinkageKind.CHAIN_AMPLIFIED,
    justification: str = "Local sink fed by tainted source inherited from db.py.",
    confidence: float = 0.8,
) -> Linkage:
    return Linkage(
        local_index=local_index,
        inherited_index=inherited_index,
        kind=kind,
        justification=justification,
        confidence=confidence,
    )


def _report(
    *,
    n_local: int = 1,
    n_inherited: int = 1,
    linkages: list[Linkage] | None = None,
) -> PropagatedReport:
    return PropagatedReport(
        file_path="src/api.py",
        vulnerabilities_local=[_vuln(line=10 + i) for i in range(n_local)],
        vulnerabilities_inherited=[_inherited() for _ in range(n_inherited)],
        linkages=linkages or [],
    )


# ---------------------------------------------------------------------------
# LinkageKind
# ---------------------------------------------------------------------------


def test_linkage_kind_has_three_values() -> None:
    assert {k.value for k in LinkageKind} == {
        "reveals",
        "chain_amplified",
        "local_neutralizes",
    }
    assert len(LinkageKind) == 3


def test_linkage_kind_str_values() -> None:
    assert LinkageKind.REVEALS.value == "reveals"
    assert LinkageKind.CHAIN_AMPLIFIED.value == "chain_amplified"
    assert LinkageKind.LOCAL_NEUTRALIZES.value == "local_neutralizes"


# ---------------------------------------------------------------------------
# Linkage — happy path & invariants
# ---------------------------------------------------------------------------


def test_linkage_constructed() -> None:
    link = _link()
    assert link.local_index == 0
    assert link.inherited_index == 0
    assert link.kind is LinkageKind.CHAIN_AMPLIFIED
    assert link.confidence == 0.8


def test_linkage_is_frozen() -> None:
    link = _link()
    with pytest.raises(ValidationError):
        link.confidence = 0.1  # type: ignore[misc]


def test_linkage_rejects_extra_fields() -> None:
    with pytest.raises(ValidationError):
        Linkage(
            local_index=0,
            inherited_index=0,
            kind=LinkageKind.REVEALS,
            justification="Sufficiently long justification.",
            confidence=0.5,
            unknown_field="surprise",  # type: ignore[call-arg]
        )


def test_linkage_requires_justification_min_length() -> None:
    with pytest.raises(ValidationError):
        Linkage(
            local_index=0,
            inherited_index=0,
            kind=LinkageKind.REVEALS,
            justification="too short",
            confidence=0.5,
        )


def test_linkage_indices_must_be_non_negative() -> None:
    with pytest.raises(ValidationError):
        _link(local_index=-1)
    with pytest.raises(ValidationError):
        _link(inherited_index=-1)


def test_linkage_confidence_clamped_to_unit_interval() -> None:
    with pytest.raises(ValidationError):
        _link(confidence=1.5)
    with pytest.raises(ValidationError):
        _link(confidence=-0.1)


# ---------------------------------------------------------------------------
# PropagatedReport.linkages — cross-field invariants
# ---------------------------------------------------------------------------


def test_propagated_report_accepts_valid_linkage() -> None:
    report = _report(n_local=2, n_inherited=2, linkages=[_link()])
    assert len(report.linkages) == 1
    assert report.linkages[0].kind is LinkageKind.CHAIN_AMPLIFIED


def test_propagated_report_rejects_out_of_range_local_index() -> None:
    with pytest.raises(ValidationError, match="local_index"):
        _report(n_local=1, n_inherited=1, linkages=[_link(local_index=5)])


def test_propagated_report_rejects_out_of_range_inherited_index() -> None:
    with pytest.raises(ValidationError, match="inherited_index"):
        _report(n_local=1, n_inherited=1, linkages=[_link(inherited_index=5)])


def test_propagated_report_rejects_linkage_when_lists_empty() -> None:
    """Any non-zero local_index is invalid when vulnerabilities_local is empty."""
    with pytest.raises(ValidationError, match="local_index"):
        PropagatedReport(
            file_path="src/api.py",
            vulnerabilities_local=[],
            vulnerabilities_inherited=[_inherited()],
            linkages=[_link()],
        )


def test_propagated_report_rejects_duplicate_linkage() -> None:
    link_a = _link(kind=LinkageKind.REVEALS)
    link_b = _link(kind=LinkageKind.REVEALS)
    with pytest.raises(ValidationError, match="duplicate linkage"):
        _report(n_local=1, n_inherited=1, linkages=[link_a, link_b])


def test_propagated_report_allows_multi_kind_same_pair() -> None:
    """Same (local, inherited) pair may carry several *distinct* kinds."""
    link_a = _link(kind=LinkageKind.REVEALS)
    link_b = _link(kind=LinkageKind.CHAIN_AMPLIFIED)
    report = _report(n_local=1, n_inherited=1, linkages=[link_a, link_b])
    assert {link.kind for link in report.linkages} == {
        LinkageKind.REVEALS,
        LinkageKind.CHAIN_AMPLIFIED,
    }


def test_propagated_report_empty_linkages_is_backwards_compatible() -> None:
    """A payload from before S19.1 (without ``linkages``) must remain valid."""
    payload = {
        "file_path": "src/api.py",
        "vulnerabilities_local": [_vuln().model_dump()],
        "vulnerabilities_inherited": [_inherited().model_dump()],
        # no "linkages" key — default must apply
    }
    report = PropagatedReport.model_validate(payload)
    assert report.linkages == []


def test_propagated_report_error_status_forbids_linkages() -> None:
    """status=error must have empty linkages alongside empty vuln lists."""
    with pytest.raises(ValidationError):
        PropagatedReport(
            file_path="src/api.py",
            status=ReportStatus.ERROR,
            error="LLM call failed",
            linkages=[_link()],  # any linkage incoherent with error status
        )


def test_propagated_report_preserves_linkages_through_round_trip() -> None:
    """JSON round-trip preserves the linkages list verbatim."""
    original = _report(
        n_local=2,
        n_inherited=2,
        linkages=[
            _link(local_index=0, inherited_index=1, kind=LinkageKind.REVEALS),
            _link(
                local_index=1,
                inherited_index=0,
                kind=LinkageKind.LOCAL_NEUTRALIZES,
            ),
        ],
    )
    payload = original.model_dump_json()
    restored = PropagatedReport.model_validate_json(payload)
    assert restored.linkages == original.linkages


# ---------------------------------------------------------------------------
# JSON Schema exposure
# ---------------------------------------------------------------------------


def test_propagated_report_schema_exposes_linkages_property() -> None:
    schema = propagated_report_schema()
    assert "linkages" in schema["properties"]
    items = schema["properties"]["linkages"]["items"]
    assert items["$ref"].endswith("/Linkage")


def test_propagated_report_schema_defines_linkage_and_kind() -> None:
    schema = propagated_report_schema()
    defs = schema.get("$defs", {})
    assert "Linkage" in defs
    assert "LinkageKind" in defs
    kind = defs["LinkageKind"]
    assert set(kind["enum"]) == {"reveals", "chain_amplified", "local_neutralizes"}


def test_linkage_schema_helper_is_draft_7() -> None:
    schema = linkage_schema()
    assert schema["$schema"] == "http://json-schema.org/draft-07/schema#"
    assert schema["title"] == "Linkage"
    # 5 fields: local_index, inherited_index, kind, justification, confidence
    assert set(schema["properties"].keys()) == {
        "local_index",
        "inherited_index",
        "kind",
        "justification",
        "confidence",
    }
