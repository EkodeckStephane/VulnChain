"""Tests for vulnchain.agents.serializers (Story S4.6)."""

from __future__ import annotations

from vulnchain.agents import (
    DetailedVulnerability,
    FinalReport,
    Severity,
    Summary,
    to_json,
    to_markdown,
)
from vulnchain.agents.schemas import final_report_schema
from vulnchain.llm.validation import validate_json_against

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


def _detailed(
    *,
    vuln_id: str = "cwe-89-src-db.py-12",
    cwe: str = "CWE-89",
    severity: Severity = Severity.HIGH,
    paths: tuple[tuple[str, ...], ...] = (("src/db.py", "src/api.py"),),
    procedure: tuple[str, ...] = (),
) -> DetailedVulnerability:
    return DetailedVulnerability(
        id=vuln_id,
        cwe_id=cwe,
        cwe_name="SQL Injection",
        severity=severity,
        source_file="src/db.py",
        line=12,
        description="User input concatenated directly into the SQL query.",
        propagation_paths=paths,
        verification_procedure=procedure,
        remediation="Use parameterised queries.",
    )


def _summary(total: int, by_sev: dict | None = None, by_cwe: dict | None = None) -> Summary:
    return Summary(
        total_vulnerabilities=total,
        by_severity=by_sev or {},
        by_cwe=by_cwe or {},
    )


def _empty_report() -> FinalReport:
    return FinalReport(project_name="Empty", summary=_summary(0))


def _full_report() -> FinalReport:
    dv = _detailed(
        procedure=("Step 1: launch the server locally and observe.",),
    )
    return FinalReport(
        project_name="MyApp",
        summary=_summary(1, by_sev={"high": 1}, by_cwe={"CWE-89": 1}),
        detailed_vulnerabilities=[dv],
        neutralized=[dv],
        amplified=[dv],
        graph_visualization="graph TD; A --> B;",
    )


# ---------------------------------------------------------------------------
# to_json
# ---------------------------------------------------------------------------


def test_to_json_round_trip() -> None:
    original = _full_report()
    payload = to_json(original)
    restored = FinalReport.model_validate_json(payload)
    assert restored == original


def test_to_json_validates_against_schema_minimal() -> None:
    payload = to_json(_empty_report())
    assert validate_json_against(final_report_schema(), payload) is True


def test_to_json_validates_against_schema_full() -> None:
    payload = to_json(_full_report())
    assert validate_json_against(final_report_schema(), payload) is True


def test_to_json_indent_param_changes_output() -> None:
    report = _full_report()
    a = to_json(report, indent=2)
    b = to_json(report, indent=4)
    assert len(b) > len(a)


# ---------------------------------------------------------------------------
# to_markdown — structure
# ---------------------------------------------------------------------------


def test_markdown_has_project_title() -> None:
    md = to_markdown(_full_report())
    assert "# VulnChain — Final report: MyApp" in md


def test_markdown_has_required_sections() -> None:
    md = to_markdown(_full_report())
    for header in [
        "## Summary",
        "## Detailed vulnerabilities",
        "## Neutralized vulnerabilities",
        "## Amplified vulnerabilities",
        "## Dependency graph",
    ]:
        assert header in md, f"Missing section header: {header}"


def test_markdown_warnings_section_only_when_non_empty() -> None:
    md_empty = to_markdown(_full_report())
    assert "## Warnings" not in md_empty

    with_warnings = FinalReport(
        project_name="Empty",
        summary=_summary(0),
        warnings=["No source file found"],
    )
    md_warned = to_markdown(with_warnings)
    assert "## Warnings" in md_warned
    # Warnings appear before the summary section.
    assert md_warned.index("## Warnings") < md_warned.index("## Summary")


def test_markdown_ends_with_newline() -> None:
    assert to_markdown(_full_report()).endswith("\n")


# ---------------------------------------------------------------------------
# to_markdown — content
# ---------------------------------------------------------------------------


def test_markdown_summary_includes_total() -> None:
    md = to_markdown(_full_report())
    assert "**Total**: 1 vulnerabilities" in md


def test_markdown_severity_table_ordered_critical_to_low() -> None:
    sev = {"critical": 1, "high": 1, "medium": 1, "low": 1}
    cwe = {"CWE-89": 4}
    report = FinalReport(
        project_name="MyApp",
        summary=_summary(4, by_sev=sev, by_cwe=cwe),
        detailed_vulnerabilities=[
            _detailed(vuln_id=f"v-{s}", severity=Severity(s)) for s in sev
        ],
    )
    md = to_markdown(report)
    pos_critical = md.index("| critical |")
    pos_high = md.index("| high |")
    pos_medium = md.index("| medium |")
    pos_low = md.index("| low |")
    assert pos_critical < pos_high < pos_medium < pos_low


def test_markdown_cwe_table_ordered_lexicographically() -> None:
    cwe = {"CWE-89": 1, "CWE-22": 1, "CWE-79": 1}
    sev = {"high": 3}
    detailed = [
        _detailed(vuln_id=f"v-{c}", cwe=c) for c in ("CWE-22", "CWE-79", "CWE-89")
    ]
    report = FinalReport(
        project_name="MyApp",
        summary=_summary(3, by_sev=sev, by_cwe=cwe),
        detailed_vulnerabilities=detailed,
    )
    md = to_markdown(report)
    pos_22 = md.index("| CWE-22 |")
    pos_79 = md.index("| CWE-79 |")
    pos_89 = md.index("| CWE-89 |")
    assert pos_22 < pos_79 < pos_89


def test_markdown_detailed_vuln_includes_key_fields() -> None:
    md = to_markdown(_full_report())
    assert "cwe-89-src-db.py-12" in md
    assert "CWE-89" in md
    assert "src/db.py:12" in md
    assert "User input concatenated" in md
    assert "parameterised queries" in md


def test_markdown_renders_propagation_paths_with_arrow() -> None:
    md = to_markdown(_full_report())
    assert "src/db.py → src/api.py" in md


def test_markdown_renders_verification_procedure_numbered() -> None:
    md = to_markdown(_full_report())
    assert "**Verification procedure**" in md
    assert "1. Step 1: launch the server locally and observe." in md


def test_markdown_omits_verification_section_when_empty() -> None:
    dv = _detailed(procedure=())
    report = FinalReport(
        project_name="MyApp",
        summary=_summary(1, by_sev={"high": 1}, by_cwe={"CWE-89": 1}),
        detailed_vulnerabilities=[dv],
    )
    md = to_markdown(report)
    assert "**Verification procedure**" not in md


def test_markdown_includes_mermaid_block_when_graph_present() -> None:
    md = to_markdown(_full_report())
    assert "```mermaid" in md
    assert "graph TD; A --> B;" in md


# ---------------------------------------------------------------------------
# to_markdown — edge cases
# ---------------------------------------------------------------------------


def test_markdown_empty_project_mentions_no_vulnerabilities() -> None:
    md = to_markdown(_empty_report())
    assert "No vulnerabilities detected" in md


def test_markdown_empty_neutralized_amplified_show_fallback() -> None:
    report = FinalReport(
        project_name="MyApp",
        summary=_summary(1, by_sev={"high": 1}, by_cwe={"CWE-89": 1}),
        detailed_vulnerabilities=[_detailed()],
        # neutralized and amplified default to []
    )
    md = to_markdown(report)
    assert "_No neutralization detected._" in md
    assert "_No amplification detected._" in md


def test_markdown_missing_graph_shows_fallback() -> None:
    report = FinalReport(project_name="X", summary=_summary(0))
    md = to_markdown(report)
    assert "_Visualization not available._" in md


# ---------------------------------------------------------------------------
# Exposition
# ---------------------------------------------------------------------------


def test_serializers_exported_via_agents_package() -> None:
    from vulnchain import agents

    assert hasattr(agents, "to_markdown")
    assert hasattr(agents, "to_json")
    assert "to_markdown" in agents.__all__
    assert "to_json" in agents.__all__
