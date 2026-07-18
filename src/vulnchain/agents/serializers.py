"""FinalReport serializers (spec §6.5 line 14, ϕ ∈ {md, json}).

Pure functions, no LLM, no I/O — they take a typed
:class:`vulnchain.agents.FinalReport` and produce a string in either
Markdown (human consumption) or JSON (machine consumption).

Markdown layout (S14.11 — English labels):

1. Title — ``# VulnChain — Final report: {project_name}``
2. ``## Warnings`` — only when ``warnings`` is non-empty.
3. ``## Summary`` — total + severity table + CWE table.
4. ``## Detailed vulnerabilities`` — one ``###`` block per vuln.
5. ``## Neutralized vulnerabilities`` — bullet list of ``id`` references.
6. ``## Amplified vulnerabilities`` — bullet list of ``id`` references.
7. ``## Dependency graph`` — Mermaid fence or fallback message.

JSON: thin wrapper around ``model_dump_json`` for symmetry with the
Markdown entry point and to give callers a stable indirection.
"""

from __future__ import annotations

from .models import DetailedVulnerability, FinalReport, Severity, Summary

_SEVERITY_ORDER: tuple[str, ...] = (
    Severity.CRITICAL.value,
    Severity.HIGH.value,
    Severity.MEDIUM.value,
    Severity.LOW.value,
)


def to_json(report: FinalReport, *, indent: int = 2) -> str:
    """Serialise a :class:`FinalReport` to a JSON string.

    The output validates against :func:`vulnchain.agents.schemas.final_report_schema`
    by construction (Pydantic v2 + ``extra="forbid"``).
    """
    return report.model_dump_json(indent=indent)


def to_markdown(report: FinalReport) -> str:
    """Serialise a :class:`FinalReport` to a human-readable Markdown string.

    The result is deterministic: severities are listed in the canonical
    ``critical → low`` order and CWE counters are sorted lexicographically.
    """
    parts: list[str] = [f"# VulnChain — Final report: {report.project_name}"]

    if report.warnings:
        parts.append(_render_warnings_section(report.warnings))

    parts.append(_render_summary_section(report.summary))
    parts.append(_render_detailed_section(report.detailed_vulnerabilities))
    parts.append(_render_projection_section(
        title="Neutralized vulnerabilities",
        entries=report.neutralized,
        empty_message="_No neutralization detected._",
    ))
    parts.append(_render_projection_section(
        title="Amplified vulnerabilities",
        entries=report.amplified,
        empty_message="_No amplification detected._",
    ))
    parts.append(_render_graph_section(report.graph_visualization))

    return "\n\n".join(parts) + "\n"


# ---------------------------------------------------------------------------
# Section renderers
# ---------------------------------------------------------------------------


def _render_warnings_section(warnings: list[str]) -> str:
    lines = ["## Warnings", ""]
    lines.extend(f"- {w}" for w in warnings)
    return "\n".join(lines)


def _render_summary_section(summary: Summary) -> str:
    lines = [
        "## Summary",
        "",
        f"**Total**: {summary.total_vulnerabilities} vulnerabilities",
    ]
    if summary.total_vulnerabilities == 0:
        lines.append("")
        lines.append("_No vulnerabilities detected._")
        return "\n".join(lines)

    lines.append("")
    lines.append(_render_severity_table(summary.by_severity))
    lines.append("")
    lines.append(_render_cwe_table(summary.by_cwe))
    return "\n".join(lines)


def _render_severity_table(by_severity: dict[str, int]) -> str:
    lines = ["### By severity", "", "| Severity | Count |", "| --- | --- |"]
    for severity in _SEVERITY_ORDER:
        count = by_severity.get(severity)
        if count:
            lines.append(f"| {severity} | {count} |")
    return "\n".join(lines)


def _render_cwe_table(by_cwe: dict[str, int]) -> str:
    lines = ["### By CWE", "", "| CWE | Count |", "| --- | --- |"]
    for cwe in sorted(by_cwe):
        lines.append(f"| {cwe} | {by_cwe[cwe]} |")
    return "\n".join(lines)


def _render_detailed_section(vulns: list[DetailedVulnerability]) -> str:
    if not vulns:
        return "## Detailed vulnerabilities\n\n_No detailed vulnerability._"
    blocks = ["## Detailed vulnerabilities"]
    for dv in vulns:
        blocks.append(_render_detailed_vuln(dv))
    return "\n\n".join(blocks)


def _render_detailed_vuln(dv: DetailedVulnerability) -> str:
    lines = [
        f"### {dv.id} — {dv.cwe_id} ({dv.severity.value.upper()})",
        "",
        f"- **Source file**: {dv.source_file}:{dv.line}",
        f"- **CWE**: {dv.cwe_id} ({dv.cwe_name})",
        f"- **Severity**: {dv.severity.value}",
        "",
        "**Description**",
        "",
        f"> {dv.description}",
    ]
    if dv.propagation_paths:
        lines.append("")
        lines.append("**Propagation paths**")
        lines.append("")
        for path in dv.propagation_paths:
            lines.append(f"- {' → '.join(path)}")
    if dv.verification_procedure:
        lines.append("")
        lines.append("**Verification procedure**")
        lines.append("")
        for index, step in enumerate(dv.verification_procedure, start=1):
            lines.append(f"{index}. {step}")
    lines.append("")
    lines.append("**Remediation**")
    lines.append("")
    lines.append(dv.remediation)
    return "\n".join(lines)


def _render_projection_section(
    *,
    title: str,
    entries: list[DetailedVulnerability],
    empty_message: str,
) -> str:
    if not entries:
        return f"## {title}\n\n{empty_message}"
    lines = [f"## {title}", ""]
    lines.extend(f"- {dv.id}" for dv in entries)
    return "\n".join(lines)


def _render_graph_section(graph_visualization: str) -> str:
    if not graph_visualization.strip():
        return "## Dependency graph\n\n_Visualization not available._"
    return (
        "## Dependency graph\n\n"
        "```mermaid\n"
        f"{graph_visualization}\n"
        "```"
    )


__all__ = ["to_json", "to_markdown"]
