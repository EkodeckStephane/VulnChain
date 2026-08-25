"""Command-line entry point for VulnChain.

Subcommands:

    vulnchain parse <path>        Run the Parser agent (Phases 1-3) on a directory.
    vulnchain import-security-flow Normalize an external SARIF path artifact.
    vulnchain analyze <file>      Run the Analyser agent on a single source file.
    vulnchain propagate <file>    Run the Propagator agent on a single non-leaf file.
    vulnchain report              Consolidate per-file reports into a FinalReport.
    vulnchain scan <path>         Run the full pipeline (Phases 1-5) in one shot.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import click
from pydantic import ValidationError

from .agents import (
    AnalyzerAgent,
    LocalReport,
    PropagatedReport,
    PropagatorAgent,
    ReporterAgent,
    ReportStatus,
    ScanOrchestrator,
    to_json,
    to_markdown,
)
from .llm.cache import DiskCache
from .llm.config import build_default_clients, load_llm_config
from .llm.cost import TokenCounter
from .parser import Language, run_parser
from .parser.models import ProjectGraph
from .security_flow import (
    CodeQLExecutionError,
    CodeQLLanguage,
    CodeQLRunner,
    SarifSecurityFlowProvider,
    SecurityFlowGraph,
)


@click.group()
@click.version_option(package_name="vulnchain")
def main() -> None:
    """VulnChain — multi-agent vulnerability detection."""


@main.command("parse")
@click.argument(
    "path",
    type=click.Path(exists=True, file_okay=False, dir_okay=True, path_type=Path),
)
@click.option(
    "--language",
    "-l",
    "languages",
    multiple=True,
    type=click.Choice([lang.value for lang in Language], case_sensitive=False),
    default=(Language.PYTHON.value, Language.JAVASCRIPT.value),
    help="Languages to parse. Repeat for multiple. Default: python and javascript.",
)
@click.option(
    "--exclude-tests/--include-tests",
    default=False,
    help="Skip files in tests/ and matching test_*.py / *.test.js conventions.",
)
@click.option(
    "--output",
    "-o",
    type=click.Path(dir_okay=False, writable=True, path_type=Path),
    default=None,
    help="Write JSON to this file instead of stdout.",
)
@click.option(
    "--summary/--no-summary",
    default=False,
    help="Print a one-line human-readable summary instead of full JSON.",
)
def parse_command(
    path: Path,
    languages: tuple[str, ...],
    exclude_tests: bool,
    output: Path | None,
    summary: bool,
) -> None:
    """Parse PATH and dump the project graph.

    The output is the full ProjectGraph (V, E, T, cycles, unresolved
    imports), serialised as JSON. Pipe it to ``jq`` for inspection or save
    it with ``-o`` for downstream agents.
    """
    selected = tuple(Language(s.lower()) for s in languages)

    graph = run_parser(path, languages=selected, exclude_tests=exclude_tests)

    if summary:
        click.echo(_format_summary(graph, path))
        return

    payload = graph.model_dump(mode="json")
    rendered = json.dumps(payload, indent=2, sort_keys=True, default=str)
    if output is None:
        click.echo(rendered)
    else:
        output.write_text(rendered, encoding="utf-8")
        click.echo(f"Wrote {output} ({len(rendered)} bytes)", err=True)


def _format_summary(graph, path: Path) -> str:  # type: ignore[no-untyped-def]
    """Compact one-line summary for CI logs and quick sanity checks."""
    n_files = len(graph.files)
    n_nodes = len(graph.nodes)
    n_edges = len(graph.edges)
    n_cycles = len(graph.cycles)
    n_unresolved = len(graph.unresolved)
    return (
        f"{path}: {n_files} files, "
        f"{n_nodes} graph nodes, "
        f"{n_edges} edges, "
        f"{n_cycles} cycles, "
        f"{n_unresolved} unresolved imports"
    )


@main.command("import-security-flow")
@click.argument(
    "sarif",
    type=click.Path(
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        path_type=Path,
    ),
)
@click.option(
    "--project-root",
    type=click.Path(exists=True, file_okay=False, dir_okay=True, path_type=Path),
    required=True,
    help="Project root used to convert absolute SARIF paths to portable relative paths.",
)
@click.option(
    "--provider",
    default="codeql",
    show_default=True,
    help="Program-analysis provider recorded on every normalized edge.",
)
@click.option(
    "--output",
    "-o",
    type=click.Path(dir_okay=False, writable=True, path_type=Path),
    default=None,
    help="Write normalized JSON to this file instead of stdout.",
)
@click.option(
    "--summary/--no-summary",
    default=False,
    help="Print auditable artifact counters instead of normalized JSON.",
)
def import_security_flow_command(
    sarif: Path,
    project_root: Path,
    provider: str,
    output: Path | None,
    summary: bool,
) -> None:
    """Normalize SARIF code-flow paths without changing the dependency DAG."""

    try:
        graph = SarifSecurityFlowProvider(sarif, provider=provider).build(project_root)
    except ValueError as exc:
        raise click.ClickException(str(exc)) from exc

    if summary:
        click.echo(
            f"{sarif}: {graph.results_seen} results, "
            f"{graph.code_flows_seen} code flows, {len(graph.edges)} typed edges, "
            f"{len(graph.inter_file_edges)} inter-file edges, "
            f"{graph.skipped_locations} skipped locations"
        )
        return

    rendered = graph.model_dump_json(indent=2)
    if output is None:
        click.echo(rendered)
    else:
        output.write_text(rendered, encoding="utf-8")
        click.echo(f"Wrote {output} ({len(rendered)} bytes)", err=True)


@main.command("codeql-security-flow")
@click.argument(
    "project_root",
    type=click.Path(exists=True, file_okay=False, dir_okay=True, path_type=Path),
)
@click.option(
    "--artifact-dir",
    required=True,
    type=click.Path(file_okay=False, dir_okay=True, writable=True, path_type=Path),
    help="Directory for the database, SARIF, normalized graph, logs and manifest.",
)
@click.option(
    "--language",
    required=True,
    type=click.Choice([language.value for language in CodeQLLanguage]),
)
@click.option(
    "--query",
    "query_specifiers",
    multiple=True,
    required=True,
    help="Explicit CodeQL query suite, pack or local path. Repeat as needed.",
)
@click.option(
    "--expected-version",
    required=True,
    help="Exact CodeQL CLI version required by the campaign.",
)
@click.option("--codeql", "executable", default="codeql", show_default=True)
@click.option("--threads", type=click.IntRange(min=0), default=0, show_default=True)
@click.option("--ram-mb", type=click.IntRange(min=512), default=4096, show_default=True)
@click.option("--overwrite-database/--preserve-database", default=False)
def codeql_security_flow_command(
    project_root: Path,
    artifact_dir: Path,
    language: str,
    query_specifiers: tuple[str, ...],
    expected_version: str,
    executable: str,
    threads: int,
    ram_mb: int,
    overwrite_database: bool,
) -> None:
    """Run pinned CodeQL and persist normalized typed security-flow evidence."""

    try:
        result = CodeQLRunner(
            executable, expected_version=expected_version
        ).run(
            project_root,
            artifact_dir,
            language=CodeQLLanguage(language),
            query_specifiers=query_specifiers,
            threads=threads,
            ram_mb=ram_mb,
            overwrite_database=overwrite_database,
        )
    except (CodeQLExecutionError, ValueError) as exc:
        raise click.ClickException(str(exc)) from exc

    click.echo(
        json.dumps(
            {
                "normalized_graph": str(result.normalized_graph),
                "sarif": str(result.sarif),
                "manifest": str(result.manifest),
                "typed_edges": len(result.graph.edges),
                "inter_file_edges": len(result.graph.inter_file_edges),
            },
            indent=2,
            sort_keys=True,
        )
    )


@main.command("analyze")
@click.argument(
    "file",
    type=click.Path(
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        path_type=Path,
    ),
)
@click.option(
    "--summary/--no-summary",
    default=False,
    help="Print a human-readable summary instead of the full JSON report.",
)
@click.option(
    "--output",
    "-o",
    type=click.Path(dir_okay=False, writable=True, path_type=Path),
    default=None,
    help="Write the JSON report to this file instead of stdout.",
)
@click.option(
    "--cache/--no-cache",
    "use_cache",
    default=True,
    help="Use the on-disk LLM cache (idempotent replays). Disable with --no-cache.",
)
def analyze_command(
    file: Path,
    summary: bool,
    output: Path | None,
    use_cache: bool,
) -> None:
    """Analyse a single source FILE and print its LocalReport.

    Loads the LLM fallback chain from the environment (DEEPSEEK_API_KEY,
    GEMINI_API_KEY), runs the Analyser agent (spec §6.3) on the
    file, and prints the resulting LocalReport as JSON.

    Exit codes:

      0 — status=success
      1 — status=error (analysis ran but produced an error report)
      2 — no LLM provider configured (no API key in the environment)
    """
    config = load_llm_config()
    clients = build_default_clients(config)
    if not clients:
        _die_no_provider()

    cache = DiskCache(config.cache_dir) if use_cache else None
    agent = AnalyzerAgent(clients=clients, cache=cache, counter=TokenCounter())
    report = agent.analyze_file(file)

    rendered = (
        _format_analyze_summary(report)
        if summary
        else report.model_dump_json(indent=2)
    )

    if output is None:
        click.echo(rendered)
    else:
        output.write_text(rendered, encoding="utf-8")
        click.echo(f"Wrote {output} ({len(rendered)} bytes)", err=True)

    sys.exit(0 if report.status is ReportStatus.SUCCESS else 1)


def _format_analyze_summary(report: LocalReport) -> str:
    """Compact, human-readable rendering of a :class:`LocalReport`.

    Used by ``vulnchain analyze --summary`` and kept as a free function
    so it can be unit-tested without invoking Click.
    """
    if report.status is ReportStatus.ERROR:
        return f"{report.file_path}: error — {report.error}"

    n = len(report.vulnerabilities)
    if n == 0:
        return f"{report.file_path}: no vulnerabilities detected"

    header = f"{report.file_path}: {n} vulnerability/-ies (status=success)"
    lines = [header]
    for v in report.vulnerabilities:
        lines.append(
            f"  L{v.line:>4} {v.cwe_id} ({v.severity.value}, conf={v.confidence:.2f}) "
            f"— {v.cwe_name}"
        )
    return "\n".join(lines)


@main.command("propagate")
@click.argument(
    "file",
    type=click.Path(
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        path_type=Path,
    ),
)
@click.option(
    "--context",
    "context_paths",
    multiple=True,
    type=click.Path(
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        path_type=Path,
    ),
    help=(
        "Upstream report (LocalReport or PropagatedReport JSON) to use as "
        "context. Repeat for multiple dependencies."
    ),
)
@click.option(
    "--summary/--no-summary",
    default=False,
    help="Print a human-readable summary instead of the full JSON report.",
)
@click.option(
    "--output",
    "-o",
    type=click.Path(dir_okay=False, writable=True, path_type=Path),
    default=None,
    help="Write the JSON report to this file instead of stdout.",
)
@click.option(
    "--cache/--no-cache",
    "use_cache",
    default=True,
    help="Use the on-disk LLM cache (idempotent replays). Disable with --no-cache.",
)
def propagate_command(
    file: Path,
    context_paths: tuple[Path, ...],
    summary: bool,
    output: Path | None,
    use_cache: bool,
) -> None:
    """Classify upstream vulnerabilities for a single non-leaf FILE.

    Loads each ``--context`` JSON file as a LocalReport or PropagatedReport,
    runs the Propagator agent (spec §6.4) on FILE, and prints the resulting
    PropagatedReport as JSON.

    Exit codes:

      0 — status=success
      1 — status=error (analysis ran but produced an error report)
      2 — no LLM provider configured, or a context file is invalid
    """
    config = load_llm_config()
    clients = build_default_clients(config)
    if not clients:
        _die_no_provider()

    context_reports: list[LocalReport | PropagatedReport] = [
        _load_context_report(path) for path in context_paths
    ]

    cache = DiskCache(config.cache_dir) if use_cache else None
    agent = PropagatorAgent(clients=clients, cache=cache, counter=TokenCounter())
    report = agent.propagate_file(file, context_reports=context_reports)

    rendered = (
        _format_propagate_summary(report)
        if summary
        else report.model_dump_json(indent=2)
    )

    if output is None:
        click.echo(rendered)
    else:
        output.write_text(rendered, encoding="utf-8")
        click.echo(f"Wrote {output} ({len(rendered)} bytes)", err=True)

    sys.exit(0 if report.status is ReportStatus.SUCCESS else 1)


def _die_no_provider() -> None:
    """Exit with code 2 and a uniform message when no API key is configured.

    Shared between ``analyze`` and ``propagate`` so users encounter the
    exact same wording regardless of the subcommand.
    """
    click.echo(
        "error: no LLM provider configured. "
        "Set one of DEEPSEEK_API_KEY, GEMINI_API_KEY in your environment.",
        err=True,
    )
    sys.exit(2)


def _load_context_report(path: Path) -> LocalReport | PropagatedReport:
    """Load a context JSON file as either a PropagatedReport or a LocalReport.

    Tries the propagated (richer) shape first, then falls back to the
    local one. Exits with code 2 if neither matches — a context file
    that cannot be parsed is a user-side configuration error.
    """
    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        click.echo(f"error: cannot read context file {path}: {exc}", err=True)
        sys.exit(2)

    try:
        return PropagatedReport.model_validate_json(content)
    except ValidationError:
        pass
    try:
        return LocalReport.model_validate_json(content)
    except ValidationError as exc:
        click.echo(
            f"error: cannot parse context file {path} as LocalReport "
            f"or PropagatedReport: {exc}",
            err=True,
        )
        sys.exit(2)


def _format_propagate_summary(report: PropagatedReport) -> str:
    """Compact, human-readable rendering of a :class:`PropagatedReport`.

    Used by ``vulnchain propagate --summary`` and kept as a free
    function so it can be unit-tested without invoking Click.
    """
    if report.status is ReportStatus.ERROR:
        return f"{report.file_path}: error — {report.error}"

    n_local = len(report.vulnerabilities_local)
    n_inh = len(report.vulnerabilities_inherited)
    if n_local == 0 and n_inh == 0:
        return f"{report.file_path}: no vulnerabilities (status=success)"

    header = (
        f"{report.file_path}: {n_local} local + {n_inh} inherited "
        f"(status=success)"
    )
    lines = [header]
    for v in report.vulnerabilities_local:
        lines.append(
            f"  L{v.line:>4} {v.cwe_id} ({v.severity.value}, conf={v.confidence:.2f}) "
            f"— {v.cwe_name}"
        )
    for w in report.vulnerabilities_inherited:
        justification = w.justification
        if len(justification) > 60:
            justification = justification[:59] + "…"
        lines.append(
            f"  ← {w.source_file} [{w.status.value}] {w.original.cwe_id} "
            f"({w.original.severity.value}) — {justification}"
        )
    return "\n".join(lines)


@main.command("report")
@click.option(
    "--reports",
    "reports_dir",
    required=True,
    type=click.Path(
        exists=True,
        file_okay=False,
        dir_okay=True,
        readable=True,
        path_type=Path,
    ),
    help="Directory containing per-file LocalReport / PropagatedReport JSON files.",
)
@click.option(
    "--graph",
    "graph_path",
    required=True,
    type=click.Path(
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        path_type=Path,
    ),
    help="ProjectGraph JSON file produced by `vulnchain parse -o ...`.",
)
@click.option(
    "--project-name",
    required=True,
    type=str,
    help="Project name (μ in spec §6.5).",
)
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["md", "json"], case_sensitive=False),
    default="md",
    help="Output format. Default: md.",
)
@click.option(
    "--output",
    "-o",
    type=click.Path(dir_okay=False, writable=True, path_type=Path),
    default=None,
    help="Write the rendered report to this file instead of stdout.",
)
@click.option(
    "--cache/--no-cache",
    "use_cache",
    default=True,
    help="Use the on-disk LLM cache (idempotent verification calls).",
)
def report_command(
    reports_dir: Path,
    graph_path: Path,
    project_name: str,
    output_format: str,
    output: Path | None,
    use_cache: bool,
) -> None:
    """Consolidate per-file reports into a project FinalReport.

    Loads ``--graph`` (ProjectGraph JSON) and every JSON file under
    ``--reports`` (LocalReport or PropagatedReport, auto-detected),
    runs the Reporter agent (spec §6.5), and prints the FinalReport.

    Exit codes:

      0 — success (report produced, possibly with warnings)
      2 — no LLM provider configured, or graph/report file is invalid
    """
    config = load_llm_config()
    clients = build_default_clients(config)
    if not clients:
        _die_no_provider()

    graph = _load_project_graph(graph_path)
    reports = _load_reports_directory(reports_dir)

    cache = DiskCache(config.cache_dir) if use_cache else None
    agent = ReporterAgent(clients=clients, cache=cache, counter=TokenCounter())
    final = agent.report(reports=reports, graph=graph, project_name=project_name)

    rendered = (
        to_markdown(final)
        if output_format.lower() == "md"
        else to_json(final, indent=2)
    )

    if output is None:
        click.echo(rendered)
    else:
        output.write_text(rendered, encoding="utf-8")
        click.echo(f"Wrote {output} ({len(rendered)} bytes)", err=True)

    sys.exit(0)


@main.command("scan")
@click.argument(
    "path",
    type=click.Path(
        exists=True,
        file_okay=False,
        dir_okay=True,
        readable=True,
        path_type=Path,
    ),
)
@click.option(
    "--project-name",
    required=True,
    type=str,
    help="Project name (μ in spec §6.5).",
)
@click.option(
    "--language",
    "-l",
    "languages",
    multiple=True,
    type=click.Choice([lang.value for lang in Language], case_sensitive=False),
    default=(Language.PYTHON.value, Language.JAVASCRIPT.value),
    help="Languages to scan. Repeat for multiple. Default: python and javascript.",
)
@click.option(
    "--exclude-tests/--include-tests",
    default=False,
    help="Skip files in tests/ and matching test_*.py / *.test.js conventions.",
)
@click.option(
    "--format",
    "output_format",
    type=click.Choice(["md", "json"], case_sensitive=False),
    default="md",
    help="Output format. Default: md.",
)
@click.option(
    "--output",
    "-o",
    type=click.Path(dir_okay=False, writable=True, path_type=Path),
    default=None,
    help="Write the rendered report to this file instead of stdout.",
)
@click.option(
    "--cache/--no-cache",
    "use_cache",
    default=True,
    help="Use the on-disk LLM cache (idempotent replays). Disable with --no-cache.",
)
@click.option(
    "--mode",
    type=click.Choice(["prop", "iso", "flow"], case_sensitive=False),
    default="prop",
    help=(
        "Pipeline variant (S19.4). prop (default) = augmented pipeline post-S19.3 "
        "(Analyzer on leaves, Propagator on non-leaves). iso = baseline-C2 pipeline "
        "(Analyzer on every file, no propagation). Use --mode=iso to generate the "
        "ISO baseline for the paired H1 comparison. flow = two-pass analysis "
        "guided by a typed security-flow graph supplied with --security-flow."
    ),
)
@click.option(
    "--security-flow",
    "security_flow_path",
    type=click.Path(
        exists=True,
        file_okay=True,
        dir_okay=False,
        readable=True,
        path_type=Path,
    ),
    default=None,
    help=(
        "Normalized SecurityFlowGraph JSON. Required by --mode=flow; create it "
        "with `vulnchain import-security-flow`."
    ),
)
@click.option(
    "--dedup-lines",
    "line_distance",
    type=click.IntRange(min=0, max=20),
    default=2,
    help=(
        "Line tolerance for vulnerability dedup (S20.2). Default 2 (spec §22.5). "
        "Set 0 for strict dedup (exact line match only). Larger values merge more "
        "aggressively; smaller values keep finer-grained findings."
    ),
)
@click.option(
    "--verify-low-confidence",
    "verify_low_confidence",
    type=click.FloatRange(min=0.0, max=1.0),
    default=None,
    help=(
        "Audit confidence threshold (S20.3). When set, every local vuln with "
        "confidence below the threshold is re-checked by a dedicated LLM call; "
        "rejected vulns are dropped. Typical value: 0.7. Off by default (no audit)."
    ),
)
@click.option(
    "--propagator-local-threshold",
    "propagator_local_threshold",
    type=click.FloatRange(min=0.0, max=1.01),
    default=1.01,
    help=(
        "Story S21.4 — Threshold for merging Propagator's vulnerabilities_local "
        "into the final report. Vulns with confidence ≥ threshold and not "
        "duplicating an Analyzer entry are kept. Default 1.01 (above max "
        "confidence ⇒ nothing kept, S19.3.2 behaviour). Use 0.9 to let the "
        "Propagator contribute high-confidence context-aware findings."
    ),
)
def scan_command(
    path: Path,
    project_name: str,
    languages: tuple[str, ...],
    exclude_tests: bool,
    output_format: str,
    output: Path | None,
    use_cache: bool,
    mode: str,
    security_flow_path: Path | None,
    line_distance: int,
    verify_low_confidence: float | None,
    propagator_local_threshold: float,
) -> None:
    """Run the full pipeline (Phases 1-5) on PATH and print the FinalReport.

    Wires the four agents (Parser → Analyser → Propagator → Reporter) into
    a single command. This is the spec §22.3 main loop end-to-end.

    With ``--mode=iso``, the Propagator is bypassed and the Analyzer runs on
    every file (baseline C2 for the H1 comparison).

    Exit codes:

      0 — success (report produced, possibly with warnings)
      2 — no LLM provider configured, or PATH is invalid
    """
    selected_languages = tuple(Language(s.lower()) for s in languages)
    selected_mode = mode.lower()
    if selected_mode == "flow" and security_flow_path is None:
        raise click.UsageError("--mode=flow requires --security-flow PATH")
    security_flow = (
        _load_security_flow_graph(security_flow_path)
        if security_flow_path is not None
        else None
    )

    config = load_llm_config()
    clients = build_default_clients(config)
    if not clients:
        _die_no_provider()

    cache = DiskCache(config.cache_dir) if use_cache else None
    orchestrator = ScanOrchestrator(
        clients=clients, cache=cache, counter=TokenCounter()
    )
    final = orchestrator.run(
        path=path,
        project_name=project_name,
        mode=selected_mode,
        languages=selected_languages,
        exclude_tests=exclude_tests,
        line_distance=line_distance,
        verify_low_confidence=verify_low_confidence,
        propagator_local_threshold=propagator_local_threshold,
        security_flow=security_flow,
    )

    rendered = (
        to_markdown(final)
        if output_format.lower() == "md"
        else to_json(final, indent=2)
    )

    if output is None:
        click.echo(rendered)
    else:
        output.write_text(rendered, encoding="utf-8")
        click.echo(f"Wrote {output} ({len(rendered)} bytes)", err=True)

    sys.exit(0)


def _load_project_graph(path: Path) -> ProjectGraph:
    """Read ``path`` and parse it as a :class:`ProjectGraph`.

    Exits with code 2 on I/O or schema errors — invalid input is a
    user-side configuration mistake.
    """
    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        click.echo(f"error: cannot read graph file {path}: {exc}", err=True)
        sys.exit(2)

    try:
        return ProjectGraph.model_validate_json(content)
    except ValidationError as exc:
        click.echo(f"error: cannot parse graph file {path}: {exc}", err=True)
        sys.exit(2)


def _load_security_flow_graph(path: Path) -> SecurityFlowGraph:
    """Read a normalized typed security-flow graph or exit with code 2."""

    try:
        content = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        click.echo(f"error: cannot read security-flow file {path}: {exc}", err=True)
        sys.exit(2)

    try:
        return SecurityFlowGraph.model_validate_json(content)
    except ValidationError as exc:
        click.echo(f"error: cannot parse security-flow file {path}: {exc}", err=True)
        sys.exit(2)

def _load_reports_directory(
    path: Path,
) -> dict[str, LocalReport | PropagatedReport]:
    """Load every ``*.json`` in ``path`` as a LocalReport or PropagatedReport.

    Tries the richer :class:`PropagatedReport` shape first, then falls
    back to :class:`LocalReport`. Exits with code 2 if any file matches
    neither — fail-fast on invalid inputs.
    """
    reports: dict[str, LocalReport | PropagatedReport] = {}
    for json_path in sorted(path.glob("*.json")):
        try:
            content = json_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            click.echo(f"error: cannot read report {json_path}: {exc}", err=True)
            sys.exit(2)
        report = _parse_report(content, json_path)
        reports[report.file_path] = report
    return reports


def _parse_report(
    content: str, source_path: Path
) -> LocalReport | PropagatedReport:
    """Try PropagatedReport then LocalReport; exit 2 if neither matches."""
    try:
        return PropagatedReport.model_validate_json(content)
    except ValidationError:
        pass
    try:
        return LocalReport.model_validate_json(content)
    except ValidationError as exc:
        click.echo(
            f"error: cannot parse report {source_path} as LocalReport "
            f"or PropagatedReport: {exc}",
            err=True,
        )
        sys.exit(2)


if __name__ == "__main__":  # pragma: no cover
    main(prog_name="vulnchain")
    sys.exit(0)
