"""Tests for the ``vulnchain report`` CLI command (Story S4.8)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from vulnchain import cli as cli_module
from vulnchain.agents.models import (
    InheritedVuln,
    LocalReport,
    PropagatedReport,
    PropagationStatus,
    Severity,
    Vulnerability,
)
from vulnchain.cli import main
from vulnchain.llm.testing import ScriptedLLMClient
from vulnchain.parser.models import (
    Edge,
    FileNode,
    Language,
    ProjectGraph,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


_SHA = "0" * 64


def _file(rel: str) -> FileNode:
    return FileNode(
        path=Path("/tmp/project") / rel,
        relative_path=rel,
        language=Language.PYTHON,
        size_bytes=10,
        sha256=_SHA,
    )


def _graph_with_two_files() -> ProjectGraph:
    a, b = _file("src/a.py"), _file("src/b.py")
    return ProjectGraph(
        root=Path("/tmp/project"),
        files=[a, b],
        nodes=[a, b],
        edges=[Edge(source="src/a.py", target="src/b.py")],
        topo_order=["src/b.py", "src/a.py"],
        cycles=[],
        unresolved=[],
        projection={"src/a.py": "src/a.py", "src/b.py": "src/b.py"},
    )


def _vuln(
    *, line: int = 12, cwe: str = "CWE-89", severity: Severity = Severity.LOW
) -> Vulnerability:
    return Vulnerability(
        line=line,
        cwe_id=cwe,
        cwe_name="SQL Injection",
        severity=severity,
        description="User input concatenated directly into the SQL query.",
        code_snippet="execute(...)",
        confidence=0.9,
    )


def _write_graph_file(tmp_path: Path, graph: ProjectGraph) -> Path:
    out = tmp_path / "graph.json"
    out.write_text(graph.model_dump_json(), encoding="utf-8")
    return out


def _write_reports_dir(
    tmp_path: Path,
    reports: dict[str, LocalReport | PropagatedReport],
) -> Path:
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    for i, (file_path, report) in enumerate(reports.items()):
        out = reports_dir / f"r{i}.json"
        out.write_text(report.model_dump_json(), encoding="utf-8")
    return reports_dir


def _patch_clients(monkeypatch: pytest.MonkeyPatch, clients: list) -> None:
    monkeypatch.setattr(cli_module, "build_default_clients", lambda config: clients)


# ---------------------------------------------------------------------------
# Successful paths
# ---------------------------------------------------------------------------


def test_report_outputs_markdown_by_default(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    graph_path = _write_graph_file(tmp_path, _graph_with_two_files())
    reports_dir = _write_reports_dir(
        tmp_path,
        {"src/a.py": LocalReport(file_path="src/a.py", vulnerabilities=[_vuln()])},
    )
    client = ScriptedLLMClient("scripted-m", [])
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "report",
            "--reports",
            str(reports_dir),
            "--graph",
            str(graph_path),
            "--project-name",
            "MyApp",
            "--no-cache",
        ],
    )

    assert result.exit_code == 0, result.output
    assert "# VulnChain — Final report: MyApp" in result.output


def test_report_outputs_json_when_format_json(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    graph_path = _write_graph_file(tmp_path, _graph_with_two_files())
    reports_dir = _write_reports_dir(
        tmp_path,
        {"src/a.py": LocalReport(file_path="src/a.py", vulnerabilities=[_vuln()])},
    )
    client = ScriptedLLMClient("scripted-m", [])
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "report",
            "--reports",
            str(reports_dir),
            "--graph",
            str(graph_path),
            "--project-name",
            "MyApp",
            "--format",
            "json",
            "--no-cache",
        ],
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["project_name"] == "MyApp"
    assert "summary" in payload


def test_report_writes_output_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    graph_path = _write_graph_file(tmp_path, _graph_with_two_files())
    reports_dir = _write_reports_dir(
        tmp_path,
        {"src/a.py": LocalReport(file_path="src/a.py", vulnerabilities=[_vuln()])},
    )
    out = tmp_path / "final.md"
    client = ScriptedLLMClient("scripted-m", [])
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "report",
            "--reports",
            str(reports_dir),
            "--graph",
            str(graph_path),
            "--project-name",
            "MyApp",
            "-o",
            str(out),
            "--no-cache",
        ],
    )

    assert result.exit_code == 0, result.output
    assert out.exists()
    content = out.read_text(encoding="utf-8")
    assert "# VulnChain — Final report: MyApp" in content


def test_report_handles_propagated_report_input(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A PropagatedReport with inherited vulns is parsed correctly."""
    inherited = InheritedVuln(
        original=_vuln(line=4, cwe="CWE-22"),
        source_file="src/leaf.py",
        status=PropagationStatus.NEUTRALIZED,
        justification="Sanitised via wrapper at line 7.",
        propagation_path=("src/leaf.py", "src/api.py"),
        confidence=0.85,
    )
    propagated = PropagatedReport(
        file_path="src/api.py",
        vulnerabilities_inherited=[inherited],
    )
    graph_path = _write_graph_file(tmp_path, _graph_with_two_files())
    reports_dir = _write_reports_dir(tmp_path, {"src/api.py": propagated})
    client = ScriptedLLMClient("scripted-m", [])
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "report",
            "--reports",
            str(reports_dir),
            "--graph",
            str(graph_path),
            "--project-name",
            "MyApp",
            "--format",
            "json",
            "--no-cache",
        ],
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["summary"]["total_vulnerabilities"] == 1
    assert len(payload["neutralized"]) == 1


# ---------------------------------------------------------------------------
# Error paths
# ---------------------------------------------------------------------------


def test_report_exits_2_when_no_provider(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    graph_path = _write_graph_file(tmp_path, _graph_with_two_files())
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    _patch_clients(monkeypatch, [])

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "report",
            "--reports",
            str(reports_dir),
            "--graph",
            str(graph_path),
            "--project-name",
            "MyApp",
            "--no-cache",
        ],
    )

    assert result.exit_code == 2
    assert "no LLM provider configured" in result.output
    assert "DEEPSEEK_API_KEY" in result.output


def test_report_exits_2_on_invalid_graph_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bad_graph = tmp_path / "bad_graph.json"
    bad_graph.write_text("not json {", encoding="utf-8")
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    client = ScriptedLLMClient("scripted-m", [])
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "report",
            "--reports",
            str(reports_dir),
            "--graph",
            str(bad_graph),
            "--project-name",
            "MyApp",
            "--no-cache",
        ],
    )

    assert result.exit_code == 2
    assert "graph file" in result.output


def test_report_exits_2_on_invalid_report_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    graph_path = _write_graph_file(tmp_path, _graph_with_two_files())
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    bad = reports_dir / "broken.json"
    bad.write_text(json.dumps({"random": 1}), encoding="utf-8")
    client = ScriptedLLMClient("scripted-m", [])
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "report",
            "--reports",
            str(reports_dir),
            "--graph",
            str(graph_path),
            "--project-name",
            "MyApp",
            "--no-cache",
        ],
    )

    assert result.exit_code == 2
    assert "cannot parse report" in result.output


def test_report_handles_missing_graph_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Click handles missing path with exit 2 and a usage error."""
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    client = ScriptedLLMClient("scripted-m", [])
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "report",
            "--reports",
            str(reports_dir),
            "--graph",
            str(tmp_path / "no_such_graph.json"),
            "--project-name",
            "MyApp",
            "--no-cache",
        ],
    )

    assert result.exit_code == 2  # Click standard for invalid argument


# ---------------------------------------------------------------------------
# Empty project (§22)
# ---------------------------------------------------------------------------


def test_report_handles_empty_reports_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    graph_path = _write_graph_file(tmp_path, _graph_with_two_files())
    reports_dir = tmp_path / "reports"
    reports_dir.mkdir()
    client = ScriptedLLMClient("scripted-m", [])
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "report",
            "--reports",
            str(reports_dir),
            "--graph",
            str(graph_path),
            "--project-name",
            "Empty",
            "--no-cache",
        ],
    )

    assert result.exit_code == 0, result.output
    assert "Aucun fichier source trouvé" in result.output


# ---------------------------------------------------------------------------
# --no-cache
# ---------------------------------------------------------------------------


def test_report_no_cache_passes_none_cache(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    graph_path = _write_graph_file(tmp_path, _graph_with_two_files())
    reports_dir = _write_reports_dir(
        tmp_path,
        {"src/a.py": LocalReport(file_path="src/a.py", vulnerabilities=[_vuln()])},
    )
    captured: dict = {}
    real_agent_cls = cli_module.ReporterAgent

    def spy_factory(*args, **kwargs):  # type: ignore[no-untyped-def]
        captured.update(kwargs)
        return real_agent_cls(*args, **kwargs)

    monkeypatch.setattr(cli_module, "ReporterAgent", spy_factory)
    client = ScriptedLLMClient("scripted-m", [])
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    runner.invoke(
        main,
        [
            "report",
            "--reports",
            str(reports_dir),
            "--graph",
            str(graph_path),
            "--project-name",
            "MyApp",
            "--no-cache",
        ],
    )

    assert captured.get("cache") is None
