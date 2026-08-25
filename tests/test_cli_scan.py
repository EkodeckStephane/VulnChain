"""Tests for the ``vulnchain scan`` CLI command (Story S5.2)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from click.testing import CliRunner

from vulnchain import cli as cli_module
from vulnchain.cli import main
from vulnchain.llm.base import LLMResponse, TokenUsage
from vulnchain.llm.testing import ScriptedLLMClient

# ---------------------------------------------------------------------------
# Helpers (mirror tests/test_scan_orchestrator.py)
# ---------------------------------------------------------------------------


def _local_report_json(file_path: str, *, with_vuln: bool = True) -> str:
    """Build a JSON LocalReport payload — LOW severity to skip Reporter LLM calls."""
    if with_vuln:
        vulns = [
            {
                "line": 10,
                "cwe_id": "CWE-89",
                "cwe_name": "SQL Injection",
                "severity": "low",
                "description": "Concatenation of user input into the SQL query.",
                "code_snippet": "execute(query)",
                "confidence": 0.5,
            }
        ]
    else:
        vulns = []
    return json.dumps(
        {
            "file_path": file_path,
            "vulnerabilities": vulns,
            "status": "success",
            "error": None,
        }
    )


def _resp(content: str, model: str = "scripted-m") -> LLMResponse:
    return LLMResponse(
        content=content,
        model=model,
        usage=TokenUsage(input_tokens=10, output_tokens=20),
        cost_usd=0.0,
    )


def _make_project(tmp_path: Path, files: dict[str, str]) -> Path:
    """Create a project directory with the given files (relative_path → source)."""
    root = tmp_path / "project"
    root.mkdir()
    for rel, source in files.items():
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(source, encoding="utf-8")
    return root


def _patch_clients(monkeypatch: pytest.MonkeyPatch, clients: list) -> None:
    monkeypatch.setattr(cli_module, "build_default_clients", lambda config: clients)


# ---------------------------------------------------------------------------
# Successful paths
# ---------------------------------------------------------------------------


def test_scan_outputs_markdown_by_default(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _make_project(tmp_path, {"a.py": "x = 1\n"})
    client = ScriptedLLMClient(
        "scripted-m",
        [_resp(_local_report_json("a.py"))],
    )
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "scan",
            str(root),
            "--project-name",
            "py_simple",
            "--no-cache",
        ],
    )

    assert result.exit_code == 0, result.output
    assert "# VulnChain — Final report" in result.output
    assert "py_simple" in result.output


def test_scan_outputs_json_when_format_json(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _make_project(tmp_path, {"a.py": "x = 1\n"})
    client = ScriptedLLMClient(
        "scripted-m",
        [_resp(_local_report_json("a.py"))],
    )
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "scan",
            str(root),
            "--project-name",
            "py_simple",
            "--format",
            "json",
            "--no-cache",
        ],
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["project_name"] == "py_simple"
    assert "summary" in payload


def test_scan_writes_output_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _make_project(tmp_path, {"a.py": "x = 1\n"})
    out = tmp_path / "final.md"
    client = ScriptedLLMClient(
        "scripted-m",
        [_resp(_local_report_json("a.py"))],
    )
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "scan",
            str(root),
            "--project-name",
            "py_simple",
            "-o",
            str(out),
            "--no-cache",
        ],
    )

    assert result.exit_code == 0, result.output
    assert out.exists()
    content = out.read_text(encoding="utf-8")
    assert "# VulnChain — Final report" in content


def test_scan_respects_language_filter(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`--language python` on a polyglot project yields only the .py analysis."""
    root = _make_project(
        tmp_path,
        {
            "a.py": "x = 1\n",
            "b.js": "const x = 1;\n",
        },
    )
    # Only one Analyzer call expected — the .js file must be filtered out.
    client = ScriptedLLMClient(
        "scripted-m",
        [_resp(_local_report_json("a.py"))],
    )
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "scan",
            str(root),
            "--project-name",
            "py_only",
            "--language",
            "python",
            "--no-cache",
        ],
    )

    assert result.exit_code == 0, result.output
    # Exactly one LLM call — a.py only. If b.js had been parsed, the
    # ScriptedLLMClient would have raised StopIteration on the second call.
    assert len(client.calls) == 1


# ---------------------------------------------------------------------------
# Empty project / config errors
# ---------------------------------------------------------------------------


def test_scan_handles_empty_project(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = tmp_path / "empty"
    root.mkdir()
    client = ScriptedLLMClient("scripted-m", [])
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "scan",
            str(root),
            "--project-name",
            "empty",
            "--no-cache",
        ],
    )

    assert result.exit_code == 0, result.output
    assert "Aucun fichier source trouvé" in result.output
    assert client.calls == []


def test_scan_exits_2_when_no_provider(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _make_project(tmp_path, {"a.py": "x = 1\n"})
    _patch_clients(monkeypatch, [])

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "scan",
            str(root),
            "--project-name",
            "py_simple",
            "--no-cache",
        ],
    )

    assert result.exit_code == 2
    assert "no LLM provider configured" in result.output
    assert "DEEPSEEK_API_KEY" in result.output


def test_scan_handles_missing_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Click handles missing path with exit 2 (standard usage error)."""
    client = ScriptedLLMClient("scripted-m", [])
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "scan",
            str(tmp_path / "no_such_directory"),
            "--project-name",
            "missing",
            "--no-cache",
        ],
    )

    assert result.exit_code == 2  # Click standard for invalid argument


# ---------------------------------------------------------------------------
# --no-cache
# ---------------------------------------------------------------------------


def test_scan_no_cache_passes_none_cache(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _make_project(tmp_path, {"a.py": "x = 1\n"})
    captured: dict = {}
    real_orchestrator_cls = cli_module.ScanOrchestrator

    def spy_factory(*args, **kwargs):  # type: ignore[no-untyped-def]
        captured.update(kwargs)
        return real_orchestrator_cls(*args, **kwargs)

    monkeypatch.setattr(cli_module, "ScanOrchestrator", spy_factory)
    client = ScriptedLLMClient(
        "scripted-m",
        [_resp(_local_report_json("a.py"))],
    )
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    runner.invoke(
        main,
        [
            "scan",
            str(root),
            "--project-name",
            "py_simple",
            "--no-cache",
        ],
    )

    assert captured.get("cache") is None


# ---------------------------------------------------------------------------
# --exclude-tests
# ---------------------------------------------------------------------------


def test_scan_exclude_tests_skips_test_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """`--exclude-tests` filters out test_*.py before any LLM call."""
    root = _make_project(
        tmp_path,
        {
            "module.py": "x = 1\n",
            "tests/test_module.py": "x = 1\n",
        },
    )
    # Only one Analyzer call: module.py. test_module.py is excluded.
    client = ScriptedLLMClient(
        "scripted-m",
        [_resp(_local_report_json("module.py"))],
    )
    _patch_clients(monkeypatch, [client])

    runner = CliRunner()
    result = runner.invoke(
        main,
        [
            "scan",
            str(root),
            "--project-name",
            "no_tests",
            "--exclude-tests",
            "--no-cache",
        ],
    )

    assert result.exit_code == 0, result.output
    assert len(client.calls) == 1


def test_scan_flow_requires_security_flow_option(tmp_path: Path) -> None:
    root = _make_project(tmp_path, {"a.py": "x = 1\n"})

    result = CliRunner().invoke(
        main,
        ["scan", str(root), "--project-name", "flow", "--mode", "flow"],
    )

    assert result.exit_code == 2
    assert "--mode=flow requires --security-flow PATH" in result.output


def test_scan_flow_loads_normalized_graph(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    root = _make_project(tmp_path, {"a.py": "x = 1\n"})
    graph_path = tmp_path / "security-flow.json"
    graph_path.write_text(
        json.dumps(
            {
                "provider": "codeql",
                "edges": [],
                "results_seen": 0,
                "code_flows_seen": 0,
                "skipped_locations": 0,
            }
        ),
        encoding="utf-8",
    )
    client = ScriptedLLMClient(
        "scripted-m", [_resp(_local_report_json("a.py"))]
    )
    _patch_clients(monkeypatch, [client])

    result = CliRunner().invoke(
        main,
        [
            "scan",
            str(root),
            "--project-name",
            "flow",
            "--mode",
            "flow",
            "--security-flow",
            str(graph_path),
            "--format",
            "json",
            "--no-cache",
        ],
    )

    assert result.exit_code == 0, result.output
    assert json.loads(result.output)["project_name"] == "flow"
    assert len(client.calls) == 1


def test_scan_flow_rejects_invalid_normalized_graph(tmp_path: Path) -> None:
    root = _make_project(tmp_path, {"a.py": "x = 1\n"})
    graph_path = tmp_path / "invalid.json"
    graph_path.write_text("{}", encoding="utf-8")

    result = CliRunner().invoke(
        main,
        [
            "scan",
            str(root),
            "--project-name",
            "flow",
            "--mode",
            "flow",
            "--security-flow",
            str(graph_path),
        ],
    )

    assert result.exit_code == 2
    assert "cannot parse security-flow file" in result.output
