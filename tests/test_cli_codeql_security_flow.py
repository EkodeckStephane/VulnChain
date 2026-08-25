"""CLI contract for the pinned CodeQL security-flow runner."""

from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

from click.testing import CliRunner

from vulnchain import cli as cli_module
from vulnchain.cli import main
from vulnchain.security_flow import SecurityFlowGraph


def test_codeql_security_flow_forwards_pinned_configuration(
    tmp_path: Path, monkeypatch
) -> None:  # type: ignore[no-untyped-def]
    project = tmp_path / "project"
    project.mkdir()
    captured: dict[str, object] = {}

    class FakeRunner:
        def __init__(self, executable: str, *, expected_version: str) -> None:
            captured["executable"] = executable
            captured["expected_version"] = expected_version

        def run(self, project_root: Path, artifact_dir: Path, **kwargs):  # type: ignore[no-untyped-def]
            captured["project_root"] = project_root
            captured["artifact_dir"] = artifact_dir
            captured.update(kwargs)
            return SimpleNamespace(
                graph=SecurityFlowGraph(provider="codeql"),
                normalized_graph=artifact_dir / "security-flow-python.json",
                sarif=artifact_dir / "codeql-python.sarif",
                manifest=artifact_dir / "codeql-python-manifest.json",
            )

    monkeypatch.setattr(cli_module, "CodeQLRunner", FakeRunner)
    artifacts = tmp_path / "artifacts"

    result = CliRunner().invoke(
        main,
        [
            "codeql-security-flow",
            str(project),
            "--artifact-dir",
            str(artifacts),
            "--language",
            "python",
            "--query",
            "queries/security.qls",
            "--expected-version",
            "2.26.1",
            "--codeql",
            "/opt/codeql/codeql",
            "--threads",
            "3",
            "--ram-mb",
            "2048",
            "--overwrite-database",
        ],
    )

    assert result.exit_code == 0, result.output
    payload = json.loads(result.output)
    assert payload["typed_edges"] == 0
    assert captured["expected_version"] == "2.26.1"
    assert captured["query_specifiers"] == ("queries/security.qls",)
    assert captured["threads"] == 3
    assert captured["ram_mb"] == 2048
    assert captured["overwrite_database"] is True


def test_codeql_security_flow_requires_an_explicit_query(tmp_path: Path) -> None:
    project = tmp_path / "project"
    project.mkdir()

    result = CliRunner().invoke(
        main,
        [
            "codeql-security-flow",
            str(project),
            "--artifact-dir",
            str(tmp_path / "artifacts"),
            "--language",
            "python",
            "--expected-version",
            "2.26.1",
        ],
    )

    assert result.exit_code == 2
    assert "Missing option '--query'" in result.output
