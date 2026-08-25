"""Tests for the pinned, fail-fast CodeQL execution boundary."""

from __future__ import annotations

import json
import subprocess
from collections.abc import Sequence
from pathlib import Path

import pytest

from vulnchain.security_flow import (
    CodeQLExecutionError,
    CodeQLLanguage,
    CodeQLRunner,
    SecurityFlowGraph,
)


class FakeCodeQL:
    """Small command boundary fake; it never invokes an external process."""

    def __init__(
        self,
        *,
        version: str = "2.26.1",
        fail_step: str | None = None,
        create_sarif: bool = True,
        successful_invocation: bool = True,
    ) -> None:
        self.version = version
        self.fail_step = fail_step
        self.create_sarif = create_sarif
        self.successful_invocation = successful_invocation
        self.calls: list[tuple[tuple[str, ...], Path]] = []

    def __call__(
        self, command: Sequence[str], cwd: Path
    ) -> subprocess.CompletedProcess[str]:
        argv = tuple(command)
        self.calls.append((argv, cwd))
        step = _step(argv)
        if self.fail_step == step:
            return subprocess.CompletedProcess(argv, 9, stdout="", stderr="simulated failure")
        if step == "version":
            return subprocess.CompletedProcess(
                argv, 0, stdout=json.dumps({"version": self.version}), stderr=""
            )
        if step == "create":
            Path(argv[3]).mkdir(parents=True, exist_ok=True)
        if step == "analyze" and self.create_sarif:
            output = next(item.removeprefix("--output=") for item in argv if item.startswith("--output="))
            Path(output).write_text(
                json.dumps(_sarif(self.successful_invocation)), encoding="utf-8"
            )
        return subprocess.CompletedProcess(argv, 0, stdout="ok", stderr="")


def _step(argv: tuple[str, ...]) -> str:
    if argv[1] == "version":
        return "version"
    return argv[2]


def _sarif(successful_invocation: bool = True) -> dict[str, object]:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "CodeQL"}},
                "invocations": [{"executionSuccessful": successful_invocation}],
                "results": [
                    {
                        "ruleId": "py/sql-injection",
                        "properties": {"tags": ["external/cwe/cwe-089"]},
                        "codeFlows": [
                            {
                                "threadFlows": [
                                    {
                                        "locations": [
                                            {
                                                "location": {
                                                    "physicalLocation": {
                                                        "artifactLocation": {"uri": "src/api.py"},
                                                        "region": {"startLine": 4},
                                                    }
                                                }
                                            },
                                            {
                                                "location": {
                                                    "physicalLocation": {
                                                        "artifactLocation": {"uri": "src/db.py"},
                                                        "region": {"startLine": 12},
                                                    }
                                                }
                                            },
                                        ]
                                    }
                                ]
                            }
                        ],
                    }
                ],
            }
        ],
    }


def test_runner_executes_pinned_commands_and_persists_artifacts(tmp_path: Path) -> None:
    root = tmp_path / "project"
    root.mkdir()
    query = root / "queries" / "flow.ql"
    query.parent.mkdir()
    query.write_text("select 1", encoding="utf-8")
    artifacts = tmp_path / "artifacts"
    fake = FakeCodeQL()

    result = CodeQLRunner(
        "codeql", expected_version="2.26.1", command_runner=fake
    ).run(
        root,
        artifacts,
        language=CodeQLLanguage.PYTHON,
        query_specifiers=("queries",),
        threads=2,
        ram_mb=2048,
    )

    assert len(result.graph.edges) == 1
    assert result.graph.inter_file_edges == result.graph.edges
    assert result.database.is_dir()
    assert result.sarif.is_file()
    assert SecurityFlowGraph.model_validate_json(
        result.normalized_graph.read_text(encoding="utf-8")
    ) == result.graph
    manifest = json.loads(result.manifest.read_text(encoding="utf-8"))
    assert manifest["status"] == "success"
    assert manifest["actual_version"] == "2.26.1"
    assert manifest["query_sha256"]["queries"] is not None
    assert manifest["normalized_evidence"]["inter_file_edges"] == 1

    version, create, analyze = (call[0] for call in fake.calls)
    assert version[1:] == ("version", "--format=json")
    assert "--language=python" in create
    assert "--build-mode=none" in create
    assert "--threads=2" in create
    assert "--format=sarifv2.1.0" in analyze
    assert "queries" in analyze
    assert (artifacts / "database-analyze.stdout.log").read_text() == "ok"


def test_runner_stops_before_database_on_version_mismatch(tmp_path: Path) -> None:
    root = tmp_path / "project"
    root.mkdir()
    artifacts = tmp_path / "artifacts"
    fake = FakeCodeQL(version="2.25.4")

    with pytest.raises(CodeQLExecutionError, match="version mismatch"):
        CodeQLRunner(
            "codeql", expected_version="2.26.1", command_runner=fake
        ).run(
            root,
            artifacts,
            language=CodeQLLanguage.PYTHON,
            query_specifiers=("codeql/python-queries",),
        )

    assert len(fake.calls) == 1
    manifest = json.loads(
        (artifacts / "codeql-python-manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["status"] == "version_mismatch"


def test_runner_fails_fast_and_keeps_command_logs(tmp_path: Path) -> None:
    root = tmp_path / "project"
    root.mkdir()
    artifacts = tmp_path / "artifacts"
    fake = FakeCodeQL(fail_step="create")

    with pytest.raises(CodeQLExecutionError, match="exit code 9"):
        CodeQLRunner(
            "codeql", expected_version="2.26.1", command_runner=fake
        ).run(
            root,
            artifacts,
            language=CodeQLLanguage.JAVASCRIPT_TYPESCRIPT,
            query_specifiers=("codeql/javascript-queries",),
        )

    assert len(fake.calls) == 2
    assert (artifacts / "database-create.stderr.log").read_text() == "simulated failure"
    manifest = json.loads(
        (artifacts / "codeql-javascript-typescript-manifest.json").read_text(
            encoding="utf-8"
        )
    )
    assert manifest["status"] == "database_create_failed"


@pytest.mark.parametrize(
    ("fake", "status", "message"),
    [
        (FakeCodeQL(create_sarif=False), "missing_sarif", "without creating SARIF"),
        (
            FakeCodeQL(successful_invocation=False),
            "invalid_sarif",
            "invalid SARIF evidence",
        ),
    ],
)
def test_runner_rejects_missing_or_unsuccessful_sarif(
    tmp_path: Path, fake: FakeCodeQL, status: str, message: str
) -> None:
    root = tmp_path / "project"
    root.mkdir()
    artifacts = tmp_path / "artifacts"

    with pytest.raises(CodeQLExecutionError, match=message):
        CodeQLRunner(
            "codeql", expected_version="2.26.1", command_runner=fake
        ).run(
            root,
            artifacts,
            language=CodeQLLanguage.PYTHON,
            query_specifiers=("codeql/python-queries",),
        )

    manifest = json.loads(
        (artifacts / "codeql-python-manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["status"] == status


def test_runner_rejects_an_implicit_query_set(tmp_path: Path) -> None:
    root = tmp_path / "project"
    root.mkdir()
    fake = FakeCodeQL()

    with pytest.raises(ValueError, match="explicit CodeQL query"):
        CodeQLRunner(
            "codeql", expected_version="2.26.1", command_runner=fake
        ).run(
            root,
            tmp_path / "artifacts",
            language=CodeQLLanguage.PYTHON,
            query_specifiers=(),
        )

    assert fake.calls == []
