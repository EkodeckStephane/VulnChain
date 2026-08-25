"""Fail-fast CodeQL execution for reproducible V14 security-flow artifacts.

The runner pins the CLI version, uses an explicit language and query list,
persists command logs, requests the stable ``sarifv2.1.0`` format and then
normalizes path evidence through :class:`SarifSecurityFlowProvider`.
"""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

from .models import SecurityFlowGraph
from .sarif import SarifSecurityFlowProvider

CommandRunner = Callable[[Sequence[str], Path], subprocess.CompletedProcess[str]]


class CodeQLLanguage(StrEnum):
    """Languages used by the V14 Web-project campaign."""

    PYTHON = "python"
    JAVASCRIPT_TYPESCRIPT = "javascript-typescript"


class CodeQLExecutionError(RuntimeError):
    """Raised when a pinned CodeQL step cannot produce valid evidence."""


@dataclass(frozen=True)
class CodeQLArtifacts:
    """Paths and normalized evidence produced by one successful execution."""

    graph: SecurityFlowGraph
    database: Path
    sarif: Path
    normalized_graph: Path
    manifest: Path


class CodeQLRunner:
    """Create a database, analyze it and normalize the resulting SARIF."""

    def __init__(
        self,
        executable: str | Path,
        *,
        expected_version: str,
        command_runner: CommandRunner | None = None,
    ) -> None:
        self._executable = Path(executable)
        self._expected_version = expected_version.strip()
        if not self._expected_version:
            raise ValueError("expected_version must be non-empty")
        self._command_runner = command_runner or _default_command_runner

    def run(
        self,
        project_root: str | Path,
        artifact_dir: str | Path,
        *,
        language: CodeQLLanguage,
        query_specifiers: Sequence[str],
        threads: int = 0,
        ram_mb: int = 4096,
        overwrite_database: bool = False,
    ) -> CodeQLArtifacts:
        """Execute a complete pinned analysis or raise with persisted logs."""

        root = Path(project_root).resolve()
        artifacts = Path(artifact_dir).resolve()
        if not root.is_dir():
            raise ValueError(f"project_root must be an existing directory: {root}")
        queries = tuple(specifier.strip() for specifier in query_specifiers)
        if not queries or any(not specifier for specifier in queries):
            raise ValueError("at least one explicit CodeQL query specifier is required")
        if threads < 0:
            raise ValueError("threads must be non-negative")
        if ram_mb < 512:
            raise ValueError("ram_mb must be at least 512")

        artifacts.mkdir(parents=True, exist_ok=True)
        database = artifacts / f"database-{language.value}"
        sarif = artifacts / f"codeql-{language.value}.sarif"
        normalized_graph = artifacts / f"security-flow-{language.value}.json"
        manifest_path = artifacts / f"codeql-{language.value}-manifest.json"
        command_records: list[dict[str, Any]] = []

        version_command = [str(self._executable), "version", "--format=json"]
        try:
            version_completed = self._execute(
                "version", version_command, root, artifacts, command_records
            )
            actual_version = _parse_version(version_completed.stdout)
        except CodeQLExecutionError:
            _write_manifest(
                manifest_path,
                self._manifest_payload(
                    root,
                    language,
                    queries,
                    "unavailable",
                    command_records,
                    status="version_failed",
                ),
            )
            raise
        if actual_version != self._expected_version:
            _write_manifest(
                manifest_path,
                self._manifest_payload(
                    root,
                    language,
                    queries,
                    actual_version,
                    command_records,
                    status="version_mismatch",
                ),
            )
            raise CodeQLExecutionError(
                f"CodeQL version mismatch: expected {self._expected_version}, "
                f"observed {actual_version}; see {manifest_path}"
            )

        create_command = [
            str(self._executable),
            "database",
            "create",
            str(database),
            f"--language={language.value}",
            "--build-mode=none",
            f"--source-root={root}",
            f"--threads={threads}",
            f"--ram={ram_mb}",
        ]
        if overwrite_database:
            create_command.append("--overwrite")
        try:
            self._execute(
                "database-create", create_command, root, artifacts, command_records
            )
        except CodeQLExecutionError:
            _write_manifest(
                manifest_path,
                self._manifest_payload(
                    root,
                    language,
                    queries,
                    actual_version,
                    command_records,
                    status="database_create_failed",
                ),
            )
            raise

        analyze_command = [
            str(self._executable),
            "database",
            "analyze",
            str(database),
            *queries,
            "--format=sarifv2.1.0",
            f"--output={sarif}",
            f"--threads={threads}",
            f"--ram={ram_mb}",
        ]
        try:
            self._execute(
                "database-analyze", analyze_command, root, artifacts, command_records
            )
        except CodeQLExecutionError:
            _write_manifest(
                manifest_path,
                self._manifest_payload(
                    root,
                    language,
                    queries,
                    actual_version,
                    command_records,
                    status="database_analyze_failed",
                ),
            )
            raise
        if not sarif.is_file():
            _write_manifest(
                manifest_path,
                self._manifest_payload(
                    root,
                    language,
                    queries,
                    actual_version,
                    command_records,
                    status="missing_sarif",
                ),
            )
            raise CodeQLExecutionError(
                f"CodeQL analysis succeeded without creating SARIF: {sarif}; "
                f"see {manifest_path}"
            )

        try:
            graph = SarifSecurityFlowProvider(sarif, provider="codeql").build(root)
        except ValueError as exc:
            _write_manifest(
                manifest_path,
                self._manifest_payload(
                    root,
                    language,
                    queries,
                    actual_version,
                    command_records,
                    status="invalid_sarif",
                ),
            )
            raise CodeQLExecutionError(
                f"CodeQL produced invalid SARIF evidence: {exc}; see {manifest_path}"
            ) from exc
        normalized_graph.write_text(
            graph.model_dump_json(indent=2), encoding="utf-8"
        )
        _write_manifest(
            manifest_path,
            self._manifest_payload(
                root,
                language,
                queries,
                actual_version,
                command_records,
                status="success",
                graph=graph,
            ),
        )
        return CodeQLArtifacts(
            graph=graph,
            database=database,
            sarif=sarif,
            normalized_graph=normalized_graph,
            manifest=manifest_path,
        )

    def _execute(
        self,
        step: str,
        command: list[str],
        cwd: Path,
        artifact_dir: Path,
        records: list[dict[str, Any]],
    ) -> subprocess.CompletedProcess[str]:
        stdout_path = artifact_dir / f"{step}.stdout.log"
        stderr_path = artifact_dir / f"{step}.stderr.log"
        try:
            completed = self._command_runner(command, cwd)
        except OSError as exc:
            stderr_path.write_text(str(exc), encoding="utf-8")
            records.append(
                {
                    "step": step,
                    "argv": command,
                    "returncode": None,
                    "stdout_log": str(stdout_path),
                    "stderr_log": str(stderr_path),
                }
            )
            raise CodeQLExecutionError(
                f"CodeQL step {step!r} could not start: {exc}"
            ) from exc

        stdout_path.write_text(completed.stdout or "", encoding="utf-8")
        stderr_path.write_text(completed.stderr or "", encoding="utf-8")
        records.append(
            {
                "step": step,
                "argv": command,
                "returncode": completed.returncode,
                "stdout_log": str(stdout_path),
                "stderr_log": str(stderr_path),
            }
        )
        if completed.returncode != 0:
            raise CodeQLExecutionError(
                f"CodeQL step {step!r} failed with exit code "
                f"{completed.returncode}; see {stderr_path}"
            )
        return completed

    def _manifest_payload(
        self,
        project_root: Path,
        language: CodeQLLanguage,
        query_specifiers: Sequence[str],
        actual_version: str,
        command_records: list[dict[str, Any]],
        *,
        status: str,
        graph: SecurityFlowGraph | None = None,
    ) -> dict[str, Any]:
        query_hashes = {
            specifier: _hash_local_specifier(specifier, project_root)
            for specifier in query_specifiers
        }
        payload: dict[str, Any] = {
            "status": status,
            "executable": str(self._executable),
            "expected_version": self._expected_version,
            "actual_version": actual_version,
            "language": language.value,
            "project_root": str(project_root),
            "query_specifiers": list(query_specifiers),
            "query_sha256": query_hashes,
            "commands": command_records,
        }
        if graph is not None:
            payload["normalized_evidence"] = {
                "results_seen": graph.results_seen,
                "code_flows_seen": graph.code_flows_seen,
                "typed_edges": len(graph.edges),
                "inter_file_edges": len(graph.inter_file_edges),
                "skipped_locations": graph.skipped_locations,
            }
        return payload


def _default_command_runner(
    command: Sequence[str],
    cwd: Path,
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    return subprocess.run(  # noqa: S603 - fixed argv, shell remains disabled
        list(command),
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def _parse_version(stdout: str) -> str:
    try:
        payload = json.loads(stdout)
    except json.JSONDecodeError as exc:
        raise CodeQLExecutionError(f"invalid JSON from `codeql version`: {exc}") from exc
    if not isinstance(payload, dict):
        raise CodeQLExecutionError("`codeql version` returned a non-object JSON value")
    for key in ("version", "productVersion"):
        value = payload.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    raise CodeQLExecutionError("`codeql version` JSON has no version field")


def _hash_local_specifier(specifier: str, project_root: Path) -> str | None:
    candidate = Path(specifier)
    if not candidate.is_absolute():
        candidate = project_root / candidate
    if candidate.is_file():
        return hashlib.sha256(candidate.read_bytes()).hexdigest()
    if candidate.is_dir():
        digest = hashlib.sha256()
        for path in sorted(item for item in candidate.rglob("*") if item.is_file()):
            digest.update(path.relative_to(candidate).as_posix().encode("utf-8"))
            digest.update(b"\0")
            digest.update(path.read_bytes())
            digest.update(b"\0")
        return digest.hexdigest()
    return None


def _write_manifest(path: Path, payload: dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")


__all__ = [
    "CodeQLArtifacts",
    "CodeQLExecutionError",
    "CodeQLLanguage",
    "CodeQLRunner",
]
