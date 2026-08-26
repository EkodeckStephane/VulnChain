"""Normalize SARIF code-flow paths into :mod:`vulnchain.security_flow`.

CodeQL can emit path-problem results in SARIF. This adapter consumes those
persisted artifacts; it never invokes CodeQL itself. Tool execution, database
creation and query versions therefore remain explicit campaign concerns.
"""

from __future__ import annotations

import json
import re
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any
from urllib.parse import unquote, urlparse

from .models import (
    SecurityEdgeKind,
    SecurityFlowEdge,
    SecurityFlowGraph,
    SecurityFlowLocation,
)

_CWE_PATTERN = re.compile(r"(?:CWE-|cwe[-/])(\d+)", re.IGNORECASE)
_WINDOWS_DRIVE_PATH = re.compile(r"^/?[A-Za-z]:[\\/]")


class SarifSecurityFlowProvider:
    """Read one SARIF file and expose its consecutive path locations."""

    def __init__(self, artifact: str | Path, *, provider: str = "codeql") -> None:
        self._artifact = Path(artifact)
        self._provider = provider.strip()
        if not self._provider:
            raise ValueError("provider must be non-empty")

    def build(self, project_root: Path) -> SecurityFlowGraph:
        try:
            payload = json.loads(self._artifact.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"cannot read SARIF artifact {self._artifact}: {exc}") from exc
        return normalize_sarif(
            payload,
            project_root=project_root,
            provider=self._provider,
            artifact_source=str(self._artifact),
        )


def normalize_sarif(
    payload: dict[str, Any],
    *,
    project_root: Path,
    provider: str = "codeql",
    artifact_source: str | None = None,
) -> SecurityFlowGraph:
    """Convert a decoded SARIF payload to a deterministic typed graph."""

    if not isinstance(payload, dict) or not isinstance(payload.get("runs", []), list):
        raise ValueError("SARIF payload must contain a runs array")
    if not payload.get("runs"):
        raise ValueError("SARIF payload must contain at least one run")

    root = project_root.resolve()
    edges: list[SecurityFlowEdge] = []
    seen: set[tuple[object, ...]] = set()
    results_seen = 0
    code_flows_seen = 0
    skipped_locations = 0

    for run_index, run in enumerate(payload.get("runs", [])):
        if not isinstance(run, dict):
            continue
        invocations = run.get("invocations", [])
        if isinstance(invocations, list):
            failed = [
                invocation
                for invocation in invocations
                if isinstance(invocation, dict)
                and invocation.get("executionSuccessful") is False
            ]
            if failed:
                raise ValueError(
                    f"SARIF run {run_index} records an unsuccessful analysis invocation"
                )
        results = run.get("results", [])
        if not isinstance(results, list):
            continue
        for result_index, result in enumerate(results):
            if not isinstance(result, dict):
                continue
            results_seen += 1
            rule_id = _optional_text(result.get("ruleId"))
            message = _message_text(result.get("message"))
            cwe_ids = _extract_cwes(result)
            code_flows = result.get("codeFlows", [])
            if not isinstance(code_flows, list):
                continue
            code_flows_seen += len(code_flows)
            for flow_index, code_flow in enumerate(code_flows):
                if not isinstance(code_flow, dict):
                    continue
                thread_flows = code_flow.get("threadFlows", [])
                if not isinstance(thread_flows, list):
                    continue
                for thread_index, thread_flow in enumerate(thread_flows):
                    if not isinstance(thread_flow, dict):
                        continue
                    raw_locations = thread_flow.get("locations", [])
                    if not isinstance(raw_locations, list):
                        continue
                    locations: list[SecurityFlowLocation] = []
                    for raw in raw_locations:
                        location = _location_from_sarif(raw, root)
                        if location is None:
                            skipped_locations += 1
                            continue
                        locations.append(location)

                    path_id = f"r{run_index}:q{result_index}:f{flow_index}:t{thread_index}"
                    for source, target in zip(locations, locations[1:], strict=False):
                        identity = (
                            source.file,
                            source.line,
                            source.column,
                            target.file,
                            target.line,
                            target.column,
                            rule_id,
                            path_id,
                        )
                        if identity in seen:
                            continue
                        seen.add(identity)
                        edges.append(
                            SecurityFlowEdge(
                                source=source,
                                target=target,
                                kind=SecurityEdgeKind.TAINT,
                                provider=provider,
                                rule_id=rule_id,
                                cwe_ids=cwe_ids,
                                path_id=path_id,
                                message=message,
                            )
                        )

    return SecurityFlowGraph(
        provider=provider,
        edges=tuple(edges),
        artifact_source=artifact_source,
        results_seen=results_seen,
        code_flows_seen=code_flows_seen,
        skipped_locations=skipped_locations,
    )


def _location_from_sarif(
    raw: object,
    project_root: Path,
) -> SecurityFlowLocation | None:
    if not isinstance(raw, dict):
        return None
    location = raw.get("location")
    if not isinstance(location, dict):
        return None
    physical = location.get("physicalLocation")
    if not isinstance(physical, dict):
        return None
    artifact = physical.get("artifactLocation")
    if not isinstance(artifact, dict):
        return None
    uri = _optional_text(artifact.get("uri"))
    if uri is None:
        return None
    file = _relative_artifact_uri(uri, project_root)
    if file is None:
        return None

    region = physical.get("region")
    line: int | None = None
    column: int | None = None
    if isinstance(region, dict):
        line = _positive_int(region.get("startLine"))
        column = _positive_int(region.get("startColumn"))

    logical = location.get("logicalLocations")
    symbol: str | None = None
    if isinstance(logical, list) and logical and isinstance(logical[0], dict):
        symbol = _optional_text(logical[0].get("fullyQualifiedName"))
        if symbol is None:
            symbol = _optional_text(logical[0].get("name"))

    return SecurityFlowLocation(file=file, line=line, column=column, symbol=symbol)


def _relative_artifact_uri(uri: str, project_root: Path) -> str | None:
    decoded = unquote(uri)
    # ``urlparse(r"C:\\repo\\file.py")`` treats ``C`` as a URI scheme.
    # Recognize drive-qualified Windows paths first so CodeQL SARIF produced
    # on Windows remains relative to the analyzed project.
    if _WINDOWS_DRIVE_PATH.match(decoded):
        return _relative_windows_artifact(decoded, str(project_root))

    parsed = urlparse(decoded)
    if parsed.scheme == "file":
        if _WINDOWS_DRIVE_PATH.match(parsed.path):
            return _relative_windows_artifact(parsed.path, str(project_root))
        candidate = Path(parsed.path)
    elif parsed.scheme:
        return None
    else:
        candidate = Path(decoded.replace("\\", "/"))

    if candidate.is_absolute():
        try:
            return candidate.resolve().relative_to(project_root).as_posix()
        except ValueError:
            return None
    if ".." in candidate.parts:
        return None
    normalized = candidate.as_posix().lstrip("./")
    return normalized or None


def _relative_windows_artifact(candidate_text: str, project_root_text: str) -> str | None:
    """Relativize a drive-qualified Windows path using Windows path rules."""

    # RFC 8089 file URIs encode a drive path as ``/C:/...``.
    if candidate_text.startswith("/"):
        candidate_text = candidate_text[1:]

    candidate = PureWindowsPath(candidate_text)
    project_root = PureWindowsPath(project_root_text)
    if not candidate.is_absolute() or not project_root.is_absolute():
        return None
    try:
        relative = candidate.relative_to(project_root)
    except ValueError:
        return None
    if not relative.parts or ".." in relative.parts:
        return None
    return PurePosixPath(*relative.parts).as_posix()


def _extract_cwes(result: dict[str, Any]) -> tuple[str, ...]:
    fragments: list[str] = []
    rule_id = _optional_text(result.get("ruleId"))
    if rule_id:
        fragments.append(rule_id)
    message = _message_text(result.get("message"))
    if message:
        fragments.append(message)
    properties = result.get("properties")
    if isinstance(properties, dict):
        tags = properties.get("tags", [])
        if isinstance(tags, list):
            fragments.extend(str(tag) for tag in tags)

    cwes: list[str] = []
    for fragment in fragments:
        for digits in _CWE_PATTERN.findall(fragment):
            cwe = f"CWE-{int(digits)}"
            if cwe not in cwes:
                cwes.append(cwe)
    return tuple(cwes)


def _message_text(value: object) -> str | None:
    if isinstance(value, dict):
        return _optional_text(value.get("text")) or _optional_text(value.get("markdown"))
    return None


def _optional_text(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    stripped = value.strip()
    return stripped or None


def _positive_int(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        return None
    return value


__all__ = ["SarifSecurityFlowProvider", "normalize_sarif"]
