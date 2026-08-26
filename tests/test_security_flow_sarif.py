"""Tests for persisted CodeQL/SARIF path normalization."""

from __future__ import annotations

from pathlib import Path

import pytest

from vulnchain.security_flow import SecurityEdgeKind, normalize_sarif
from vulnchain.security_flow.sarif import _relative_windows_artifact


def _sarif_payload() -> dict:
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "CodeQL"}},
                "results": [
                    {
                        "ruleId": "py/sql-injection",
                        "message": {"text": "User-controlled data reaches SQL."},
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
                                                        "region": {"startLine": 5, "startColumn": 3},
                                                    },
                                                    "logicalLocations": [
                                                        {"fullyQualifiedName": "api.read_id"}
                                                    ],
                                                }
                                            },
                                            {
                                                "location": {
                                                    "physicalLocation": {
                                                        "artifactLocation": {"uri": "src/service.py"},
                                                        "region": {"startLine": 10},
                                                    }
                                                }
                                            },
                                            {
                                                "location": {
                                                    "physicalLocation": {
                                                        "artifactLocation": {"uri": "src/db.py"},
                                                        "region": {"startLine": 21},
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


def test_normalize_sarif_emits_consecutive_typed_edges(tmp_path: Path) -> None:
    graph = normalize_sarif(_sarif_payload(), project_root=tmp_path)

    assert graph.provider == "codeql"
    assert graph.results_seen == 1
    assert graph.code_flows_seen == 1
    assert len(graph.edges) == 2
    assert len(graph.inter_file_edges) == 2
    assert graph.edges[0].kind is SecurityEdgeKind.TAINT
    assert graph.edges[0].source.file == "src/api.py"
    assert graph.edges[0].target.file == "src/service.py"
    assert graph.edges[0].cwe_ids == ("CWE-89",)
    assert graph.edges[0].source.symbol == "api.read_id"


def test_normalize_sarif_skips_external_and_malformed_locations(tmp_path: Path) -> None:
    payload = _sarif_payload()
    locations = payload["runs"][0]["results"][0]["codeFlows"][0]["threadFlows"][0][
        "locations"
    ]
    locations.insert(
        1,
        {
            "location": {
                "physicalLocation": {
                    "artifactLocation": {"uri": "https://example.org/external.py"}
                }
            }
        },
    )
    locations.insert(2, {"location": {}})

    graph = normalize_sarif(payload, project_root=tmp_path)

    assert graph.skipped_locations == 2
    assert len(graph.edges) == 2


def test_normalize_sarif_maps_absolute_project_paths(tmp_path: Path) -> None:
    payload = _sarif_payload()
    location = payload["runs"][0]["results"][0]["codeFlows"][0]["threadFlows"][0][
        "locations"
    ][0]
    location["location"]["physicalLocation"]["artifactLocation"]["uri"] = str(
        tmp_path / "src" / "api.py"
    )

    graph = normalize_sarif(payload, project_root=tmp_path)

    assert graph.edges[0].source.file == "src/api.py"


@pytest.mark.parametrize(
    "candidate",
    [
        r"C:\work\VulnChain\src\api.py",
        "/C:/work/VulnChain/src/api.py",
    ],
)
def test_relative_windows_artifact_maps_drive_paths(candidate: str) -> None:
    assert (
        _relative_windows_artifact(candidate, r"C:\work\VulnChain")
        == "src/api.py"
    )


def test_relative_windows_artifact_rejects_external_drive_path() -> None:
    assert (
        _relative_windows_artifact(
            r"C:\work\external\api.py",
            r"C:\work\VulnChain",
        )
        is None
    )


def test_normalize_sarif_rejects_empty_runs(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="at least one run"):
        normalize_sarif({"version": "2.1.0", "runs": []}, project_root=tmp_path)


def test_normalize_sarif_rejects_failed_invocation(tmp_path: Path) -> None:
    payload = _sarif_payload()
    payload["runs"][0]["invocations"] = [{"executionSuccessful": False}]

    with pytest.raises(ValueError, match="unsuccessful analysis invocation"):
        normalize_sarif(payload, project_root=tmp_path)
