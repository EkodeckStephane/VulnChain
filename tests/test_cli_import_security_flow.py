"""CLI coverage for the V14 external security-flow adapter."""

from __future__ import annotations

import json
from pathlib import Path

from click.testing import CliRunner

from vulnchain.cli import main
from vulnchain.security_flow import SecurityFlowGraph


def _write_sarif(path: Path) -> None:
    payload = {
        "version": "2.1.0",
        "runs": [
            {
                "results": [
                    {
                        "ruleId": "js/xss",
                        "properties": {"tags": ["external/cwe/cwe-079"]},
                        "codeFlows": [
                            {
                                "threadFlows": [
                                    {
                                        "locations": [
                                            {
                                                "location": {
                                                    "physicalLocation": {
                                                        "artifactLocation": {"uri": "routes.js"},
                                                        "region": {"startLine": 3},
                                                    }
                                                }
                                            },
                                            {
                                                "location": {
                                                    "physicalLocation": {
                                                        "artifactLocation": {"uri": "views.js"},
                                                        "region": {"startLine": 9},
                                                    }
                                                }
                                            },
                                        ]
                                    }
                                ]
                            }
                        ],
                    }
                ]
            }
        ],
    }
    path.write_text(json.dumps(payload), encoding="utf-8")


def test_import_security_flow_writes_valid_normalized_json(tmp_path: Path) -> None:
    sarif = tmp_path / "codeql.sarif"
    output = tmp_path / "security-flow.json"
    _write_sarif(sarif)

    result = CliRunner().invoke(
        main,
        [
            "import-security-flow",
            str(sarif),
            "--project-root",
            str(tmp_path),
            "--output",
            str(output),
        ],
    )

    assert result.exit_code == 0, result.output
    graph = SecurityFlowGraph.model_validate_json(output.read_text(encoding="utf-8"))
    assert len(graph.edges) == 1
    assert graph.edges[0].cwe_ids == ("CWE-79",)


def test_import_security_flow_summary_exposes_audit_counters(tmp_path: Path) -> None:
    sarif = tmp_path / "codeql.sarif"
    _write_sarif(sarif)

    result = CliRunner().invoke(
        main,
        [
            "import-security-flow",
            str(sarif),
            "--project-root",
            str(tmp_path),
            "--summary",
        ],
    )

    assert result.exit_code == 0, result.output
    assert "1 results" in result.output
    assert "1 code flows" in result.output
    assert "1 inter-file edges" in result.output
