"""Tests for viz.ground_truth_graph (Story — graphe des vulns du GT)."""

from __future__ import annotations

from pathlib import Path

import matplotlib.pyplot as plt
import pytest

from vulnchain.agents.models import (
    DetailedVulnerability,
    FinalReport,
    Severity,
    Summary,
)
from vulnchain.eval.test_data_ground_truth import TestDataGroundTruth, TestDataVuln
from vulnchain.parser.models import (
    Edge,
    FileNode,
    Language,
    ProjectGraph,
    StronglyConnectedComponent,
)
from vulnchain.viz import apply_theme, plot_code_graph_with_ground_truth


@pytest.fixture(autouse=True)
def _theme():
    apply_theme()
    yield
    plt.close("all")


def _file_node(rel: str) -> FileNode:
    return FileNode(
        path=Path("/tmp") / rel,
        relative_path=rel,
        language=Language.PYTHON,
        size_bytes=10,
        sha256="a" * 64,
    )


def _toy_graph() -> ProjectGraph:
    """3 fichiers : api.py → service.py → utils.py."""
    api = _file_node("api.py")
    service = _file_node("service.py")
    utils = _file_node("utils.py")
    return ProjectGraph(
        files=[api, service, utils],
        nodes=[api, service, utils],
        edges=[
            Edge(source="api.py", target="service.py"),
            Edge(source="service.py", target="utils.py"),
        ],
        topo_order=("utils.py", "service.py", "api.py"),
        cycles=tuple[StronglyConnectedComponent, ...](),
        unresolved=tuple(),
        projection={"api.py": "api.py", "service.py": "service.py", "utils.py": "utils.py"},
        root=Path("/tmp/webapp_demo"),
    )


def _toy_ground_truth() -> TestDataGroundTruth:
    """GT : 1 vuln H1 sur api.py (CWE-352) + 1 chaîne H2 utils.py → service.py."""
    return TestDataGroundTruth(
        project="webapp_demo",
        source_url="https://example.com/demo",
        stack=("Python", "Flask"),
        vulns=(
            TestDataVuln(
                id="V01-csrf",
                name="Missing CSRF token",
                category="A05:2021",
                cwes=("CWE-352",),
                severity="medium",
                files=("webapp_demo/api.py",),
                h1=True,
                h2=False,
                h3=False,
            ),
            TestDataVuln(
                id="V02-sql-chain",
                name="SQL injection through utils helper",
                category="A03:2021",
                cwes=("CWE-89",),
                severity="high",
                files=(
                    "webapp_demo/utils.py",
                    "webapp_demo/service.py",
                ),
                h1=True,
                h2=True,
                h3=False,
            ),
        ),
    )


def _toy_final_report(detected_files: list[str]) -> FinalReport:
    detailed = [
        DetailedVulnerability(
            id=f"cwe-89-{f.replace('/', '_')}-10",
            cwe_id="CWE-89",
            cwe_name="SQL Injection",
            severity=Severity.HIGH,
            source_file=f,
            line=10,
            description="SQL injection vulnerability detected by the agent.",
            propagation_paths=tuple(),
            verification_procedure=tuple(),
            remediation="Use parameterised queries.",
        )
        for f in detected_files
    ]
    return FinalReport(
        project_name="demo",
        summary=Summary(
            total_vulnerabilities=len(detailed),
            by_severity={"high": len(detailed)},
            by_cwe={"CWE-89": len(detailed)},
        ),
        detailed_vulnerabilities=detailed,
    )


def test_descriptive_mode_returns_axes() -> None:
    """Without a FinalReport, the figure is purely descriptive of the GT."""
    graph = _toy_graph()
    gt = _toy_ground_truth()
    ax = plot_code_graph_with_ground_truth(graph, gt)
    assert ax is not None
    title = ax.get_title()
    assert "Ground truth" in title
    assert "H1" in title and "H2" in title


def test_with_detection_reports_tp_fn_fp(tmp_path: Path) -> None:
    """When a FinalReport is supplied, the title carries TP/FN/FP counts."""
    graph = _toy_graph()
    gt = _toy_ground_truth()
    # VC detected utils.py (TP) and an extra api.py (FP — GT has CSRF here but
    # we used CWE-89 in the detection). FN = service.py (in GT but not detected).
    # Note: the file-level matching ignores CWE: api.py is in the GT (CSRF),
    # so detecting it = TP at the file granularity. Final tally: 2 TP, 1 FN, 0 FP.
    final = _toy_final_report(detected_files=["utils.py", "api.py"])
    ax = plot_code_graph_with_ground_truth(graph, gt, final_report=final)
    title = ax.get_title()
    assert "VulnChain" in title
    assert "2 TP" in title
    assert "1 FN" in title  # service.py is in GT but undetected


def test_output_saves_png_and_svg(tmp_path: Path) -> None:
    graph = _toy_graph()
    gt = _toy_ground_truth()
    out = tmp_path / "figures" / "gt_graph"
    out.parent.mkdir(parents=True)
    plot_code_graph_with_ground_truth(graph, gt, output_path=out)
    assert out.with_suffix(".png").exists()
    assert out.with_suffix(".svg").exists()


def test_legend_includes_gt_markers() -> None:
    """The legend always mentions the H1 / H2 / chain markers."""
    graph = _toy_graph()
    gt = _toy_ground_truth()
    ax = plot_code_graph_with_ground_truth(graph, gt)
    legend = ax.get_legend()
    assert legend is not None
    texts = [t.get_text() for t in legend.get_texts()]
    assert any("H1" in t for t in texts)
    assert any("H2" in t for t in texts)
    assert any("chaîne" in t.lower() or "chain" in t.lower() for t in texts)
