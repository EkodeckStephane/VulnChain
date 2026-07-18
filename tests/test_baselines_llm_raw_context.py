"""Tests for vulnchain.baselines.llm.raw_context (Story S9.3)."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from vulnchain.agents.models import (
    LocalReport,
    ReportStatus,
    Severity,
    Vulnerability,
)
from vulnchain.baselines.llm import run_baseline_llm_raw_context
from vulnchain.baselines.llm.raw_context import (
    _build_augmented_code,
    _filter_target_vulns,
    _resolve_dep_paths,
)
from vulnchain.datasets import Tool
from vulnchain.parser.models import (
    Edge,
    FileNode,
    Language,
    ProjectGraph,
    SuperNode,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _touch(path: Path, content: str = "") -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _make_vuln(*, line: int = 5, cwe_id: str = "CWE-89") -> Vulnerability:
    return Vulnerability(
        line=line,
        cwe_id=cwe_id,
        cwe_name="SQL Injection",
        severity=Severity.HIGH,
        description="Tainted input flows into cursor.execute().",
        code_snippet="cursor.execute(query)",
        confidence=0.9,
    )


def _make_local_report(
    *,
    file_path: str = "src/api.py",
    vulns: list[Vulnerability] | None = None,
    status: ReportStatus = ReportStatus.SUCCESS,
    error: str | None = None,
) -> LocalReport:
    return LocalReport(
        file_path=file_path,
        vulnerabilities=vulns or [],
        status=status,
        error=error,
    )


def _make_file_node(rel: str) -> FileNode:
    return FileNode(
        path=Path(f"/abs/{rel}"),
        relative_path=rel,
        language=Language.PYTHON,
        size_bytes=0,
        sha256="0" * 64,
    )


def _make_super_node(super_id: str, members: tuple[str, ...]) -> SuperNode:
    return SuperNode(
        super_id=super_id, members=members, language=Language.PYTHON
    )


def _make_graph(
    *,
    nodes: list,
    edges: list[tuple[str, str]],
    projection: dict[str, str] | None = None,
) -> ProjectGraph:
    """Build a minimal valid ProjectGraph for tests.

    The default projection maps every FileNode's relative_path to its
    own node_id (the identity), and every SuperNode's members to the
    super_id. Override via the ``projection`` kwarg.
    """
    if projection is None:
        projection = {}
        for n in nodes:
            if isinstance(n, FileNode):
                projection[n.relative_path] = n.node_id
            else:
                for m in n.members:
                    projection[m] = n.node_id
    return ProjectGraph(
        root=Path("/abs"),
        files=[n for n in nodes if isinstance(n, FileNode)],
        nodes=nodes,
        edges=[Edge(source=s, target=t) for s, t in edges],
        topo_order=[n.node_id for n in nodes],
        cycles=[],
        unresolved=[],
        projection=projection,
    )


def _stub_client() -> MagicMock:
    return MagicMock(name="LLMClient")


# ===========================================================================
# _build_augmented_code
# ===========================================================================


def test_augmented_code_no_deps_just_target_with_marker() -> None:
    text, n_lines = _build_augmented_code(
        "api.py", "x = 1\ny = 2\n", [], max_total_chars=10_000
    )
    assert text.startswith("# === TARGET FILE: api.py ===\n")
    assert "x = 1" in text
    assert "DEPENDENCY" not in text
    assert n_lines == 3  # marker + 2 lines of code


def test_augmented_code_with_two_deps_includes_both_markers() -> None:
    deps = [("utils.py", "u = 1\n"), ("helpers.py", "h = 2\n")]
    text, _ = _build_augmented_code(
        "api.py", "x = 1\n", deps, max_total_chars=10_000
    )
    assert "# === TARGET FILE: api.py ===" in text
    assert "# === DEPENDENCY: utils.py ===" in text
    assert "# === DEPENDENCY: helpers.py ===" in text
    assert text.index("utils.py") < text.index("helpers.py")


def test_augmented_code_returns_target_line_count() -> None:
    target_code = "a = 1\nb = 2\nc = 3\nd = 4\n"  # 4 lines
    text, n_lines = _build_augmented_code(
        "f.py", target_code, [], max_total_chars=10_000
    )
    # Marker (1 line) + 4 lines of code = 5
    assert n_lines == 5


def test_augmented_code_target_line_count_no_trailing_newline() -> None:
    target_code = "a = 1\nb = 2"  # 2 lines, no final \n
    _, n_lines = _build_augmented_code(
        "f.py", target_code, [], max_total_chars=10_000
    )
    # marker (1) + "a = 1" (2) + "b = 2" (3) — without trailing newline
    assert n_lines == 3


def test_augmented_code_drops_late_deps_when_over_budget() -> None:
    deps = [
        ("d1.py", "x" * 1000),
        ("d2.py", "x" * 1000),
        ("d3.py", "x" * 1000),
    ]
    with pytest.warns(UserWarning, match="dropped 2 dependency"):
        text, _ = _build_augmented_code(
            "f.py", "tgt = 1\n", deps, max_total_chars=1500
        )
    assert "d1.py" in text
    assert "d2.py" not in text
    assert "d3.py" not in text


def test_augmented_code_preserves_target_intact_when_clipping() -> None:
    deps = [("big.py", "x" * 100_000)]
    target_code = "tgt = 1\n"
    with pytest.warns(UserWarning):
        text, _ = _build_augmented_code(
            "f.py", target_code, deps, max_total_chars=200
        )
    assert "tgt = 1" in text  # target intact
    assert "big.py" not in text


# ===========================================================================
# _filter_target_vulns
# ===========================================================================


def test_filter_keeps_vulns_within_target_portion() -> None:
    report = _make_local_report(vulns=[_make_vuln(line=15)])
    out = _filter_target_vulns(report, target_line_count=20)
    assert [v.line for v in out.vulnerabilities] == [15]


def test_filter_drops_vulns_in_dep_portion() -> None:
    report = _make_local_report(
        vulns=[_make_vuln(line=10), _make_vuln(line=50)]
    )
    out = _filter_target_vulns(report, target_line_count=20)
    assert [v.line for v in out.vulnerabilities] == [10]


def test_filter_returns_empty_vulns_when_all_in_dep_portion() -> None:
    report = _make_local_report(
        vulns=[_make_vuln(line=50), _make_vuln(line=60)]
    )
    out = _filter_target_vulns(report, target_line_count=20)
    assert out.vulnerabilities == []
    assert out.status is ReportStatus.SUCCESS


def test_filter_passes_through_error_status() -> None:
    report = _make_local_report(status=ReportStatus.ERROR, error="boom")
    out = _filter_target_vulns(report, target_line_count=20)
    assert out is report  # short-circuit, no copy


def test_filter_returns_same_instance_when_nothing_dropped() -> None:
    report = _make_local_report(vulns=[_make_vuln(line=5)])
    out = _filter_target_vulns(report, target_line_count=20)
    assert out is report  # zero changes → same object


# ===========================================================================
# _resolve_dep_paths
# ===========================================================================


def test_resolve_dep_paths_target_not_in_graph_returns_empty() -> None:
    g = _make_graph(
        nodes=[_make_file_node("a.py")],
        edges=[],
    )
    assert _resolve_dep_paths(g, "missing.py") == []


def test_resolve_dep_paths_target_with_no_out_edges_returns_empty() -> None:
    g = _make_graph(
        nodes=[_make_file_node("leaf.py")],
        edges=[],
    )
    assert _resolve_dep_paths(g, "leaf.py") == []


def test_resolve_dep_paths_returns_relative_paths_of_direct_deps() -> None:
    g = _make_graph(
        nodes=[
            _make_file_node("api.py"),
            _make_file_node("utils.py"),
            _make_file_node("helpers.py"),
        ],
        edges=[("api.py", "utils.py"), ("api.py", "helpers.py")],
    )
    assert _resolve_dep_paths(g, "api.py") == ["utils.py", "helpers.py"]


def test_resolve_dep_paths_handles_super_node() -> None:
    """A dep that is a SuperNode contributes all its members."""
    super_node = _make_super_node("scc#0", ("a.py", "b.py"))
    file_node = _make_file_node("entry.py")
    g = _make_graph(
        nodes=[file_node, super_node],
        edges=[("entry.py", "scc#0")],
    )
    assert _resolve_dep_paths(g, "entry.py") == ["a.py", "b.py"]


# ===========================================================================
# run_baseline_llm_raw_context — dispatch and invocations
# ===========================================================================


def _setup_two_file_project(tmp_path: Path) -> ProjectGraph:
    """Create api.py + utils.py, return graph with api → utils edge."""
    _touch(tmp_path / "api.py", "import utils\nx = 1\n")
    _touch(tmp_path / "utils.py", "u = 1\n")
    return _make_graph(
        nodes=[_make_file_node("api.py"), _make_file_node("utils.py")],
        edges=[("api.py", "utils.py")],
    )


def test_runner_calls_parser_once_per_invocation(tmp_path: Path) -> None:
    g = _setup_two_file_project(tmp_path)
    with patch(
        "vulnchain.baselines.llm.raw_context.run_parser", return_value=g
    ) as parser_m, patch(
        "vulnchain.baselines.llm.raw_context.AnalyzerAgent"
    ) as agent_cls:
        agent_cls.return_value.analyze.return_value = _make_local_report()
        run_baseline_llm_raw_context(
            tmp_path, project_id="proj", clients=[_stub_client()]
        )
    assert parser_m.call_count == 1


def test_runner_calls_analyzer_once_per_target_file(tmp_path: Path) -> None:
    g = _setup_two_file_project(tmp_path)
    with patch(
        "vulnchain.baselines.llm.raw_context.run_parser", return_value=g
    ), patch(
        "vulnchain.baselines.llm.raw_context.AnalyzerAgent"
    ) as agent_cls:
        agent_cls.return_value.analyze.return_value = _make_local_report()
        run_baseline_llm_raw_context(
            tmp_path, project_id="proj", clients=[_stub_client()]
        )
    assert agent_cls.return_value.analyze.call_count == 2


def test_runner_passes_augmented_code_when_deps_exist(tmp_path: Path) -> None:
    g = _setup_two_file_project(tmp_path)
    captured: dict[str, str] = {}

    def fake_analyze(rel_path: str, code: str) -> LocalReport:
        captured[rel_path] = code
        return _make_local_report(file_path=rel_path)

    with patch(
        "vulnchain.baselines.llm.raw_context.run_parser", return_value=g
    ), patch(
        "vulnchain.baselines.llm.raw_context.AnalyzerAgent"
    ) as agent_cls:
        agent_cls.return_value.analyze.side_effect = fake_analyze
        run_baseline_llm_raw_context(
            tmp_path, project_id="proj", clients=[_stub_client()]
        )
    assert "# === TARGET FILE: api.py ===" in captured["api.py"]
    assert "# === DEPENDENCY: utils.py ===" in captured["api.py"]
    assert "u = 1" in captured["api.py"]
    # utils.py is a leaf — no DEP marker
    assert "DEPENDENCY" not in captured["utils.py"]


def test_runner_passes_target_only_when_no_deps_in_graph(
    tmp_path: Path,
) -> None:
    _touch(tmp_path / "leaf.py", "x = 1\n")
    g = _make_graph(nodes=[_make_file_node("leaf.py")], edges=[])
    captured: dict[str, str] = {}

    def fake_analyze(rel_path: str, code: str) -> LocalReport:
        captured[rel_path] = code
        return _make_local_report(file_path=rel_path)

    with patch(
        "vulnchain.baselines.llm.raw_context.run_parser", return_value=g
    ), patch(
        "vulnchain.baselines.llm.raw_context.AnalyzerAgent"
    ) as agent_cls:
        agent_cls.return_value.analyze.side_effect = fake_analyze
        run_baseline_llm_raw_context(
            tmp_path, project_id="proj", clients=[_stub_client()]
        )
    assert "# === TARGET FILE: leaf.py ===" in captured["leaf.py"]
    assert "DEPENDENCY" not in captured["leaf.py"]


def test_runner_assigns_tool_llm_raw_context(tmp_path: Path) -> None:
    g = _setup_two_file_project(tmp_path)
    with patch(
        "vulnchain.baselines.llm.raw_context.run_parser", return_value=g
    ), patch(
        "vulnchain.baselines.llm.raw_context.AnalyzerAgent"
    ) as agent_cls:
        # Each file produces 1 vuln on line 2 (within target_line_count=3)
        agent_cls.return_value.analyze.return_value = _make_local_report(
            vulns=[_make_vuln(line=2)]
        )
        out = run_baseline_llm_raw_context(
            tmp_path, project_id="proj", clients=[_stub_client()]
        )
    assert out
    assert all(d.tool is Tool.LLM_RAW_CONTEXT for d in out)


def test_runner_filters_vulns_in_dep_portion(tmp_path: Path) -> None:
    g = _setup_two_file_project(tmp_path)
    # Target = api.py (2 lines + marker = 3 lines).
    # Vuln at line 2 → kept; vuln at line 50 → in dep portion → dropped.

    def fake_analyze(rel_path: str, code: str) -> LocalReport:
        if rel_path == "api.py":
            return _make_local_report(
                file_path=rel_path,
                vulns=[_make_vuln(line=2), _make_vuln(line=50)],
            )
        return _make_local_report(file_path=rel_path)

    with patch(
        "vulnchain.baselines.llm.raw_context.run_parser", return_value=g
    ), patch(
        "vulnchain.baselines.llm.raw_context.AnalyzerAgent"
    ) as agent_cls:
        agent_cls.return_value.analyze.side_effect = fake_analyze
        out = run_baseline_llm_raw_context(
            tmp_path, project_id="proj", clients=[_stub_client()]
        )
    api_dets = [d for d in out if d.file_path == "api.py"]
    assert len(api_dets) == 1
    assert api_dets[0].line_start == 2


def test_runner_overrides_file_path_to_target(tmp_path: Path) -> None:
    """Even if Analyzer returns a different file_path, detections point at target."""
    g = _setup_two_file_project(tmp_path)

    def fake_analyze(rel_path: str, code: str) -> LocalReport:
        # Fake a slightly bogus file_path on the LocalReport to verify override.
        return _make_local_report(
            file_path="totally/wrong.py", vulns=[_make_vuln(line=2)]
        )

    with patch(
        "vulnchain.baselines.llm.raw_context.run_parser", return_value=g
    ), patch(
        "vulnchain.baselines.llm.raw_context.AnalyzerAgent"
    ) as agent_cls:
        agent_cls.return_value.analyze.side_effect = fake_analyze
        out = run_baseline_llm_raw_context(
            tmp_path, project_id="proj", clients=[_stub_client()]
        )
    file_paths = {d.file_path for d in out}
    assert file_paths <= {"api.py", "utils.py"}
    assert "totally/wrong.py" not in file_paths


def test_runner_skips_dep_file_not_on_disk(tmp_path: Path) -> None:
    """Graph references utils.py but the file has been deleted from FS."""
    _touch(tmp_path / "api.py", "x = 1\n")
    # utils.py NOT created on disk
    g = _make_graph(
        nodes=[_make_file_node("api.py"), _make_file_node("utils.py")],
        edges=[("api.py", "utils.py")],
    )
    captured: dict[str, str] = {}

    def fake_analyze(rel_path: str, code: str) -> LocalReport:
        captured[rel_path] = code
        return _make_local_report(file_path=rel_path)

    with patch(
        "vulnchain.baselines.llm.raw_context.run_parser", return_value=g
    ), patch(
        "vulnchain.baselines.llm.raw_context.AnalyzerAgent"
    ) as agent_cls:
        agent_cls.return_value.analyze.side_effect = fake_analyze
        run_baseline_llm_raw_context(
            tmp_path, project_id="proj", clients=[_stub_client()]
        )
    # api.py was analysed; utils.py marker should NOT be present (skip silently).
    assert "DEPENDENCY: utils.py" not in captured["api.py"]


# ---------------------------------------------------------------------------
# Error handling
# ---------------------------------------------------------------------------


def test_runner_raises_on_parser_failure_in_raise_mode(tmp_path: Path) -> None:
    _touch(tmp_path / "a.py", "x = 1\n")
    with patch(
        "vulnchain.baselines.llm.raw_context.run_parser",
        side_effect=RuntimeError("parser broke"),
    ), patch(
        "vulnchain.baselines.llm.raw_context.AnalyzerAgent"
    ), pytest.raises(RuntimeError, match="parser broke"):
        run_baseline_llm_raw_context(
            tmp_path, project_id="proj", clients=[_stub_client()]
        )


def test_runner_skips_parser_failure_and_falls_back_to_isolated(
    tmp_path: Path,
) -> None:
    _touch(tmp_path / "a.py", "x = 1\n")
    _touch(tmp_path / "b.py", "y = 1\n")
    captured: dict[str, str] = {}

    def fake_analyze(rel_path: str, code: str) -> LocalReport:
        captured[rel_path] = code
        return _make_local_report(file_path=rel_path)

    with patch(
        "vulnchain.baselines.llm.raw_context.run_parser",
        side_effect=RuntimeError("parser broke"),
    ), patch(
        "vulnchain.baselines.llm.raw_context.AnalyzerAgent"
    ) as agent_cls:
        agent_cls.return_value.analyze.side_effect = fake_analyze
        with pytest.warns(UserWarning, match="parser broke"):
            run_baseline_llm_raw_context(
                tmp_path,
                project_id="proj",
                clients=[_stub_client()],
                on_error="skip",
            )
    # No DEPENDENCY markers because parser failed → no graph
    for code in captured.values():
        assert "DEPENDENCY" not in code


def test_runner_raises_on_analyzer_error_in_raise_mode(tmp_path: Path) -> None:
    g = _setup_two_file_project(tmp_path)
    with patch(
        "vulnchain.baselines.llm.raw_context.run_parser", return_value=g
    ), patch(
        "vulnchain.baselines.llm.raw_context.AnalyzerAgent"
    ) as agent_cls:
        agent_cls.return_value.analyze.return_value = _make_local_report(
            status=ReportStatus.ERROR, error="quota"
        )
        with pytest.raises(RuntimeError, match="quota"):
            run_baseline_llm_raw_context(
                tmp_path, project_id="proj", clients=[_stub_client()]
            )


def test_runner_skips_analyzer_error_in_skip_mode(tmp_path: Path) -> None:
    g = _setup_two_file_project(tmp_path)
    bad = _make_local_report(status=ReportStatus.ERROR, error="boom")
    good = _make_local_report(vulns=[_make_vuln(line=2)])

    def fake_analyze(rel_path: str, code: str) -> LocalReport:
        return bad if rel_path == "api.py" else good

    with patch(
        "vulnchain.baselines.llm.raw_context.run_parser", return_value=g
    ), patch(
        "vulnchain.baselines.llm.raw_context.AnalyzerAgent"
    ) as agent_cls:
        agent_cls.return_value.analyze.side_effect = fake_analyze
        with pytest.warns(UserWarning, match="api.py"):
            out = run_baseline_llm_raw_context(
                tmp_path,
                project_id="proj",
                clients=[_stub_client()],
                on_error="skip",
            )
    # Only utils.py contributed
    assert {d.file_path for d in out} == {"utils.py"}


# ---------------------------------------------------------------------------
# Argument validation
# ---------------------------------------------------------------------------


def test_runner_raises_when_project_path_missing(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="must be an existing directory"):
        run_baseline_llm_raw_context(
            tmp_path / "nope", project_id="proj", clients=[_stub_client()]
        )


def test_runner_passes_cache_counter_and_retries_to_agent(
    tmp_path: Path,
) -> None:
    g = _setup_two_file_project(tmp_path)
    fake_cache = MagicMock(name="DiskCache")
    fake_counter = MagicMock(name="TokenCounter")
    clients = [_stub_client()]
    with patch(
        "vulnchain.baselines.llm.raw_context.run_parser", return_value=g
    ), patch(
        "vulnchain.baselines.llm.raw_context.AnalyzerAgent"
    ) as agent_cls:
        agent_cls.return_value.analyze.return_value = _make_local_report()
        run_baseline_llm_raw_context(
            tmp_path,
            project_id="proj",
            clients=clients,
            cache=fake_cache,
            counter=fake_counter,
            max_retries=4,
        )
    agent_cls.assert_called_once_with(
        clients=clients,
        cache=fake_cache,
        counter=fake_counter,
        max_retries=4,
    )
