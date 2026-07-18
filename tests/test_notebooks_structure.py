"""Static structure tests for committed notebooks (Story S6.3).

These tests do **not** execute the notebooks — they only validate that the
JSON is a well-formed nbformat 4 notebook, that the 9 protocol sections are
present (N0–N8 per ``v2/doc/rapport/guide-experimentation.tex`` §3), that
every Python cell compiles (after stripping shell ``!`` and magic ``%``
lines), and that no execution outputs leak into the commit.

Running notebooks for real requires LLM API keys + multi-GB datasets,
which we cannot provide in CI; manual execution in Colab covers that case
(cf. story acceptance criteria).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

NOTEBOOKS_DIR = Path(__file__).parent.parent / "notebooks"
PROTOCOLE_PATH = NOTEBOOKS_DIR / "protocole_experimental.ipynb"

SECTION_HEADER_RE = re.compile(r"^## Section (N\d+) —", re.MULTILINE)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _load_notebook(path: Path) -> dict:
    """Load a notebook as a parsed JSON dict, fail with a clear message."""
    if not path.exists():
        pytest.fail(f"Notebook not found: {path}")
    return json.loads(path.read_text(encoding="utf-8"))


def _cell_source(cell: dict) -> str:
    """Concatenate the ``source`` field — it may be a list or a string."""
    src = cell.get("source", "")
    if isinstance(src, list):
        return "".join(src)
    return src


def _strippable_python(source: str) -> str:
    """Strip Colab/IPython shell + magic lines so the rest can be ``compile``-d.

    Lines starting with ``!`` (shell) or ``%`` (magic) are not valid Python
    syntax — they are interpreted by IPython, not by the Python compiler.
    Replacing them with empty lines preserves line numbers in error messages.

    Shell commands written on multiple lines via backslash continuation
    (``!cmd \\\n    --flag``) are tracked: every continuation line is also
    stripped until a line that does not end with ``\\``.
    """
    cleaned: list[str] = []
    in_shell_continuation = False
    for line in source.splitlines():
        stripped = line.lstrip()
        is_shell_or_magic = stripped.startswith(("!", "%"))
        if in_shell_continuation or is_shell_or_magic:
            cleaned.append("")
            in_shell_continuation = line.rstrip().endswith("\\")
        else:
            cleaned.append(line)
            in_shell_continuation = False
    return "\n".join(cleaned)


def _code_cells(notebook: dict) -> list[dict]:
    return [c for c in notebook["cells"] if c.get("cell_type") == "code"]


def _markdown_cells(notebook: dict) -> list[dict]:
    return [c for c in notebook["cells"] if c.get("cell_type") == "markdown"]


def _section_indices(notebook: dict) -> dict[str, int]:
    """Return a mapping ``{"N0": 3, "N1": 9, ...}`` of cell index per section."""
    indices: dict[str, int] = {}
    for i, cell in enumerate(notebook["cells"]):
        if cell.get("cell_type") != "markdown":
            continue
        for match in SECTION_HEADER_RE.finditer(_cell_source(cell)):
            indices.setdefault(match.group(1), i)
    return indices


# ---------------------------------------------------------------------------
# Tests — protocole_experimental.ipynb
# ---------------------------------------------------------------------------


def test_protocole_is_valid_notebook_v4() -> None:
    nb = _load_notebook(PROTOCOLE_PATH)
    assert nb.get("nbformat") == 4, f"expected nbformat 4, got {nb.get('nbformat')}"
    assert isinstance(nb.get("cells"), list) and len(nb["cells"]) > 0
    for i, cell in enumerate(nb["cells"]):
        assert "cell_type" in cell, f"cell {i} missing cell_type"
        assert "source" in cell, f"cell {i} missing source"


def test_protocole_has_all_nine_sections() -> None:
    """Sections N0 through N8 must each have a ``## Section Nn — ...`` header."""
    nb = _load_notebook(PROTOCOLE_PATH)
    found = _section_indices(nb)
    expected = {f"N{i}" for i in range(9)}
    missing = expected - set(found)
    assert not missing, f"missing section markers: {sorted(missing)}"


def test_protocole_each_section_has_intro_md_and_at_least_one_code_cell() -> None:
    """Between two consecutive section markers, expect at least 1 code cell."""
    nb = _load_notebook(PROTOCOLE_PATH)
    cells = nb["cells"]
    indices = sorted(_section_indices(nb).items(), key=lambda kv: kv[1])
    # Build (section_name, start_idx, end_idx) windows.
    windows = []
    for i, (name, start) in enumerate(indices):
        end = indices[i + 1][1] if i + 1 < len(indices) else len(cells)
        windows.append((name, start, end))
    for name, start, end in windows:
        section_cells = cells[start:end]
        n_code = sum(1 for c in section_cells if c.get("cell_type") == "code")
        assert n_code >= 1, f"section {name} has no code cell"


def test_protocole_contains_pip_install_cell() -> None:
    nb = _load_notebook(PROTOCOLE_PATH)
    found = any(
        "pip install" in _cell_source(c) and "git+" in _cell_source(c)
        for c in _code_cells(nb)
    )
    assert found, "expected a code cell installing the package via 'pip install git+...'"


def test_protocole_contains_scan_invocation_cell() -> None:
    nb = _load_notebook(PROTOCOLE_PATH)
    found = any(
        "vulnchain scan" in _cell_source(c) and "py_simple" in _cell_source(c)
        for c in _code_cells(nb)
    )
    assert found, "expected a code cell invoking 'vulnchain scan ... py_simple'"


def test_protocole_contains_result_display_cell() -> None:
    nb = _load_notebook(PROTOCOLE_PATH)
    found = any("n5_demo.json" in _cell_source(c) for c in _code_cells(nb))
    assert found, "expected a code cell reading /tmp/n5_demo.json"


def test_protocole_n2_imports_vulnchain_datasets() -> None:
    """Section N2 must import schema/converters from vulnchain.datasets (S7.5).

    At least 3 code cells must use ``from vulnchain.datasets import ...``
    instead of redefining the schema or converters inline. Single source
    of truth — the inline definitions are forbidden after S7.5.
    """
    nb = _load_notebook(PROTOCOLE_PATH)
    n_imports = sum(
        1
        for c in _code_cells(nb)
        if "from vulnchain.datasets import" in _cell_source(c)
    )
    assert n_imports >= 3, (
        f"expected ≥ 3 cells importing from vulnchain.datasets; got {n_imports}"
    )


def test_protocole_python_cells_compile() -> None:
    """Every code cell must compile as Python (after stripping shell/magic)."""
    nb = _load_notebook(PROTOCOLE_PATH)
    for i, cell in enumerate(_code_cells(nb)):
        source = _cell_source(cell)
        cleaned = _strippable_python(source)
        try:
            compile(cleaned, f"<protocole code cell {i}>", "exec")
        except SyntaxError as exc:
            pytest.fail(
                f"Code cell {i} does not compile: {exc}\n"
                f"--- cleaned source ---\n{cleaned}"
            )


def _section_n4_code_sources(notebook: dict) -> list[str]:
    """Return the source of every code cell that lives in section N4."""
    cells = notebook["cells"]
    indices = sorted(_section_indices(notebook).items(), key=lambda kv: kv[1])
    n4_start = next((s for n, s in indices if n == "N4"), None)
    if n4_start is None:
        pytest.fail("section N4 not found in notebook")
    n4_end = next(
        (s for n, s in indices if s > n4_start), len(cells)
    )
    return [
        _cell_source(c)
        for c in cells[n4_start:n4_end]
        if c.get("cell_type") == "code"
    ]


def test_protocole_n4_uses_run_baseline_llm_isolated() -> None:
    """Section N4 must invoke ``run_baseline_llm_isolated`` (Story S9.4)."""
    nb = _load_notebook(PROTOCOLE_PATH)
    sources = _section_n4_code_sources(nb)
    assert any(
        "run_baseline_llm_isolated" in s for s in sources
    ), "expected ≥ 1 N4 code cell calling run_baseline_llm_isolated"


def test_protocole_n4_uses_run_baseline_llm_raw_context() -> None:
    """Section N4 must invoke ``run_baseline_llm_raw_context`` (Story S9.4)."""
    nb = _load_notebook(PROTOCOLE_PATH)
    sources = _section_n4_code_sources(nb)
    assert any(
        "run_baseline_llm_raw_context" in s for s in sources
    ), "expected ≥ 1 N4 code cell calling run_baseline_llm_raw_context"


def test_protocole_n4_uses_write_jsonl() -> None:
    """Section N4 must persist detections via ``write_jsonl`` (Annex B JSONL)."""
    nb = _load_notebook(PROTOCOLE_PATH)
    sources = _section_n4_code_sources(nb)
    assert any(
        "write_jsonl" in s for s in sources
    ), "expected ≥ 1 N4 code cell calling write_jsonl"


def test_protocole_n4_no_subprocess_run() -> None:
    """N4 must not shell out via subprocess — the helpers wrap LLM calls cleanly."""
    nb = _load_notebook(PROTOCOLE_PATH)
    for src in _section_n4_code_sources(nb):
        assert "subprocess.run" not in src, (
            "N4 code cell shells out via subprocess.run; expected to use "
            "run_baseline_llm_isolated / run_baseline_llm_raw_context instead"
        )


def test_protocole_n4_no_raw_model_dump_json() -> None:
    """N4 must not serialize via ``model_dump_json()`` — write_jsonl handles it."""
    nb = _load_notebook(PROTOCOLE_PATH)
    for src in _section_n4_code_sources(nb):
        assert "model_dump_json()" not in src, (
            "N4 code cell uses model_dump_json() directly; serialization must "
            "go through write_jsonl (S7.4) for the JSONL pipeline to stay uniform"
        )


def _section_n6_code_sources(notebook: dict) -> list[str]:
    """Return the source of every code cell that lives in section N6."""
    cells = notebook["cells"]
    indices = sorted(_section_indices(notebook).items(), key=lambda kv: kv[1])
    n6_start = next((s for n, s in indices if n == "N6"), None)
    if n6_start is None:
        pytest.fail("section N6 not found in notebook")
    n6_end = next((s for n, s in indices if s > n6_start), len(cells))
    return [
        _cell_source(c)
        for c in cells[n6_start:n6_end]
        if c.get("cell_type") == "code"
    ]


def test_protocole_n6_uses_compare_against_truth() -> None:
    """Section N6 must use ``compare_against_truth`` (S10.3) for matching."""
    nb = _load_notebook(PROTOCOLE_PATH)
    sources = _section_n6_code_sources(nb)
    assert any(
        "compare_against_truth" in s for s in sources
    ), "expected ≥ 1 N6 code cell calling compare_against_truth"


def test_protocole_n6_uses_mcnemar_test() -> None:
    """Section N6 must invoke ``mcnemar_test`` (Story S10.4)."""
    nb = _load_notebook(PROTOCOLE_PATH)
    sources = _section_n6_code_sources(nb)
    assert any(
        "mcnemar_test" in s for s in sources
    ), "expected ≥ 1 N6 code cell calling mcnemar_test"


def test_protocole_n6_uses_bootstrap_f1_ci() -> None:
    """Section N6 must invoke ``bootstrap_f1_ci`` (Story S10.5)."""
    nb = _load_notebook(PROTOCOLE_PATH)
    sources = _section_n6_code_sources(nb)
    assert any(
        "bootstrap_f1_ci" in s for s in sources
    ), "expected ≥ 1 N6 code cell calling bootstrap_f1_ci"


def test_protocole_n6_uses_run_vulnchain_or_final_report_helpers() -> None:
    """Section N6 must use VulnChain baseline helpers (S10.1 or S10.2)."""
    nb = _load_notebook(PROTOCOLE_PATH)
    sources = _section_n6_code_sources(nb)
    assert any(
        "run_vulnchain_baseline" in s or "final_report_to_detections" in s
        for s in sources
    ), "expected ≥ 1 N6 code cell using run_vulnchain_baseline or final_report_to_detections"


def test_protocole_n6_no_subprocess_run() -> None:
    """N6 must not shell out — every helper has a Python entry point."""
    nb = _load_notebook(PROTOCOLE_PATH)
    for src in _section_n6_code_sources(nb):
        assert "subprocess.run" not in src, (
            "N6 code cell shells out via subprocess.run; expected to use "
            "vulnchain.eval / vulnchain.baselines.* helpers instead"
        )


def test_protocole_n6_uses_aggregate_h2() -> None:
    """Section N6 must invoke ``aggregate_h2`` (Story S11.6)."""
    nb = _load_notebook(PROTOCOLE_PATH)
    sources = _section_n6_code_sources(nb)
    assert any(
        "aggregate_h2" in s for s in sources
    ), "expected ≥ 1 N6 code cell calling aggregate_h2"


def test_protocole_n6_uses_aggregate_h3() -> None:
    """Section N6 must invoke ``aggregate_h3`` (Story S11.6)."""
    nb = _load_notebook(PROTOCOLE_PATH)
    sources = _section_n6_code_sources(nb)
    assert any(
        "aggregate_h3" in s for s in sources
    ), "expected ≥ 1 N6 code cell calling aggregate_h3"


def test_protocole_n6_uses_status_annotation() -> None:
    """Section N6 must reference ``StatusAnnotation`` (S11.1) for H2 inputs."""
    nb = _load_notebook(PROTOCOLE_PATH)
    sources = _section_n6_code_sources(nb)
    assert any(
        "StatusAnnotation" in s for s in sources
    ), "expected ≥ 1 N6 code cell using StatusAnnotation"


def test_protocole_n6_uses_exploitability_annotation() -> None:
    """Section N6 must reference ``ExploitabilityAnnotation`` (S11.4) for H3."""
    nb = _load_notebook(PROTOCOLE_PATH)
    sources = _section_n6_code_sources(nb)
    assert any(
        "ExploitabilityAnnotation" in s for s in sources
    ), "expected ≥ 1 N6 code cell using ExploitabilityAnnotation"


def test_protocole_n6_metrics_summary_no_placeholder_h2_h3() -> None:
    """The metrics_summary.json cell must not use the Sprint 11 placeholder."""
    nb = _load_notebook(PROTOCOLE_PATH)
    for src in _section_n6_code_sources(nb):
        if "metrics_summary.json" not in src:
            continue
        # Sprint 10's placeholder string was '<Sprint 11 — ...>'; after S11.6
        # the cell must consume the real aggregate_h2 / aggregate_h3 results.
        assert "<Sprint 11" not in src, (
            "metrics_summary cell still contains the Sprint 11 placeholder; "
            "expected it to embed aggregate_h2/aggregate_h3 outputs"
        )


def _section_n7_code_sources(notebook: dict) -> list[str]:
    """Return the source of every code cell that lives in section N7."""
    cells = notebook["cells"]
    indices = sorted(_section_indices(notebook).items(), key=lambda kv: kv[1])
    n7_start_opt = next((s for n, s in indices if n == "N7"), None)
    if n7_start_opt is None:
        pytest.fail("section N7 not found in notebook")
        raise AssertionError  # for the type checker; pytest.fail already raised
    n7_start: int = n7_start_opt
    n7_end = next((s for n, s in indices if s > n7_start), len(cells))
    return [
        _cell_source(c)
        for c in cells[n7_start:n7_end]
        if c.get("cell_type") == "code"
    ]


def test_protocole_n7_imports_vulnchain_viz() -> None:
    """Section N7 must import the ``vulnchain.viz`` module (Sprint 12)."""
    nb = _load_notebook(PROTOCOLE_PATH)
    sources = _section_n7_code_sources(nb)
    assert any(
        "from vulnchain.viz import" in s for s in sources
    ), "expected ≥ 1 N7 code cell importing from vulnchain.viz"


def test_protocole_n7_uses_apply_theme() -> None:
    """Section N7 must call ``apply_theme()`` once for matplotlib config."""
    nb = _load_notebook(PROTOCOLE_PATH)
    sources = _section_n7_code_sources(nb)
    assert any("apply_theme()" in s for s in sources), (
        "expected ≥ 1 N7 code cell calling apply_theme()"
    )


def test_protocole_n7_has_live_and_stub_per_block() -> None:
    """Section N7 must contain 5 live démo cells + 5 stub Drive cells.

    Pattern mirroring N6 S11.6: each of the 5 figure blocks has one live
    demo (consumes ``MOCK_METRICS_SUMMARY``) and one stub gated on
    ``RUN_BATCH_CELLS`` writing to Drive.
    """
    nb = _load_notebook(PROTOCOLE_PATH)
    sources = _section_n7_code_sources(nb)
    n_live = sum(1 for s in sources if "MOCK_METRICS_SUMMARY" in s)
    n_stub = sum(1 for s in sources if "if RUN_BATCH_CELLS" in s)
    assert n_live >= 5, f"expected ≥ 5 live N7 cells, got {n_live}"
    assert n_stub >= 5, f"expected ≥ 5 stub N7 cells, got {n_stub}"


def test_protocole_n7_no_implicit_dataframes() -> None:
    """N7 must not reference the old implicit DataFrames from the Sprint 11 stubs.

    Names like ``df_f1``, ``E_data``, ``E_components`` were bare module-level
    names in the old inline pseudo-code; Sprint 12 replaces them with explicit
    construction from the metrics summary.
    """
    nb = _load_notebook(PROTOCOLE_PATH)
    # Look for the bare-identifier usages from the old stubs (with attribute or
    # call follow-up so we don't false-positive on dict-key strings).
    forbidden = (
        "df_f1.set_index",
        "df_f1[",
        "E_data,",
        "E_components.plot",
        "propagation_depths.plot",
        "status_counts.plot.pie",
    )
    for src in _section_n7_code_sources(nb):
        for name in forbidden:
            assert name not in src, (
                f"N7 still references obsolete inline pattern {name!r}; "
                "Sprint 12 should construct DataFrames explicitly"
            )


def test_protocole_n7_uses_save_figure_in_stubs() -> None:
    """Stub Drive cells must call ``save_figure`` for double-format export."""
    nb = _load_notebook(PROTOCOLE_PATH)
    sources = _section_n7_code_sources(nb)
    stub_sources = [s for s in sources if "if RUN_BATCH_CELLS" in s]
    assert any("save_figure" in s for s in stub_sources), (
        "expected ≥ 1 N7 stub cell calling save_figure"
    )


def test_protocole_has_no_committed_outputs() -> None:
    """Notebook commits should be clean: no captured outputs, no execution_count."""
    nb = _load_notebook(PROTOCOLE_PATH)
    for i, cell in enumerate(_code_cells(nb)):
        outputs = cell.get("outputs", [])
        assert outputs == [], (
            f"code cell {i} has {len(outputs)} committed output(s); "
            "run 'Restart & clear outputs' before committing"
        )
        assert cell.get("execution_count") is None, (
            f"code cell {i} has execution_count={cell.get('execution_count')}; "
            "expected None on a clean commit"
        )
