"""SAST orchestrator (Story S8.4).

:func:`run_all_sast` glues together the three SAST wrappers (Bandit,
Semgrep, ESLint security) and dispatches them according to the
languages actually present in the project tree:

* a Python file is found → Bandit + Semgrep,
* a JS/TS file is found → Semgrep + ESLint,
* both → all three,
* none → empty list (no tool invoked).

This skip-when-irrelevant policy avoids spurious "no findings" runs
and the noise that would result (e.g. ESLint exiting 2 because no
configuration matches a Python-only project).

Determinism (P1): the per-tool wrappers are deterministic by
construction; the orchestrator preserves a stable Bandit → Semgrep →
ESLint emission order.
"""

from __future__ import annotations

import warnings
from collections.abc import Callable
from pathlib import Path
from typing import Literal

from ...datasets.schema import SourceDataset, UniformDetection
from .._walk import PYTHON_EXTS as _PYTHON_EXTS
from .._walk import iter_files_with_exts
from .bandit import run_bandit
from .eslint import run_eslint
from .semgrep import run_semgrep

# Files of these extensions trigger the JS/TS-side tools (Semgrep, ESLint).
_JSTS_EXTS: frozenset[str] = frozenset(
    {".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}
)

_DETECT_EXTS: frozenset[str] = _PYTHON_EXTS | _JSTS_EXTS


def _detect_languages(project_path: Path | str) -> tuple[bool, bool]:
    """Walk ``project_path`` once and report ``(has_python, has_jsts)``.

    Short-circuits as soon as both flags are ``True``. The underlying
    walker (:func:`vulnchain.baselines._walk.iter_files_with_exts`) is
    a lazy generator, so the ``break`` actually stops the traversal.
    """
    has_python = False
    has_jsts = False
    for path in iter_files_with_exts(project_path, _DETECT_EXTS):
        suffix = path.suffix.lower()
        if not has_python and suffix in _PYTHON_EXTS:
            has_python = True
        elif not has_jsts and suffix in _JSTS_EXTS:
            has_jsts = True
        if has_python and has_jsts:
            break
    return has_python, has_jsts


def run_all_sast(
    project_path: Path | str,
    *,
    project_id: str,
    source_dataset: SourceDataset = SourceDataset.CTF,
    eslint_config_path: Path | str | None = None,
    on_error: Literal["raise", "skip"] = "raise",
) -> list[UniformDetection]:
    """Run the SAST baseline ($C_1$) on ``project_path``.

    Detects which languages live in the tree and invokes only the
    relevant tools:

    +----------------------+---------+-----------+----------+
    | Files detected       | Bandit  | Semgrep   | ESLint   |
    +======================+=========+===========+==========+
    | Python only          |   ✓     |   ✓       |          |
    | JS/TS only           |         |   ✓       |   ✓      |
    | Both                 |   ✓     |   ✓       |   ✓      |
    | Neither              |         |           |          |
    +----------------------+---------+-----------+----------+

    Returned detections are concatenated in a stable order:
    Bandit → Semgrep → ESLint, preserving each tool's internal order.

    Error policy:

    * ``on_error="raise"`` (default) — any tool failure (RuntimeError,
      FileNotFoundError) propagates immediately. This is the strict
      mode used by the test suite.
    * ``on_error="skip"`` — failures are reported via
      :func:`warnings.warn` and the orchestrator carries on with the
      remaining tools. Recommended for batch runs in the experiment
      notebook where a single broken project shouldn't abort the entire
      baseline.
    """
    project_path = Path(project_path)
    has_python, has_jsts = _detect_languages(project_path)

    if not has_python and not has_jsts:
        if on_error == "skip":
            warnings.warn(
                f"run_all_sast: no Python or JS/TS files detected under "
                f"{project_path} — returning empty detection list",
                stacklevel=2,
            )
        return []

    detections: list[UniformDetection] = []

    if has_python:
        detections.extend(
            _safe_run(
                run_bandit,
                project_path,
                tool_name="bandit",
                on_error=on_error,
                project_id=project_id,
                source_dataset=source_dataset,
            )
        )

    # Semgrep covers both Python and JS/TS via its ``auto`` ruleset, so
    # we run it whenever at least one of the two sides is present.
    detections.extend(
        _safe_run(
            run_semgrep,
            project_path,
            tool_name="semgrep",
            on_error=on_error,
            project_id=project_id,
            source_dataset=source_dataset,
        )
    )

    if has_jsts:
        detections.extend(
            _safe_run(
                run_eslint,
                project_path,
                tool_name="eslint",
                on_error=on_error,
                project_id=project_id,
                source_dataset=source_dataset,
                config_path=eslint_config_path,
            )
        )

    return detections


def _safe_run(
    runner: Callable[..., list[UniformDetection]],
    project_path: Path,
    *,
    tool_name: str,
    on_error: Literal["raise", "skip"],
    **kwargs: object,
) -> list[UniformDetection]:
    """Invoke a per-tool runner with the configured error policy."""
    try:
        return runner(project_path, **kwargs)
    except (RuntimeError, FileNotFoundError) as exc:
        if on_error == "raise":
            raise
        warnings.warn(
            f"run_all_sast: {tool_name} failed on {project_path} — "
            f"{type(exc).__name__}: {exc}",
            stacklevel=3,
        )
        return []


__all__ = ["run_all_sast"]
