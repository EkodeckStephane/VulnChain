"""Shared filesystem walk helpers for the baseline modules (Story S9.2).

Both the SAST runner (:mod:`vulnchain.baselines.sast.runner`) and the
LLM wrappers (:mod:`vulnchain.baselines.llm.isolated` /
:mod:`vulnchain.baselines.llm.raw_context`) need to enumerate source
files under a project root while skipping vendored / generated trees
(``node_modules``, ``.git``, ``.venv``, …). Centralising the
:data:`SKIP_DIRS` set and the walker here keeps the two callers
consistent and avoids drift.

The iterator is lazy: callers can ``break`` once they have learned
what they needed (e.g. language detection short-circuits as soon as
it has seen one Python and one JS/TS file).
"""

from __future__ import annotations

from collections.abc import Container, Iterator
from pathlib import Path

# Directories that are pruned during the walk. These are almost always
# vendored (`node_modules`), generated (`__pycache__`, `dist`, `build`),
# or VCS internals (`.git`, `.hg`, `.svn`). Including them would
# (a) dominate the walk in size, (b) trigger false positives — e.g. an
# ESLint scan on a Python project that ships a vendored `node_modules`.
SKIP_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        "__pycache__",
        ".venv",
        "venv",
        "env",
        "dist",
        "build",
        ".tox",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
    }
)

PYTHON_EXTS: frozenset[str] = frozenset({".py", ".pyi"})


def iter_files_with_exts(
    project_path: Path | str,
    exts: Container[str],
) -> Iterator[Path]:
    """Yield files whose lowercased suffix is in ``exts``.

    Walk order is a stack-based DFS rooted at ``project_path``;
    ``SKIP_DIRS`` are pruned eagerly. The order within a directory is
    the order returned by :meth:`Path.iterdir`, which is filesystem
    dependent but stable across calls on the same tree.

    Yields nothing when ``project_path`` doesn't exist or isn't a
    directory — the caller decides whether that is an error.

    Parameters
    ----------
    project_path:
        Root of the walk.
    exts:
        Membership-tested set of suffixes (including the leading dot).
        ``frozenset`` is preferred for speed but any container with
        ``__contains__`` is accepted.
    """
    root = Path(project_path)
    if not root.is_dir():
        return
    stack: list[Path] = [root]
    while stack:
        current = stack.pop()
        try:
            children = list(current.iterdir())
        except (OSError, PermissionError):
            continue
        for child in children:
            if child.is_dir():
                if child.name in SKIP_DIRS:
                    continue
                stack.append(child)
                continue
            if child.suffix.lower() in exts:
                yield child


def iter_python_files(project_path: Path | str) -> Iterator[Path]:
    """Convenience alias — yields ``.py`` and ``.pyi`` files."""
    return iter_files_with_exts(project_path, PYTHON_EXTS)


__all__ = [
    "PYTHON_EXTS",
    "SKIP_DIRS",
    "iter_files_with_exts",
    "iter_python_files",
]
