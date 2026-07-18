"""Phase 1 — file discovery (spec §1).

Walks a project root and yields :class:`FileNode` instances for every source
file matching the requested languages. Applies the exclusion rules from
hypothesis H-M3 and principle P5: vendored dependencies, build outputs,
and oversized minified bundles are dropped silently.
"""

from __future__ import annotations

import fnmatch
import hashlib
import os
from collections.abc import Iterable, Iterator
from pathlib import Path

from .models import FileNode, Language

# Map: language -> file extensions covered.
_EXTENSIONS: dict[Language, frozenset[str]] = {
    Language.PYTHON: frozenset({".py"}),
    Language.JAVASCRIPT: frozenset({".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"}),
    # Sprint 17 — template/view files (leaf nodes; analysed, not import-parsed).
    Language.TEMPLATE: frozenset({
        ".html", ".htm", ".jinja", ".jinja2", ".j2",
        ".ejs", ".hbs", ".handlebars", ".mustache", ".twig",
        ".vue", ".svelte",
    }),
}

# Directory names excluded anywhere in the path (spec §1, exclusion rules).
_EXCLUDED_DIRS: frozenset[str] = frozenset({
    # Dependency stores.
    "node_modules", "venv", ".venv", "site-packages", "vendor",
    # Build outputs.
    "dist", "build", "target", "__pycache__", ".next", ".nuxt", ".turbo",
    # VCS / IDE noise.
    ".git", ".hg", ".svn", ".idea", ".vscode",
    # Caches.
    ".pytest_cache", ".mypy_cache", ".ruff_cache", ".tox",
    # Coverage.
    "coverage", "htmlcov",
})

# Per-spec heuristic: minified files above this threshold are noise.
_MAX_FILE_BYTES: int = 1_000_000

# Filename suffixes that indicate a minified bundle.
_MINIFIED_SUFFIXES: tuple[str, ...] = (".min.js", ".min.mjs", ".bundle.js")


def _is_excluded_dir(name: str) -> bool:
    """Return ``True`` if a directory name is on the exclusion list."""
    return name in _EXCLUDED_DIRS or name.startswith(".")


def _is_test_file(rel_path: str, *, exclude_tests: bool) -> bool:
    """Match common test-file conventions in Python and JS."""
    if not exclude_tests:
        return False
    p = rel_path.replace(os.sep, "/")
    if p.startswith("tests/") or p.startswith("test/"):
        return True
    name = os.path.basename(p)
    return (
        name.startswith("test_")
        or name.endswith("_test.py")
        or name.endswith(".test.js")
        or name.endswith(".test.ts")
        or name.endswith(".spec.js")
        or name.endswith(".spec.ts")
    )


def _detect_language(ext: str) -> Language | None:
    """Return the language matching a file extension, or ``None``."""
    for lang, exts in _EXTENSIONS.items():
        if ext in exts:
            return lang
    return None


def _hash_file(path: Path) -> tuple[str, int]:
    """Compute the SHA-256 hex digest and byte size of a file in one pass."""
    h = hashlib.sha256()
    size = 0
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            h.update(chunk)
            size += len(chunk)
    return h.hexdigest(), size


def discover_files(
    root: Path,
    languages: Iterable[Language] = (Language.PYTHON, Language.JAVASCRIPT),
    *,
    exclude_tests: bool = False,
    exclude_patterns: Iterable[str] = (),
) -> list[FileNode]:
    """Walk ``root`` and return one :class:`FileNode` per source file.

    Parameters
    ----------
    root:
        Project root. Must be an existing directory; resolved to absolute.
    languages:
        Languages to include. Files with extensions outside the union of
        these languages' extension sets are skipped.
    exclude_tests:
        If True, files matching common test conventions are skipped. The
        thesis runs with ``exclude_tests=True`` for the analysis itself and
        ``False`` when test files are themselves the subject of evaluation.
    exclude_patterns:
        Iterable of ``fnmatch``-style glob patterns matched against the
        POSIX relative path of each candidate file. Any match drops the
        file. Used to scope out Docker labs, uninstall scripts, or other
        non-application code present in a project tree.

    Returns
    -------
    list[FileNode]
        Files sorted by ``relative_path`` for deterministic ordering across
        runs (important for reproducibility of experiments).
    """
    root = root.resolve()
    if not root.is_dir():
        raise NotADirectoryError(f"Project root is not a directory: {root}")

    accepted_exts: set[str] = set()
    selected_langs = list(languages)
    for lang in selected_langs:
        accepted_exts |= _EXTENSIONS[lang]

    patterns = tuple(exclude_patterns)

    out: list[FileNode] = []
    for file_path in _iter_candidate_files(root, accepted_exts):
        rel = file_path.relative_to(root).as_posix()

        if _is_test_file(rel, exclude_tests=exclude_tests):
            continue
        if rel.endswith(_MINIFIED_SUFFIXES):
            continue
        if patterns and any(fnmatch.fnmatch(rel, p) for p in patterns):
            continue

        detected_lang = _detect_language(file_path.suffix)
        if detected_lang is None or detected_lang not in selected_langs:
            continue

        # Cheap stat first: skip oversize files before hashing them.
        try:
            stat = file_path.stat()
        except OSError:
            continue
        if stat.st_size > _MAX_FILE_BYTES:
            continue

        digest, size = _hash_file(file_path)
        out.append(
            FileNode(
                path=file_path,
                relative_path=rel,
                language=detected_lang,
                size_bytes=size,
                sha256=digest,
            )
        )

    out.sort(key=lambda f: f.relative_path)
    return out


def _iter_candidate_files(root: Path, accepted_exts: set[str]) -> Iterator[Path]:
    """Yield files under ``root`` whose extension is in ``accepted_exts``.

    Pruning happens in-place via ``os.walk``: directories on the exclusion
    list are removed from ``dirnames`` so their contents are not visited.
    """
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        # In-place prune so os.walk does not descend into excluded dirs.
        dirnames[:] = [d for d in dirnames if not _is_excluded_dir(d)]
        for fname in filenames:
            ext = os.path.splitext(fname)[1]
            if ext in accepted_exts:
                yield Path(dirpath) / fname


__all__ = ["discover_files"]
