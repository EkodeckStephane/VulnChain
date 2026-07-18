"""Tests for Phase 1 — file discovery."""

from __future__ import annotations

from pathlib import Path

import pytest

from vulnchain.parser.discovery import discover_files
from vulnchain.parser.models import Language

FIXTURES = Path(__file__).parent / "fixtures"


def test_discovers_python_files() -> None:
    files = discover_files(FIXTURES / "py_simple")
    rel = sorted(f.relative_path for f in files)
    assert rel == ["main.py", "service.py", "utils.py"]
    assert all(f.language is Language.PYTHON for f in files)


def test_discovers_javascript_files() -> None:
    files = discover_files(FIXTURES / "js_simple")
    rel = sorted(f.relative_path for f in files)
    assert rel == ["main.js", "service.js", "utils.js"]
    assert all(f.language is Language.JAVASCRIPT for f in files)


def test_excludes_dependency_dirs() -> None:
    files = discover_files(FIXTURES / "mixed_excludes")
    rel = {f.relative_path for f in files}
    assert "app.py" in rel
    # Excluded by directory name.
    assert not any("node_modules" in r for r in rel)
    assert not any("venv" in r for r in rel)
    assert not any("__pycache__" in r for r in rel)
    assert not any("dist" in r for r in rel)


def test_exclude_tests_flag() -> None:
    with_tests = discover_files(FIXTURES / "mixed_excludes", exclude_tests=False)
    without_tests = discover_files(FIXTURES / "mixed_excludes", exclude_tests=True)
    test_paths_with = {f.relative_path for f in with_tests if f.relative_path.startswith("tests/")}
    test_paths_without = {f.relative_path for f in without_tests if f.relative_path.startswith("tests/")}
    assert test_paths_with == {"tests/test_app.py"}
    assert test_paths_without == set()


def test_language_filter() -> None:
    files = discover_files(FIXTURES / "js_simple", languages=[Language.PYTHON])
    assert files == []


def test_files_are_sorted() -> None:
    files = discover_files(FIXTURES / "py_simple")
    rel = [f.relative_path for f in files]
    assert rel == sorted(rel)


def test_sha256_is_deterministic() -> None:
    files1 = discover_files(FIXTURES / "py_simple")
    files2 = discover_files(FIXTURES / "py_simple")
    digests1 = [f.sha256 for f in files1]
    digests2 = [f.sha256 for f in files2]
    assert digests1 == digests2
    # SHA-256 is 64 hex chars.
    assert all(len(d) == 64 for d in digests1)


def test_raises_on_non_directory(tmp_path: Path) -> None:
    f = tmp_path / "not_a_dir.txt"
    f.write_text("hello")
    with pytest.raises(NotADirectoryError):
        discover_files(f)


def test_exclude_patterns_drops_matching_files(tmp_path: Path) -> None:
    """S14.8 — fnmatch patterns scope out non-application code."""
    (tmp_path / "app.py").write_text("x = 1\n")
    (tmp_path / "uninstaller.py").write_text("x = 1\n")
    labs = tmp_path / "dockerized_labs" / "broken_auth"
    labs.mkdir(parents=True)
    (labs / "app.py").write_text("x = 1\n")

    full = {f.relative_path for f in discover_files(tmp_path)}
    assert full == {"app.py", "uninstaller.py", "dockerized_labs/broken_auth/app.py"}

    scoped = {
        f.relative_path
        for f in discover_files(
            tmp_path, exclude_patterns=("dockerized_labs/*", "uninstaller.py")
        )
    }
    assert scoped == {"app.py"}


def test_exclude_patterns_empty_means_no_filter(tmp_path: Path) -> None:
    """S14.8 — default empty tuple preserves prior behavior."""
    (tmp_path / "a.py").write_text("x = 1\n")
    (tmp_path / "b.py").write_text("x = 1\n")
    default = {f.relative_path for f in discover_files(tmp_path)}
    empty = {f.relative_path for f in discover_files(tmp_path, exclude_patterns=())}
    assert default == empty == {"a.py", "b.py"}
