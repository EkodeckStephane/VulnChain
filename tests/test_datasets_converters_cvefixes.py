"""Tests for vulnchain.datasets.converters.cvefixes (Story S7.2)."""

from __future__ import annotations

from typing import Any

import pytest

from vulnchain.datasets import (
    AnnotationOrigin,
    DatasetLanguage,
    Severity,
    SourceDataset,
    UniformVulnRecord,
    from_cvefixes_row,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _row(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "cve_id": "CVE-2024-12345",
        "cwe_id": "CWE-89",
        "cwe_name": "SQL Injection",
        "severity": "HIGH",
        "filename": "src/auth.py",
        "programming_language": "Python",
        "hash": "a3e7f12abc1234567890abcdef0123456789abcd",
        "method_name": "login",
        "start_line": 42,
        "end_line": 45,
        "repo_url": "https://github.com/pyload/pyload.git",
    }
    base.update(overrides)
    return base


# ---------------------------------------------------------------------------
# Conversion nominale
# ---------------------------------------------------------------------------


def test_converts_basic_python_row() -> None:
    rec = from_cvefixes_row(_row())
    assert isinstance(rec, UniformVulnRecord)
    assert rec.source_dataset is SourceDataset.CVEFIXES
    assert rec.project_id == "pyload/pyload"
    assert rec.file_path == "src/auth.py"
    assert rec.function_name == "login"
    assert rec.line_start == 42
    assert rec.line_end == 45
    assert rec.cwe_id == "CWE-89"
    assert rec.severity is Severity.HIGH
    assert rec.label == 1
    assert rec.cve_id == "CVE-2024-12345"
    assert rec.language is DatasetLanguage.PYTHON
    assert rec.annotation_origin is AnnotationOrigin.AUTOMATIC


def test_converts_javascript_row() -> None:
    rec = from_cvefixes_row(
        _row(
            programming_language="JavaScript",
            filename="lib/parse.js",
            cwe_id="CWE-79",
        )
    )
    assert rec.language is DatasetLanguage.JAVASCRIPT
    assert rec.cwe_id == "CWE-79"


def test_record_id_is_unique_across_calls() -> None:
    """Each call must produce a fresh UUID v4."""
    rec_a = from_cvefixes_row(_row())
    rec_b = from_cvefixes_row(_row())
    assert rec_a.record_id != rec_b.record_id


# ---------------------------------------------------------------------------
# Normalisation cwe_id
# ---------------------------------------------------------------------------


def test_normalizes_cwe_id_with_prefix() -> None:
    assert from_cvefixes_row(_row(cwe_id="CWE-89")).cwe_id == "CWE-89"


def test_normalizes_cwe_id_without_prefix() -> None:
    assert from_cvefixes_row(_row(cwe_id="89")).cwe_id == "CWE-89"


def test_normalizes_cwe_id_with_subtype_noise() -> None:
    assert from_cvefixes_row(_row(cwe_id="CWE-89!subtype")).cwe_id == "CWE-89"


def test_normalizes_cwe_id_empty_or_none() -> None:
    assert from_cvefixes_row(_row(cwe_id="")).cwe_id == "CWE-NONE"
    assert from_cvefixes_row(_row(cwe_id=None)).cwe_id == "CWE-NONE"


def test_normalizes_cwe_id_unparseable() -> None:
    assert from_cvefixes_row(_row(cwe_id="unknown")).cwe_id == "CWE-NONE"
    assert from_cvefixes_row(_row(cwe_id="NA")).cwe_id == "CWE-NONE"


# ---------------------------------------------------------------------------
# Normalisation severity
# ---------------------------------------------------------------------------


def test_normalizes_severity_strings() -> None:
    assert from_cvefixes_row(_row(severity="HIGH")).severity is Severity.HIGH
    assert from_cvefixes_row(_row(severity="high")).severity is Severity.HIGH
    assert from_cvefixes_row(_row(severity="High")).severity is Severity.HIGH
    assert from_cvefixes_row(_row(severity="Critical")).severity is Severity.CRITICAL
    assert from_cvefixes_row(_row(severity="LOW")).severity is Severity.LOW


def test_normalizes_severity_cvss_score() -> None:
    assert from_cvefixes_row(_row(severity="9.5")).severity is Severity.CRITICAL
    assert from_cvefixes_row(_row(severity=9.5)).severity is Severity.CRITICAL
    assert from_cvefixes_row(_row(severity="7.0")).severity is Severity.HIGH
    assert from_cvefixes_row(_row(severity="4.5")).severity is Severity.MEDIUM
    assert from_cvefixes_row(_row(severity="2.0")).severity is Severity.LOW


def test_normalizes_severity_missing_falls_back_to_medium() -> None:
    assert from_cvefixes_row(_row(severity=None)).severity is Severity.MEDIUM
    assert from_cvefixes_row(_row(severity="")).severity is Severity.MEDIUM
    assert from_cvefixes_row(_row(severity="unknown")).severity is Severity.MEDIUM


# ---------------------------------------------------------------------------
# Normalisation language
# ---------------------------------------------------------------------------


def test_normalizes_language_typescript() -> None:
    rec = from_cvefixes_row(_row(programming_language="TypeScript"))
    assert rec.language is DatasetLanguage.TYPESCRIPT


def test_normalizes_language_other() -> None:
    for lang in ("C", "Go", "Rust", "Java"):
        rec = from_cvefixes_row(_row(programming_language=lang))
        assert rec.language is DatasetLanguage.OTHER, lang


# ---------------------------------------------------------------------------
# Normalisation repo_url / project_id
# ---------------------------------------------------------------------------


def test_canonicalizes_github_https_url() -> None:
    rec = from_cvefixes_row(
        _row(repo_url="https://github.com/pyload/pyload.git")
    )
    assert rec.project_id == "pyload/pyload"
    rec2 = from_cvefixes_row(_row(repo_url="https://github.com/pyload/pyload"))
    assert rec2.project_id == "pyload/pyload"


def test_canonicalizes_github_ssh_url() -> None:
    rec = from_cvefixes_row(_row(repo_url="git@github.com:pyload/pyload.git"))
    assert rec.project_id == "pyload/pyload"


def test_keeps_unparseable_url_as_project_id() -> None:
    other = "http://gitlab.example.com/group/proj"
    rec = from_cvefixes_row(_row(repo_url=other))
    assert rec.project_id == other


# ---------------------------------------------------------------------------
# Normalisation method_name / commit_hash
# ---------------------------------------------------------------------------


def test_normalizes_method_name_unknown_to_none() -> None:
    assert from_cvefixes_row(_row(method_name="<unknown>")).function_name is None
    assert from_cvefixes_row(_row(method_name="")).function_name is None
    assert from_cvefixes_row(_row(method_name=None)).function_name is None
    assert from_cvefixes_row(_row(method_name="login")).function_name == "login"


def test_normalizes_commit_hash_invalid_to_none() -> None:
    assert from_cvefixes_row(_row(hash="GGGGGGG")).commit_hash is None
    assert from_cvefixes_row(_row(hash=None)).commit_hash is None
    assert from_cvefixes_row(_row(hash="a3e7f12")).commit_hash == "a3e7f12"


# ---------------------------------------------------------------------------
# Cas d'erreur
# ---------------------------------------------------------------------------


def test_rejects_row_with_invalid_line_range() -> None:
    with pytest.raises(ValueError, match="line"):
        from_cvefixes_row(_row(start_line=0))
    with pytest.raises(ValueError, match="line"):
        from_cvefixes_row(_row(end_line=0))
    with pytest.raises(ValueError, match="line"):
        from_cvefixes_row(_row(start_line=20, end_line=10))


def test_rejects_row_missing_required_fields() -> None:
    row = _row()
    del row["filename"]
    with pytest.raises(ValueError, match="filename"):
        from_cvefixes_row(row)


def test_rejects_row_with_none_lines() -> None:
    """``None`` line numbers must raise instead of being silently coerced."""
    with pytest.raises(ValueError, match="start_line"):
        from_cvefixes_row(_row(start_line=None))
