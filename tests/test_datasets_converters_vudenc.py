"""Tests for vulnchain.datasets.converters.vudenc (Story S7.3)."""

from __future__ import annotations

from typing import Any

import pytest

from vulnchain.datasets import (
    AnnotationOrigin,
    DatasetLanguage,
    Severity,
    SourceDataset,
    UniformVulnRecord,
    from_vudenc_entry,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _entry(**overrides: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "repo": "pyload/pyload",
        "commit": "a3e7f12abc1234567890abcdef0123456789abcd",
        "file_path": "src/auth.py",
        "vuln_class": "sql",
        "line_start": 42,
        "line_end": 42,
        "code_snippet": "cursor.execute(query)",
    }
    base.update(overrides)
    return base


# ---------------------------------------------------------------------------
# Conversion nominale
# ---------------------------------------------------------------------------


def test_converts_basic_sql_entry() -> None:
    rec = from_vudenc_entry(_entry())
    assert isinstance(rec, UniformVulnRecord)
    assert rec.source_dataset is SourceDataset.VUDENC
    assert rec.project_id == "pyload/pyload"
    assert rec.file_path == "src/auth.py"
    assert rec.cwe_id == "CWE-89"
    assert rec.cwe_name == "SQL Injection"
    assert rec.severity is Severity.HIGH
    assert rec.language is DatasetLanguage.PYTHON
    assert rec.label == 1
    assert rec.annotation_origin is AnnotationOrigin.AUTOMATIC


def test_converts_xss_entry() -> None:
    rec = from_vudenc_entry(_entry(vuln_class="xss"))
    assert rec.cwe_id == "CWE-79"
    assert rec.severity is Severity.HIGH


def test_converts_xsrf_entry() -> None:
    rec = from_vudenc_entry(_entry(vuln_class="xsrf"))
    assert rec.cwe_id == "CWE-352"
    assert rec.severity is Severity.MEDIUM


def test_record_id_is_unique_across_calls() -> None:
    rec_a = from_vudenc_entry(_entry())
    rec_b = from_vudenc_entry(_entry())
    assert rec_a.record_id != rec_b.record_id


def test_function_name_is_always_none() -> None:
    """VUDENC is line-level — function_name must be None even if input tries to set it."""
    rec = from_vudenc_entry(_entry())
    assert rec.function_name is None
    # Even when the entry includes a method_name (which we ignore by design):
    rec2 = from_vudenc_entry(_entry(method_name="login"))
    assert rec2.function_name is None


def test_cve_id_is_always_none() -> None:
    rec = from_vudenc_entry(_entry())
    assert rec.cve_id is None
    # Same when entry tries to provide one:
    rec2 = from_vudenc_entry(_entry(cve_id="CVE-2024-12345"))
    assert rec2.cve_id is None


# ---------------------------------------------------------------------------
# Mapping vuln_class → CWE / severity
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "vuln_class,expected_cwe,expected_name,expected_sev",
    [
        ("sql", "CWE-89", "SQL Injection", Severity.HIGH),
        ("xss", "CWE-79", "Cross-site Scripting", Severity.HIGH),
        ("command_injection", "CWE-78", "OS Command Injection", Severity.HIGH),
        ("xsrf", "CWE-352", "Cross-Site Request Forgery", Severity.MEDIUM),
        ("remote_code_execution", "CWE-94", "Code Injection", Severity.HIGH),
        ("path_disclosure", "CWE-22", "Path Traversal", Severity.MEDIUM),
        (
            "open_redirect",
            "CWE-601",
            "URL Redirection to Untrusted Site",
            Severity.MEDIUM,
        ),
    ],
)
def test_mapping_for_all_seven_known_classes(
    vuln_class: str,
    expected_cwe: str,
    expected_name: str,
    expected_sev: Severity,
) -> None:
    rec = from_vudenc_entry(_entry(vuln_class=vuln_class))
    assert rec.cwe_id == expected_cwe
    assert rec.cwe_name == expected_name
    assert rec.severity is expected_sev


def test_unknown_vuln_class_falls_back_to_cwe_none() -> None:
    rec = from_vudenc_entry(_entry(vuln_class="unknown_class"))
    assert rec.cwe_id == "CWE-NONE"
    assert rec.cwe_name == "Unspecified"
    assert rec.severity is Severity.MEDIUM


def test_vuln_class_is_case_insensitive() -> None:
    for variant in ("SQL", "Sql", "sql", "  SQL  "):
        rec = from_vudenc_entry(_entry(vuln_class=variant))
        assert rec.cwe_id == "CWE-89", variant


# ---------------------------------------------------------------------------
# notes & commit_hash
# ---------------------------------------------------------------------------


def test_notes_truncated_at_200_chars() -> None:
    long_snippet = "x" * 500
    rec = from_vudenc_entry(_entry(code_snippet=long_snippet))
    assert len(rec.notes) == 200
    assert rec.notes == "x" * 200


def test_notes_default_to_empty_string_when_missing() -> None:
    entry = _entry()
    del entry["code_snippet"]
    rec = from_vudenc_entry(entry)
    assert rec.notes == ""


def test_commit_hash_is_normalized_or_none() -> None:
    assert from_vudenc_entry(_entry(commit="a3e7f12")).commit_hash == "a3e7f12"
    assert from_vudenc_entry(_entry(commit="GGGGGGG")).commit_hash is None
    entry = _entry()
    del entry["commit"]
    assert from_vudenc_entry(entry).commit_hash is None


# ---------------------------------------------------------------------------
# Cas d'erreur
# ---------------------------------------------------------------------------


def test_rejects_entry_missing_required_fields() -> None:
    entry = _entry()
    del entry["repo"]
    with pytest.raises(ValueError, match="repo"):
        from_vudenc_entry(entry)
    entry2 = _entry()
    del entry2["file_path"]
    with pytest.raises(ValueError, match="file_path"):
        from_vudenc_entry(entry2)
    entry3 = _entry()
    del entry3["vuln_class"]
    with pytest.raises(ValueError, match="vuln_class"):
        from_vudenc_entry(entry3)


def test_rejects_entry_with_invalid_line_range() -> None:
    with pytest.raises(ValueError, match="line"):
        from_vudenc_entry(_entry(line_start=0))
    with pytest.raises(ValueError, match="line"):
        from_vudenc_entry(_entry(line_start=20, line_end=10))
