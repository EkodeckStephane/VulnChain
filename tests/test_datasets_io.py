"""Tests for vulnchain.datasets.io (Story S7.4)."""

from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from vulnchain.datasets import (
    AnnotationOrigin,
    DatasetLanguage,
    Severity,
    SourceDataset,
    UniformVulnRecord,
    read_jsonl,
    record_id_v4,
    write_jsonl,
)

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _record(**overrides) -> UniformVulnRecord:
    base = dict(
        record_id=record_id_v4(),
        source_dataset=SourceDataset.CVEFIXES,
        project_id="proj",
        file_path="a.py",
        function_name=None,
        line_start=1,
        line_end=2,
        cwe_id="CWE-89",
        cwe_name="SQL Injection",
        severity=Severity.HIGH,
        label=1,
        cve_id=None,
        language=DatasetLanguage.PYTHON,
        commit_hash=None,
        annotation_origin=AnnotationOrigin.AUTOMATIC,
        notes="",
    )
    base.update(overrides)
    return UniformVulnRecord(**base)


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def test_write_and_read_jsonl_roundtrip(tmp_path: Path) -> None:
    records = [_record() for _ in range(5)]
    out = tmp_path / "data.jsonl"
    n = write_jsonl(out, records)
    assert n == 5
    rebuilt = read_jsonl(out)
    assert rebuilt == records  # Pydantic equality + same order


def test_write_jsonl_creates_parent_dirs(tmp_path: Path) -> None:
    out = tmp_path / "a" / "b" / "c" / "file.jsonl"
    write_jsonl(out, [_record()])
    assert out.exists()
    assert out.parent.is_dir()


def test_write_jsonl_returns_count(tmp_path: Path) -> None:
    n = write_jsonl(tmp_path / "f.jsonl", (_record() for _ in range(7)))
    assert n == 7


def test_write_jsonl_handles_empty_iterable(tmp_path: Path) -> None:
    out = tmp_path / "empty.jsonl"
    n = write_jsonl(out, [])
    assert n == 0
    assert out.exists()
    assert out.read_text() == ""
    assert read_jsonl(out) == []


def test_read_jsonl_skips_blank_lines(tmp_path: Path) -> None:
    record = _record()
    out = tmp_path / "blanks.jsonl"
    out.write_text(
        "\n"
        + record.model_dump_json()
        + "\n"
        + "\n"  # blank
        + record.model_dump_json()
        + "\n"
        + "   \n"  # whitespace only
    )
    rebuilt = read_jsonl(out)
    assert len(rebuilt) == 2
    assert rebuilt[0] == record == rebuilt[1]


def test_read_jsonl_raises_on_invalid_line(tmp_path: Path) -> None:
    out = tmp_path / "bad.jsonl"
    out.write_text('{"not": "a record"}\n')
    with pytest.raises(ValidationError):
        read_jsonl(out)


def test_jsonl_format_is_utf8_one_record_per_line(tmp_path: Path) -> None:
    """Verify byte-level format: 3 records → 3 non-empty lines + trailing \\n."""
    records = [_record(), _record(), _record()]
    out = tmp_path / "format.jsonl"
    write_jsonl(out, records)
    content = out.read_text(encoding="utf-8")
    # Trailing newline
    assert content.endswith("\n")
    # Exactly 3 non-empty lines
    lines = [line for line in content.split("\n") if line]
    assert len(lines) == 3
    # Each line is valid JSON for our model
    for line in lines:
        UniformVulnRecord.model_validate_json(line)
