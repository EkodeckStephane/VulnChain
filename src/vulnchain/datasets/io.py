"""JSONL I/O for :class:`UniformVulnRecord` (Story S7.4).

One record per line, compact JSON via Pydantic's ``model_dump_json()``,
UTF-8, trailing newline. Symmetric ``read_jsonl`` parses each line back
into a validated record, so ``read_jsonl(write_jsonl(...))`` is a
round-trip identity for any list of records.
"""

from __future__ import annotations

from collections.abc import Iterable
from pathlib import Path

from .schema import UniformVulnRecord


def write_jsonl(
    path: Path | str,
    records: Iterable[UniformVulnRecord],
) -> int:
    """Write ``records`` as JSONL to ``path``, returning the count written.

    Creates parent directories if missing. Uses UTF-8 encoding. Each
    line is the compact JSON of one record (Pydantic ``model_dump_json``,
    no indent). Always emits a trailing newline.
    """
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    n = 0
    with p.open("w", encoding="utf-8") as f:
        for record in records:
            f.write(record.model_dump_json())
            f.write("\n")
            n += 1
    return n


def read_jsonl(path: Path | str) -> list[UniformVulnRecord]:
    """Read a JSONL file produced by :func:`write_jsonl` into a list.

    Blank lines are skipped silently. Malformed lines raise the
    :class:`pydantic.ValidationError` that ``model_validate_json``
    produces — the caller is expected to fix the file or filter
    upstream rather than to silently drop bad lines.
    """
    p = Path(path)
    out: list[UniformVulnRecord] = []
    with p.open("r", encoding="utf-8") as f:
        for line in f:
            stripped = line.strip()
            if not stripped:
                continue
            out.append(UniformVulnRecord.model_validate_json(stripped))
    return out


__all__ = ["write_jsonl", "read_jsonl"]
