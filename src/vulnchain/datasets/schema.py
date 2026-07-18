"""Uniform schema for cross-dataset vulnerability records (Story S7.1).

Implements the schema described in the experimentation guide §6.3 and
Annex B (lines 1637–1657 of ``v2/doc/rapport/guide-experimentation.tex``):

- :class:`UniformVulnRecord` — 15 fields, frozen, used as the canonical
  representation for every dataset (CVEfixes, VUDENC, PySecDB, SecBench.JS,
  ReposVul, CTF, CVE projects). Notebook section N2 converts each external
  source into this schema before any downstream processing.
- :class:`UniformDetection` — the symmetric "detector output" form, used
  by N3/N4/N5 (Bandit, Semgrep, ESLint security, $C_2$, $C_3$, VulnChain).
  Same fields minus ``label``/``annotation_origin``, plus ``tool`` and
  ``confidence``.

The schema is deliberately strict (regex on CWE/CVE/commit, bounded
``confidence``, binary ``label``) because converters (S7.2+) feed it
records pulled from heterogeneous external sources and we want validation
to catch malformed inputs at the boundary, not three notebooks later.
"""

from __future__ import annotations

import re
import uuid
from enum import StrEnum

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from ..agents.models import Severity

# ---------------------------------------------------------------------------
# Enums (closed sets — extending requires a code change + migration)
# ---------------------------------------------------------------------------


class SourceDataset(StrEnum):
    """Origin of a record. Drives downstream behaviour in the converters."""

    CVEFIXES = "cvefixes"
    VUDENC = "vudenc"
    PYSECDB = "pysecdb"
    SECBENCH_JS = "secbench_js"
    REPOSVUL = "reposvul"
    CTF = "ctf"
    CVE = "cve"


class DatasetLanguage(StrEnum):
    """Language of the source file the record refers to.

    Distinct from :class:`vulnchain.parser.Language`: this enum is the
    dataset-side classification (which often lists ``typescript``
    separately from ``javascript``, and exposes a catch-all ``other``
    for multi-language datasets like CVEfixes that include C/Java/Go).
    The Parser's enum stays focused on what tree-sitter actually parses.
    """

    PYTHON = "python"
    JAVASCRIPT = "javascript"
    TYPESCRIPT = "typescript"
    OTHER = "other"


class AnnotationOrigin(StrEnum):
    """Provenance of the ground-truth label (P6 traceability)."""

    AUTOMATIC = "automatic"        # heuristic, commit-keyword, autograder
    HUMAN = "human"                # expert review, vendor advisory verified
    SEMI_AUTOMATIC = "semi_automatic"  # automatic + manual sampling


class Tool(StrEnum):
    """Detector that produced a :class:`UniformDetection`."""

    BANDIT = "bandit"
    SEMGREP = "semgrep"
    ESLINT_SECURITY = "eslint_security"
    LLM_ISOLATED = "llm_isolated"          # baseline C_2
    LLM_RAW_CONTEXT = "llm_raw_context"    # baseline C_3
    VULNCHAIN = "vulnchain"


# ---------------------------------------------------------------------------
# Patterns (compiled once, reused by validators)
# ---------------------------------------------------------------------------


_CWE_PATTERN = re.compile(r"^CWE-(?:\d+|NONE)$")
_CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$")
_COMMIT_PATTERN = re.compile(r"^[0-9a-f]{7,40}$")
_UUID_V4_PATTERN = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def record_id_v4() -> str:
    """Return a fresh UUID v4 string suitable for ``UniformVulnRecord.record_id``."""
    return str(uuid.uuid4())


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------


class UniformVulnRecord(BaseModel):
    """Canonical 15-field record (Annex B of the experimentation guide).

    Frozen: amending a record builds a new instance via :meth:`model_copy`.
    Extra fields are forbidden — every dataset's quirks must be folded
    into the prescribed schema by the converter.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    record_id: str = Field(min_length=36, max_length=36)
    source_dataset: SourceDataset
    project_id: str = Field(min_length=1)
    file_path: str = Field(min_length=1)
    function_name: str | None = None
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    cwe_id: str
    cwe_name: str = Field(min_length=1)
    severity: Severity
    label: int = Field(ge=0, le=1)
    cve_id: str | None = None
    language: DatasetLanguage
    commit_hash: str | None = None
    annotation_origin: AnnotationOrigin
    notes: str = Field(default="")

    @field_validator("record_id")
    @classmethod
    def _check_record_id_is_uuid_v4(cls, v: str) -> str:
        if not _UUID_V4_PATTERN.match(v):
            raise ValueError(f"record_id must be a UUID v4; got {v!r}")
        return v

    @field_validator("cwe_id")
    @classmethod
    def _check_cwe_id(cls, v: str) -> str:
        if not _CWE_PATTERN.match(v):
            raise ValueError(
                f"cwe_id must match '^CWE-(\\d+|NONE)$'; got {v!r}"
            )
        return v

    @field_validator("cve_id")
    @classmethod
    def _check_cve_id(cls, v: str | None) -> str | None:
        if v is not None and not _CVE_PATTERN.match(v):
            raise ValueError(
                f"cve_id must match '^CVE-\\d{{4}}-\\d{{4,}}$' or be None; got {v!r}"
            )
        return v

    @field_validator("commit_hash")
    @classmethod
    def _check_commit_hash(cls, v: str | None) -> str | None:
        if v is not None and not _COMMIT_PATTERN.match(v):
            raise ValueError(
                f"commit_hash must be 7–40 hex chars or None; got {v!r}"
            )
        return v

    @model_validator(mode="after")
    def _check_line_range(self) -> UniformVulnRecord:
        if self.line_end < self.line_start:
            raise ValueError(
                f"line_end ({self.line_end}) must be ≥ line_start ({self.line_start})"
            )
        return self


class UniformDetection(BaseModel):
    """Detector output — symmetric to :class:`UniformVulnRecord` with two diffs.

    Removed (because a detection is by construction a positive prediction):
    ``label``, ``annotation_origin``.

    Added: ``tool`` (which detector produced it) and ``confidence`` (the
    detector's stated confidence, normalised to [0, 1]).
    """

    model_config = ConfigDict(frozen=True, extra="forbid")

    record_id: str = Field(min_length=36, max_length=36)
    source_dataset: SourceDataset
    project_id: str = Field(min_length=1)
    file_path: str = Field(min_length=1)
    function_name: str | None = None
    line_start: int = Field(ge=1)
    line_end: int = Field(ge=1)
    cwe_id: str
    cwe_name: str = Field(min_length=1)
    severity: Severity
    cve_id: str | None = None
    language: DatasetLanguage
    commit_hash: str | None = None
    notes: str = Field(default="")
    tool: Tool
    confidence: float = Field(ge=0.0, le=1.0)

    @field_validator("record_id")
    @classmethod
    def _check_record_id_is_uuid_v4(cls, v: str) -> str:
        if not _UUID_V4_PATTERN.match(v):
            raise ValueError(f"record_id must be a UUID v4; got {v!r}")
        return v

    @field_validator("cwe_id")
    @classmethod
    def _check_cwe_id(cls, v: str) -> str:
        if not _CWE_PATTERN.match(v):
            raise ValueError(
                f"cwe_id must match '^CWE-(\\d+|NONE)$'; got {v!r}"
            )
        return v

    @field_validator("cve_id")
    @classmethod
    def _check_cve_id(cls, v: str | None) -> str | None:
        if v is not None and not _CVE_PATTERN.match(v):
            raise ValueError(
                f"cve_id must match '^CVE-\\d{{4}}-\\d{{4,}}$' or be None; got {v!r}"
            )
        return v

    @field_validator("commit_hash")
    @classmethod
    def _check_commit_hash(cls, v: str | None) -> str | None:
        if v is not None and not _COMMIT_PATTERN.match(v):
            raise ValueError(
                f"commit_hash must be 7–40 hex chars or None; got {v!r}"
            )
        return v

    @model_validator(mode="after")
    def _check_line_range(self) -> UniformDetection:
        if self.line_end < self.line_start:
            raise ValueError(
                f"line_end ({self.line_end}) must be ≥ line_start ({self.line_start})"
            )
        return self


__all__ = [
    "AnnotationOrigin",
    "DatasetLanguage",
    "Severity",
    "SourceDataset",
    "Tool",
    "UniformDetection",
    "UniformVulnRecord",
    "record_id_v4",
]
