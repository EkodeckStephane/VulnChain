"""CVEfixes → :class:`UniformVulnRecord` converter (Story S7.2).

CVEfixes v1.0.8 (Bhandari et al., PROMISE 2021) is the experimentation
guide's primary multi-language source for H1 (§2.4). Its raw form is a
SQLite database; the canonical query joins ``fixes`` × ``file_change`` ×
``method_change`` × ``repository`` and yields one row per (CVE, file,
method) triple.

This module exposes :func:`from_cvefixes_row`, a *pure* row-level
converter so the rest of the pipeline never touches ``sqlite3``: the
notebook (or a future CLI) opens the cursor and feeds rows in. Every
field that varies in CVEfixes (CWE id with/without prefix, severity as
string vs CVSS score, language outside Py/JS, GitHub URL flavours) is
normalised defensively to keep the downstream :class:`UniformVulnRecord`
validation green on real-world data.
"""

from __future__ import annotations

import re
from typing import Any

from ..schema import (
    AnnotationOrigin,
    DatasetLanguage,
    Severity,
    SourceDataset,
    UniformVulnRecord,
    record_id_v4,
)

# ---------------------------------------------------------------------------
# Normalisation helpers (private — exported via the public converter)
# ---------------------------------------------------------------------------


_LANGUAGE_MAP: dict[str, DatasetLanguage] = {
    "python": DatasetLanguage.PYTHON,
    "javascript": DatasetLanguage.JAVASCRIPT,
    "typescript": DatasetLanguage.TYPESCRIPT,
}

_CWE_NUMBER_RE = re.compile(r"CWE-?(\d+)", flags=re.IGNORECASE)
_COMMIT_HASH_RE = re.compile(r"^[0-9a-f]{7,40}$")
_GITHUB_HTTPS_RE = re.compile(
    r"^https?://github\.com/([^/\s]+)/([^/\s]+?)(?:\.git)?/?$"
)
_GITHUB_SSH_RE = re.compile(
    r"^git@github\.com:([^/\s]+)/([^/\s]+?)(?:\.git)?$"
)


def _normalize_cwe_id(raw: str | None) -> str:
    """Map CVEfixes' ``cwe_id`` field to the canonical ``CWE-N`` form.

    Falls back to ``"CWE-NONE"`` (allowed by the schema regex) when no
    parseable number is found — many CVE entries lack a CWE assignment.
    Accepts both prefixed (``"CWE-89"``, ``"CWE89!subtype"``) and bare
    numeric forms (``"89"``).
    """
    if not raw:
        return "CWE-NONE"
    text = str(raw).strip()
    match = _CWE_NUMBER_RE.search(text)
    if not match:
        # Bare numeric: "89" → CWE-89 (CVEfixes occasionally drops the prefix).
        if text.isdigit():
            return f"CWE-{int(text)}"
        return "CWE-NONE"
    return f"CWE-{match.group(1)}"


def _normalize_severity(raw: str | float | int | None) -> Severity:
    """Normalise severity into one of the four :class:`Severity` levels.

    Accepts the string forms ('HIGH', 'high', 'High'), CVSS 3.x numeric
    scores (≥ 9 critical, ≥ 7 high, ≥ 4 medium, else low), or ``None``.
    Falls back to :data:`Severity.MEDIUM` to avoid losing records with
    missing CVSS scores (common pre-2018 CVE).
    """
    if raw is None or raw == "":
        return Severity.MEDIUM
    if isinstance(raw, (int, float)):
        return _severity_from_score(float(raw))
    text = str(raw).strip()
    upper = text.upper()
    if upper == "CRITICAL":
        return Severity.CRITICAL
    if upper == "HIGH":
        return Severity.HIGH
    if upper == "MEDIUM":
        return Severity.MEDIUM
    if upper == "LOW":
        return Severity.LOW
    # Try CVSS numeric encoded as string ("7.5")
    try:
        return _severity_from_score(float(text))
    except ValueError:
        return Severity.MEDIUM


def _severity_from_score(score: float) -> Severity:
    """CVSS 3.x bucket boundaries (NVD severity ratings)."""
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW


def _normalize_language(raw: str) -> DatasetLanguage:
    """Map CVEfixes ``programming_language`` to :class:`DatasetLanguage`."""
    return _LANGUAGE_MAP.get(str(raw).strip().lower(), DatasetLanguage.OTHER)


def _canonicalize_repo_url(url: str) -> str:
    """Reduce a GitHub URL to ``owner/repo``; pass-through anything else.

    The fallback (returning the raw URL) keeps ``project_id`` non-empty
    so the schema's ``min_length=1`` validator stays happy. CVEfixes
    rows that came from non-GitHub repos still parse — they just keep
    a verbose ``project_id``.
    """
    text = (url or "").strip()
    if not text:
        return "unknown"
    match = _GITHUB_HTTPS_RE.match(text) or _GITHUB_SSH_RE.match(text)
    if match:
        owner, repo = match.group(1), match.group(2)
        return f"{owner}/{repo}"
    return text


def _normalize_method_name(raw: str | None) -> str | None:
    """Sanitise method name: empty / placeholder strings → ``None``."""
    if raw is None:
        return None
    text = str(raw).strip()
    if not text or text == "<unknown>":
        return None
    return text


def _normalize_commit_hash(raw: str | None) -> str | None:
    """Return ``raw`` if it looks like a git SHA, else ``None`` (no raise)."""
    if raw is None:
        return None
    text = str(raw).strip().lower()
    if not text:
        return None
    if _COMMIT_HASH_RE.match(text):
        return text
    return None


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def from_cvefixes_row(row: dict[str, Any]) -> UniformVulnRecord:
    """Convert one CVEfixes JOIN row into a :class:`UniformVulnRecord`.

    Required keys (mapping to the canonical SQL ``SELECT``):

    - ``filename`` (from ``file_change``)
    - ``programming_language``
    - ``start_line``, ``end_line`` (from ``method_change``)
    - ``repo_url`` (from ``repository``)

    Optional keys (gracefully missing → ``None`` / fallback):

    - ``cve_id``, ``cwe_id``, ``cwe_name``, ``severity``
    - ``method_name``, ``hash`` (the file_change commit SHA)

    Raises :class:`ValueError` if ``start_line``/``end_line`` are absent
    or below 1 — without a meaningful line range we cannot satisfy the
    :class:`UniformVulnRecord` schema, and silently dropping such rows
    would mask data-quality issues upstream.
    """
    try:
        filename = row["filename"]
        programming_language = row["programming_language"]
        repo_url = row["repo_url"]
    except KeyError as exc:
        raise ValueError(f"CVEfixes row missing required field: {exc}") from exc

    line_start = _coerce_line(row.get("start_line"), "start_line")
    line_end = _coerce_line(row.get("end_line"), "end_line")
    if line_end < line_start:
        raise ValueError(
            f"CVEfixes row has line_end ({line_end}) < line_start ({line_start})"
        )

    return UniformVulnRecord(
        record_id=record_id_v4(),
        source_dataset=SourceDataset.CVEFIXES,
        project_id=_canonicalize_repo_url(repo_url),
        file_path=str(filename),
        function_name=_normalize_method_name(row.get("method_name")),
        line_start=line_start,
        line_end=line_end,
        cwe_id=_normalize_cwe_id(row.get("cwe_id")),
        cwe_name=row.get("cwe_name") or "Unspecified",
        severity=_normalize_severity(row.get("severity")),
        label=1,  # CVEfixes contains fix-commits → ground-truth positives.
        cve_id=row.get("cve_id"),
        language=_normalize_language(programming_language),
        commit_hash=_normalize_commit_hash(row.get("hash")),
        annotation_origin=AnnotationOrigin.AUTOMATIC,
        notes="",
    )


def _coerce_line(value: Any, field_name: str) -> int:
    """Convert a SQL line value to a positive ``int`` or raise."""
    if value is None:
        raise ValueError(
            f"CVEfixes row has invalid line range: {field_name} is None"
        )
    try:
        n = int(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(
            f"CVEfixes row has non-integer {field_name}: {value!r}"
        ) from exc
    if n < 1:
        raise ValueError(
            f"CVEfixes row has invalid line range: {field_name} = {n} < 1"
        )
    return n


__all__ = ["from_cvefixes_row"]
