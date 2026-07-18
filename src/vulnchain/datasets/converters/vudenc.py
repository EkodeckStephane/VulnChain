"""VUDENC → :class:`UniformVulnRecord` converter (Story S7.3).

VUDENC [Wartschinski et al., 2022] is a Python-only vulnerability dataset
covering 7 CWE classes (SQLi, XSS, command injection, CSRF, RCE, path
disclosure, open redirect). The guide (§2.2) retains it as the high-fidelity
Python source for H1.

Like the CVEfixes converter (S7.2), this module exposes a *pure*
entry-level function: the notebook (or future CLI) is responsible for
parsing VUDENC's nested JSON layout (``repo → commit → files →
badparts``) and feeding flat entries into :func:`from_vudenc_entry`.

Key invariants enforced by the converter (irrespective of input):

- ``source_dataset = VUDENC``
- ``language = PYTHON`` (VUDENC is Python-only by construction)
- ``label = 1`` (entries are vulnerable code, not safe baselines)
- ``cve_id = None`` (commit-based dataset, not CVE-based)
- ``function_name = None`` (line-level dataset, no method extraction)
- ``annotation_origin = AUTOMATIC`` (commit-keyword mining)
"""

from __future__ import annotations

from typing import Any

from ..schema import (
    AnnotationOrigin,
    DatasetLanguage,
    Severity,
    SourceDataset,
    UniformVulnRecord,
    record_id_v4,
)
from .cvefixes import _coerce_line, _normalize_commit_hash

# ---------------------------------------------------------------------------
# VUDENC class → CWE lookup tables
# ---------------------------------------------------------------------------

# Canonical CWE names from MITRE (https://cwe.mitre.org/data/definitions/...).
_VUDENC_CWE_MAP: dict[str, tuple[str, str]] = {
    "sql": ("CWE-89", "SQL Injection"),
    "xss": ("CWE-79", "Cross-site Scripting"),
    "command_injection": ("CWE-78", "OS Command Injection"),
    "xsrf": ("CWE-352", "Cross-Site Request Forgery"),
    "remote_code_execution": ("CWE-94", "Code Injection"),
    "path_disclosure": ("CWE-22", "Path Traversal"),
    "open_redirect": ("CWE-601", "URL Redirection to Untrusted Site"),
}

# Conservative severity heuristic. Aligned with typical NVD ratings for
# each CWE class. The notebook H1 may override per-record if needed.
_VUDENC_SEVERITY_MAP: dict[str, Severity] = {
    "sql": Severity.HIGH,
    "xss": Severity.HIGH,
    "command_injection": Severity.HIGH,
    "xsrf": Severity.MEDIUM,
    "remote_code_execution": Severity.HIGH,
    "path_disclosure": Severity.MEDIUM,
    "open_redirect": Severity.MEDIUM,
}

_NOTES_MAX_LEN = 200


def _lookup_class(vuln_class: str) -> tuple[str, str, Severity]:
    """Resolve a VUDENC class to ``(cwe_id, cwe_name, severity)``.

    Falls back to ``("CWE-NONE", "Unspecified", MEDIUM)`` for unknown
    classes — the notebook can post-filter if it needs strict matching.
    Lookup is case-insensitive on the class name.
    """
    key = vuln_class.strip().lower()
    cwe = _VUDENC_CWE_MAP.get(key)
    sev = _VUDENC_SEVERITY_MAP.get(key, Severity.MEDIUM)
    if cwe is None:
        return ("CWE-NONE", "Unspecified", sev)
    cwe_id, cwe_name = cwe
    return (cwe_id, cwe_name, sev)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def from_vudenc_entry(entry: dict[str, Any]) -> UniformVulnRecord:
    """Convert one flat VUDENC entry into a :class:`UniformVulnRecord`.

    Required keys:

    - ``repo`` — GitHub-style ``owner/repo`` identifier (VUDENC's top-level key).
    - ``file_path`` — path within the repository.
    - ``vuln_class`` — one of the 7 VUDENC class names (case-insensitive).
    - ``line_start``, ``line_end`` — bounds of the vulnerable region.

    Optional keys (gracefully missing → default):

    - ``commit`` — the fix commit SHA (normalised to hex 7-40 or ``None``).
    - ``code_snippet`` — the offending source line(s); truncated to
      :data:`_NOTES_MAX_LEN` characters before being stored in ``notes``.

    Raises :class:`ValueError` for missing required keys, non-positive
    line numbers, or ``line_end < line_start``.
    """
    try:
        repo = entry["repo"]
        file_path = entry["file_path"]
        vuln_class = entry["vuln_class"]
    except KeyError as exc:
        raise ValueError(f"VUDENC entry missing required field: {exc}") from exc

    line_start = _coerce_line(entry.get("line_start"), "line_start")
    line_end = _coerce_line(entry.get("line_end"), "line_end")
    if line_end < line_start:
        raise ValueError(
            f"VUDENC entry has line_end ({line_end}) < line_start ({line_start})"
        )

    cwe_id, cwe_name, severity = _lookup_class(str(vuln_class))
    notes = (entry.get("code_snippet") or "")[:_NOTES_MAX_LEN]

    return UniformVulnRecord(
        record_id=record_id_v4(),
        source_dataset=SourceDataset.VUDENC,
        project_id=str(repo),
        file_path=str(file_path),
        function_name=None,  # VUDENC is line-level, not method-level.
        line_start=line_start,
        line_end=line_end,
        cwe_id=cwe_id,
        cwe_name=cwe_name,
        severity=severity,
        label=1,  # VUDENC entries are vulnerable badparts.
        cve_id=None,  # commit-based dataset, no CVE mapping.
        language=DatasetLanguage.PYTHON,  # VUDENC is Python-only.
        commit_hash=_normalize_commit_hash(entry.get("commit")),
        annotation_origin=AnnotationOrigin.AUTOMATIC,
        notes=notes,
    )


__all__ = ["from_vudenc_entry"]
