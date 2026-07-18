"""Semgrep baseline wrapper (Story S8.2).

Semgrep is a polyglot SAST tool listed in the experimentation guide
§3.2 as part of the $C_1$ baseline family. This module exposes:

- :func:`parse_semgrep_output` — pure JSON-to-:class:`UniformDetection`
  parser, testable in CI without Semgrep installed.
- :func:`run_semgrep` — subprocess wrapper that invokes ``semgrep scan
  --config auto --json --quiet <path>``, accepts Semgrep's exit codes
  0 (no findings) and 1 (findings present) as success, parses stdout,
  and returns the same list of detections as the parser.

Differences with the Bandit wrapper (S8.1):

* **Multi-language** — the parser detects the language **per finding**
  from the file extension, so a single Semgrep run can yield Python,
  JavaScript, and TypeScript detections in the same list.
* **Severity** — Semgrep uses ``ERROR/WARNING/INFO``, mapped to the
  schema's ``HIGH/MEDIUM/LOW`` (community SARIF convention).
* **CWE encoding** — Semgrep emits CWE as a string ``"CWE-NN: name"``
  or a list of such strings; we extract the first numeric id.

Determinism (P1): for a fixed source tree, fixed Semgrep version, and
fixed ruleset, the JSON output is deterministic. The wrapper preserves
Semgrep's emission order so the result list is reproducible.
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path, PurePosixPath
from typing import Any

from ...datasets.schema import (
    DatasetLanguage,
    Severity,
    SourceDataset,
    Tool,
    UniformDetection,
    record_id_v4,
)

# ---------------------------------------------------------------------------
# Mappings (Semgrep severity / confidence / language → schema values)
# ---------------------------------------------------------------------------


# Semgrep severity vocabulary differs from Bandit's HIGH/MEDIUM/LOW.
# The mapping below is the SARIF / GitHub Code Scanning convention.
_SEVERITY_MAP: dict[str, Severity] = {
    "ERROR": Severity.HIGH,
    "WARNING": Severity.MEDIUM,
    "INFO": Severity.LOW,
}

# Same numeric values as the Bandit wrapper but kept independent so the
# two tools can evolve their confidence vocabularies separately.
_CONFIDENCE_MAP: dict[str, float] = {
    "HIGH": 0.9,
    "MEDIUM": 0.6,
    "LOW": 0.3,
}

# File-extension → DatasetLanguage. Semgrep's ``auto`` ruleset spans
# many languages; the schema only differentiates Python / JS / TS,
# everything else collapses to OTHER.
_LANGUAGE_BY_EXT: dict[str, DatasetLanguage] = {
    ".py": DatasetLanguage.PYTHON,
    ".pyi": DatasetLanguage.PYTHON,
    ".js": DatasetLanguage.JAVASCRIPT,
    ".jsx": DatasetLanguage.JAVASCRIPT,
    ".mjs": DatasetLanguage.JAVASCRIPT,
    ".cjs": DatasetLanguage.JAVASCRIPT,
    ".ts": DatasetLanguage.TYPESCRIPT,
    ".tsx": DatasetLanguage.TYPESCRIPT,
}

# Truncation budget for the ``notes`` field (consistent with S8.1).
_NOTES_MAX_LEN = 200

# Regex extracting the first ``CWE-N`` id from a string or concatenation.
_CWE_RE = re.compile(r"CWE-(\d+)", re.IGNORECASE)

# Subprocess timeout — Semgrep ``auto`` downloads/caches rules and
# analyses multiple ASTs; allow 10 minutes for monorepo edge cases.
_DEFAULT_TIMEOUT_S = 600.0


# ---------------------------------------------------------------------------
# Normalisation helpers
# ---------------------------------------------------------------------------


def _extract_cwe(meta_cwe: Any) -> str:
    """Extract a canonical ``CWE-N`` from Semgrep's ``metadata.cwe``.

    Semgrep emits this field in three observed shapes:

    - a string ``"CWE-89: SQL Injection"`` (most common),
    - a list of such strings (rule maps to multiple CWE),
    - missing or ``None`` (rules that don't tag a CWE).

    We pick the first numeric id matched by :data:`_CWE_RE` (case
    insensitive) and fall back to ``"CWE-NONE"`` otherwise. The choice
    of "first match" follows Semgrep's own SARIF export convention.
    """
    if meta_cwe is None:
        return "CWE-NONE"
    if isinstance(meta_cwe, list):
        haystack = " ".join(str(item) for item in meta_cwe)
    else:
        haystack = str(meta_cwe)
    match = _CWE_RE.search(haystack)
    if match is None:
        return "CWE-NONE"
    return f"CWE-{int(match.group(1))}"


def _severity_from_semgrep(raw: str | None) -> Severity:
    if not raw:
        return Severity.MEDIUM
    return _SEVERITY_MAP.get(str(raw).strip().upper(), Severity.MEDIUM)


def _confidence_from_semgrep(raw: str | None) -> float:
    if not raw:
        return 0.5
    return _CONFIDENCE_MAP.get(str(raw).strip().upper(), 0.5)


def _language_from_path(path: str) -> DatasetLanguage:
    """Resolve the dataset language from the file extension."""
    suffix = PurePosixPath(path).suffix.lower()
    return _LANGUAGE_BY_EXT.get(suffix, DatasetLanguage.OTHER)


def _line_range(start: dict[str, Any], end: dict[str, Any]) -> tuple[int, int]:
    """Resolve ``(line_start, line_end)`` from Semgrep's location dicts.

    ``start.line`` is mandatory (≥ 1); ``end.line`` is optional and
    clamped to ``line_start`` when missing or smaller (defensive).
    """
    line_start = start.get("line") if isinstance(start, dict) else None
    if not isinstance(line_start, int) or line_start < 1:
        raise ValueError(
            f"Semgrep finding has invalid start.line: {line_start!r}"
        )
    line_end_raw = end.get("line") if isinstance(end, dict) else None
    if isinstance(line_end_raw, int) and line_end_raw >= line_start:
        line_end = line_end_raw
    else:
        line_end = line_start
    return line_start, line_end


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def parse_semgrep_output(
    payload: dict[str, Any],
    *,
    project_id: str,
    source_dataset: SourceDataset = SourceDataset.CTF,
) -> list[UniformDetection]:
    """Convert a Semgrep JSON output into a list of :class:`UniformDetection`.

    Iterates over ``payload["results"]`` in emission order. Each finding
    becomes a single ``UniformDetection`` with ``tool=Tool.SEMGREP`` and
    ``language`` derived from the file extension.

    The caller passes ``source_dataset`` so detections are tagged
    according to the project class (CTF / CVE). Defaults to CTF — the
    experimentation notebook overrides per-project.
    """
    detections: list[UniformDetection] = []
    for finding in payload.get("results", []):
        extra = finding.get("extra") or {}
        metadata = extra.get("metadata") or {}
        line_start, line_end = _line_range(
            finding.get("start") or {}, finding.get("end") or {}
        )
        cwe_id = _extract_cwe(metadata.get("cwe"))
        snippet = (extra.get("lines") or extra.get("message") or "")[
            :_NOTES_MAX_LEN
        ]
        detections.append(
            UniformDetection(
                record_id=record_id_v4(),
                source_dataset=source_dataset,
                project_id=project_id,
                file_path=str(finding["path"]),
                function_name=None,  # Semgrep doesn't reliably report it.
                line_start=line_start,
                line_end=line_end,
                cwe_id=cwe_id,
                cwe_name="Unspecified",  # MITRE enrichment deferred.
                severity=_severity_from_semgrep(extra.get("severity")),
                cve_id=None,
                language=_language_from_path(str(finding["path"])),
                commit_hash=None,
                notes=snippet,
                tool=Tool.SEMGREP,
                confidence=_confidence_from_semgrep(metadata.get("confidence")),
            )
        )
    return detections


def run_semgrep(
    project_path: Path | str,
    *,
    project_id: str,
    source_dataset: SourceDataset = SourceDataset.CTF,
    config: str = "auto",
    timeout: float = _DEFAULT_TIMEOUT_S,
) -> list[UniformDetection]:
    """Run Semgrep on ``project_path`` and return parsed detections.

    Invokes ``semgrep scan --config <config> --json --quiet <path>`` and
    accepts both exit codes 0 (no findings) and 1 (findings present) as
    success — Semgrep signals "found something" with returncode 1. Any
    other exit code (typically 2 = internal error) raises
    :class:`RuntimeError` with the captured stderr.

    The Semgrep binary must be installed and on ``PATH``; otherwise
    :class:`FileNotFoundError` propagates unchanged.
    """
    cmd = [
        "semgrep",
        "scan",
        "--config",
        config,
        "--json",
        "--quiet",
        str(project_path),
    ]
    completed = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if completed.returncode not in (0, 1):
        raise RuntimeError(
            f"semgrep exited with code {completed.returncode}: "
            f"{completed.stderr.strip() or '<no stderr>'}"
        )
    if not completed.stdout.strip():
        raise RuntimeError("semgrep produced empty stdout (cannot parse JSON)")
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"semgrep stdout is not valid JSON: {exc.msg}"
        ) from exc
    return parse_semgrep_output(
        payload, project_id=project_id, source_dataset=source_dataset
    )


__all__ = ["parse_semgrep_output", "run_semgrep"]
