"""Bandit (PyCQA) baseline wrapper (Story S8.1).

Bandit is a Python-only SAST tool listed in the experimentation guide
§3.2 as part of the $C_1$ baseline family. This module exposes:

- :func:`parse_bandit_output` — pure JSON-to-:class:`UniformDetection`
  parser, testable in CI without Bandit installed.
- :func:`run_bandit` — subprocess wrapper that invokes ``bandit -r ...
  -f json --quiet``, accepts Bandit's exit codes 0 (clean) and 1
  (issues found) as success, parses stdout, and returns the same list
  of detections as the parser.

Determinism (P1): Bandit's output for a fixed source tree and version
is deterministic by construction (no RNG, no LLM call). The wrapper
preserves Bandit's emission order, so the result list is reproducible.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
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
# Mappings (Bandit string severity / confidence → schema values)
# ---------------------------------------------------------------------------


_SEVERITY_MAP: dict[str, Severity] = {
    "HIGH": Severity.HIGH,
    "MEDIUM": Severity.MEDIUM,
    "LOW": Severity.LOW,
}

# Bandit reports confidence as discrete buckets, not probabilities.
# Equispaced values around 0.6 (Bandit's "medium") give enough spread
# to differentiate detections downstream while staying inside [0, 1].
_CONFIDENCE_MAP: dict[str, float] = {
    "HIGH": 0.9,
    "MEDIUM": 0.6,
    "LOW": 0.3,
}

# Truncation budget for the ``notes`` field (consistent with VUDENC converter).
_NOTES_MAX_LEN = 200

# Subprocess timeout — Bandit on a few-thousand-file project completes
# in under a minute; 300s is room for monorepo edge cases.
_DEFAULT_TIMEOUT_S = 300.0


# ---------------------------------------------------------------------------
# Normalisation helpers
# ---------------------------------------------------------------------------


def _normalize_cwe_id(cwe_obj: Any) -> str:
    """Extract a canonical ``CWE-N`` from Bandit's ``issue_cwe`` field.

    Across Bandit versions the field shape varies:
    - dict ``{"id": 89, "link": "..."}`` (recent versions),
    - bare int ``89``,
    - missing or ``None``.

    Falls back to ``"CWE-NONE"`` when no integer can be extracted.
    """
    if cwe_obj is None:
        return "CWE-NONE"
    if isinstance(cwe_obj, int):
        return f"CWE-{cwe_obj}"
    if isinstance(cwe_obj, dict):
        raw_id = cwe_obj.get("id")
        if isinstance(raw_id, int):
            return f"CWE-{raw_id}"
        if isinstance(raw_id, str) and raw_id.isdigit():
            return f"CWE-{int(raw_id)}"
    return "CWE-NONE"


def _severity_from_bandit(raw: str | None) -> Severity:
    if not raw:
        return Severity.MEDIUM
    return _SEVERITY_MAP.get(str(raw).strip().upper(), Severity.MEDIUM)


def _confidence_from_bandit(raw: str | None) -> float:
    if not raw:
        return 0.5
    return _CONFIDENCE_MAP.get(str(raw).strip().upper(), 0.5)


def _line_range(issue: dict[str, Any]) -> tuple[int, int]:
    """Resolve ``(line_start, line_end)`` from Bandit's two line fields.

    ``line_number`` is mandatory (≥ 1). ``line_range`` is optional and,
    when a non-empty list, gives the highest line covered by the issue.
    """
    line_number = issue.get("line_number")
    if not isinstance(line_number, int) or line_number < 1:
        raise ValueError(
            f"Bandit issue has invalid line_number: {line_number!r}"
        )
    line_range = issue.get("line_range")
    if isinstance(line_range, list) and line_range:
        line_end = max(int(x) for x in line_range)
    else:
        line_end = line_number
    if line_end < line_number:
        line_end = line_number
    return line_number, line_end


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def parse_bandit_output(
    payload: dict[str, Any],
    *,
    project_id: str,
    source_dataset: SourceDataset = SourceDataset.CTF,
) -> list[UniformDetection]:
    """Convert a Bandit JSON output into a list of :class:`UniformDetection`.

    Iterates over ``payload["results"]`` in emission order. Each issue
    becomes a single ``UniformDetection`` with ``tool=Tool.BANDIT`` and
    ``language=PYTHON`` (Bandit is Python-only).

    The caller passes ``source_dataset`` so detections are tagged
    according to the project class (CTF for Vulpy/PyGoat/..., CVE for
    PyLoad/Werkzeug/...). Defaults to CTF — the experimentation
    notebook overrides per-project.
    """
    detections: list[UniformDetection] = []
    for issue in payload.get("results", []):
        line_start, line_end = _line_range(issue)
        cwe_id = _normalize_cwe_id(issue.get("issue_cwe"))
        snippet = (issue.get("code") or "")[:_NOTES_MAX_LEN]
        detections.append(
            UniformDetection(
                record_id=record_id_v4(),
                source_dataset=source_dataset,
                project_id=project_id,
                file_path=str(issue["filename"]),
                function_name=None,  # Bandit doesn't report a method name.
                line_start=line_start,
                line_end=line_end,
                cwe_id=cwe_id,
                cwe_name="Unspecified",  # MITRE enrichment deferred.
                severity=_severity_from_bandit(issue.get("issue_severity")),
                cve_id=None,
                language=DatasetLanguage.PYTHON,
                commit_hash=None,
                notes=snippet,
                tool=Tool.BANDIT,
                confidence=_confidence_from_bandit(issue.get("issue_confidence")),
            )
        )
    return detections


def run_bandit(
    project_path: Path | str,
    *,
    project_id: str,
    source_dataset: SourceDataset = SourceDataset.CTF,
    timeout: float = _DEFAULT_TIMEOUT_S,
) -> list[UniformDetection]:
    """Run Bandit on ``project_path`` and return parsed detections.

    Invokes ``bandit -r <path> -f json --quiet`` and accepts both exit
    codes 0 (clean) and 1 (issues found) as success — Bandit
    intentionally signals "found issues" with a non-zero exit. Any other
    exit code raises :class:`RuntimeError` with the captured stderr.

    The Bandit binary must be installed and on ``PATH``; otherwise
    :class:`FileNotFoundError` propagates unchanged.
    """
    cmd = ["bandit", "-r", str(project_path), "-f", "json", "--quiet"]
    completed = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    # Bandit returns 1 when issues are found — that is success for us.
    if completed.returncode not in (0, 1):
        raise RuntimeError(
            f"bandit exited with code {completed.returncode}: "
            f"{completed.stderr.strip() or '<no stderr>'}"
        )
    if not completed.stdout.strip():
        raise RuntimeError("bandit produced empty stdout (cannot parse JSON)")
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"bandit stdout is not valid JSON: {exc.msg}"
        ) from exc
    return parse_bandit_output(
        payload, project_id=project_id, source_dataset=source_dataset
    )


__all__ = ["parse_bandit_output", "run_bandit"]
