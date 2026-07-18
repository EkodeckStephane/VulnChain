"""ESLint security baseline wrapper (Story S8.3).

ESLint with the ``eslint-plugin-security`` plugin is the JavaScript /
TypeScript counterpart to Bandit (Python) and Semgrep (multi-language)
in the experimentation guide §3.2 baseline $C_1$. This module exposes:

- :func:`parse_eslint_output` — pure JSON-to-:class:`UniformDetection`
  parser, testable in CI without ESLint installed. Accepts a flat list
  of file entries (ESLint's native shape).
- :func:`run_eslint` — subprocess wrapper that invokes ``eslint
  --format json --ext .js,.jsx,.ts,.tsx,.mjs,.cjs <path>``, accepts
  ESLint exit codes 0 (clean) and 1 (findings present) as success,
  parses stdout, and returns the same list.

Differences with the Bandit / Semgrep wrappers:

* **Top-level shape** — ESLint emits ``list[dict]`` (one entry per
  scanned file) rather than ``{"results": [...]}``; the parser flattens
  the nested ``messages`` arrays.
* **CWE mapping** — ESLint does not emit CWE; we resolve it from the
  ``ruleId`` (e.g. ``security/detect-eval-with-expression`` → CWE-95)
  via :data:`_RULE_TO_CWE`. Rules outside this table fall back to
  ``CWE-NONE``.
* **Severity** — ESLint encodes severity as ``2`` (error) / ``1``
  (warning) / ``0`` (off, not emitted in output).
* **Confidence** — ESLint exposes none; the wrapper hardcodes ``0.5``
  (mid-uncertainty) to keep the schema populated.
* **Path normalisation** — ESLint emits absolute paths; the wrapper
  re-relativises them against ``project_path`` for symmetry with
  Bandit/Semgrep.

Determinism (P1): for a fixed source tree, ESLint version, and config,
the JSON output is deterministic. Order is preserved (file emission
order, then message order within each file).
"""

from __future__ import annotations

import json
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
# Mappings
# ---------------------------------------------------------------------------


# Severity is an int in ESLint output: 2 = error, 1 = warning. 0 (off)
# should never appear; it falls through to MEDIUM as a defensive default.
_SEVERITY_MAP: dict[int, Severity] = {
    2: Severity.HIGH,
    1: Severity.MEDIUM,
}

# Source: eslint-plugin-security README + CWE community mapping. The
# plugin is in maintenance, the rule set is stable (~14 rules); adding
# a row should be done as an explicit code change with citation.
_RULE_TO_CWE: dict[str, str] = {
    "security/detect-buffer-noassert": "CWE-119",
    "security/detect-child-process": "CWE-78",
    "security/detect-disable-mustache-escape": "CWE-79",
    "security/detect-eval-with-expression": "CWE-95",
    "security/detect-new-buffer": "CWE-119",
    "security/detect-no-csrf-before-method-override": "CWE-352",
    "security/detect-non-literal-fs-filename": "CWE-22",
    "security/detect-non-literal-regexp": "CWE-1333",
    "security/detect-non-literal-require": "CWE-95",
    "security/detect-object-injection": "CWE-915",
    "security/detect-possible-timing-attacks": "CWE-208",
    "security/detect-pseudoRandomBytes": "CWE-330",
    "security/detect-unsafe-regex": "CWE-1333",
    "security/detect-bidi-characters": "CWE-1007",
}

# File-extension → DatasetLanguage. ESLint covers JS / TS variants only.
_LANGUAGE_BY_EXT: dict[str, DatasetLanguage] = {
    ".js": DatasetLanguage.JAVASCRIPT,
    ".jsx": DatasetLanguage.JAVASCRIPT,
    ".mjs": DatasetLanguage.JAVASCRIPT,
    ".cjs": DatasetLanguage.JAVASCRIPT,
    ".ts": DatasetLanguage.TYPESCRIPT,
    ".tsx": DatasetLanguage.TYPESCRIPT,
}

_DEFAULT_CONFIDENCE = 0.5
_NOTES_MAX_LEN = 200
_DEFAULT_TIMEOUT_S = 600.0
_DEFAULT_EXTS: tuple[str, ...] = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")


# ---------------------------------------------------------------------------
# Normalisation helpers
# ---------------------------------------------------------------------------


def _severity_from_eslint(raw: int | None) -> Severity:
    """Map ESLint's int severity (2 / 1 / 0) to the schema enum.

    Anything outside the known mapping (incl. ``0`` and ``None``) falls
    back to :attr:`Severity.MEDIUM` as a neutral default.
    """
    if raw is None:
        return Severity.MEDIUM
    return _SEVERITY_MAP.get(int(raw), Severity.MEDIUM)


def _cwe_from_rule(rule_id: str | None) -> str:
    """Resolve a CWE id from a rule id, falling back to ``CWE-NONE``."""
    if not rule_id:
        return "CWE-NONE"
    return _RULE_TO_CWE.get(rule_id, "CWE-NONE")


def _language_from_path(path: str) -> DatasetLanguage:
    suffix = PurePosixPath(path).suffix.lower()
    return _LANGUAGE_BY_EXT.get(suffix, DatasetLanguage.OTHER)


def _relativize(path: str, root: Path | str | None) -> str:
    """Strip ``root`` from ``path`` so it becomes project-relative.

    ESLint emits absolute paths; Bandit and Semgrep emit relative ones.
    Re-relativising here keeps detections from the three tools
    comparable on ``(file_path, line)`` tuples downstream (H1).

    If ``root`` is None or ``path`` does not start with it, ``path`` is
    returned unchanged.
    """
    if root is None:
        return path
    root_str = str(root).rstrip("/")
    if not root_str:
        return path
    prefix = root_str + "/"
    if path.startswith(prefix):
        return path[len(prefix):]
    if path == root_str:
        return path
    return path


def _line_range(message: dict[str, Any]) -> tuple[int, int]:
    """Resolve ``(line_start, line_end)`` from an ESLint message dict.

    ``line`` is mandatory (≥ 1); ``endLine`` is optional and clamped
    to ``line_start`` when missing or smaller (defensive).
    """
    line = message.get("line")
    if not isinstance(line, int) or line < 1:
        raise ValueError(f"ESLint message has invalid line: {line!r}")
    end_line_raw = message.get("endLine")
    end_line = end_line_raw if isinstance(end_line_raw, int) and end_line_raw >= line else line
    return line, end_line


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def parse_eslint_output(
    payload: list[dict[str, Any]],
    *,
    project_id: str,
    source_dataset: SourceDataset = SourceDataset.CTF,
    root: Path | str | None = None,
) -> list[UniformDetection]:
    """Convert an ESLint JSON output into a list of :class:`UniformDetection`.

    The ESLint payload is a flat list of file entries; each entry has a
    ``messages`` array with the actual findings. Files with empty
    ``messages`` produce no detections.

    ``root`` (typically the scanned project path) is used to
    re-relativise the absolute paths ESLint emits. Pass ``None`` if the
    paths are already relative or if absolute paths are desired.
    """
    detections: list[UniformDetection] = []
    for file_entry in payload:
        file_path_abs = file_entry.get("filePath")
        if not isinstance(file_path_abs, str):
            continue
        file_path = _relativize(file_path_abs, root)
        for message in file_entry.get("messages", []) or []:
            line_start, line_end = _line_range(message)
            rule_id = message.get("ruleId")
            text = message.get("message", "")
            snippet = f"[{rule_id}] {text}"[:_NOTES_MAX_LEN] if rule_id else text[:_NOTES_MAX_LEN]
            detections.append(
                UniformDetection(
                    record_id=record_id_v4(),
                    source_dataset=source_dataset,
                    project_id=project_id,
                    file_path=file_path,
                    function_name=None,
                    line_start=line_start,
                    line_end=line_end,
                    cwe_id=_cwe_from_rule(rule_id),
                    cwe_name="Unspecified",
                    severity=_severity_from_eslint(message.get("severity")),
                    cve_id=None,
                    language=_language_from_path(file_path),
                    commit_hash=None,
                    notes=snippet,
                    tool=Tool.ESLINT_SECURITY,
                    confidence=_DEFAULT_CONFIDENCE,
                )
            )
    return detections


def run_eslint(
    project_path: Path | str,
    *,
    project_id: str,
    source_dataset: SourceDataset = SourceDataset.CTF,
    config_path: Path | str | None = None,
    exts: tuple[str, ...] = _DEFAULT_EXTS,
    timeout: float = _DEFAULT_TIMEOUT_S,
) -> list[UniformDetection]:
    """Run ESLint on ``project_path`` and return parsed detections.

    Invokes ``eslint --format json [--config <config_path>] --ext
    <exts> <project_path>``. Accepts exit codes 0 (no findings) and 1
    (findings present); any other code raises :class:`RuntimeError`
    with stderr included.

    The ESLint binary (and the ``eslint-plugin-security`` plugin) must
    be installed and reachable from the project's resolution scope or
    via ``config_path``. Without a working ESLint config, ESLint exits
    with code 2 ("No ESLint configuration found") and the wrapper will
    raise.
    """
    cmd: list[str] = ["eslint", "--format", "json"]
    if config_path is not None:
        cmd.extend(["--config", str(config_path)])
    cmd.extend(["--ext", ",".join(exts), str(project_path)])
    completed = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if completed.returncode not in (0, 1):
        raise RuntimeError(
            f"eslint exited with code {completed.returncode}: "
            f"{completed.stderr.strip() or '<no stderr>'}"
        )
    if not completed.stdout.strip():
        raise RuntimeError("eslint produced empty stdout (cannot parse JSON)")
    try:
        payload = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError(
            f"eslint stdout is not valid JSON: {exc.msg}"
        ) from exc
    if not isinstance(payload, list):
        raise RuntimeError(
            "eslint stdout is not a JSON array as expected by --format json"
        )
    return parse_eslint_output(
        payload,
        project_id=project_id,
        source_dataset=source_dataset,
        root=project_path,
    )


__all__ = ["parse_eslint_output", "run_eslint"]
