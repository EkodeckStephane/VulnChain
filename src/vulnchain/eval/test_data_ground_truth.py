"""Adapter for the ``test_data/ground_truth`` YAML schema (Story S17.1).

The ``test_data`` ground-truth files use a richer, hand-authored schema than the
historical ``ProjectGroundTruth`` (used for the v1 ctf_projects). Differences:

- ``cwe`` may be a single id (``CWE-89``) **or** a list (``[CWE-307, CWE-613]``);
- ``files`` is a **list** of involved files (no per-vulnerability line number);
- there is no ``commit_sha``;
- each vulnerability carries a ``detection_profile`` with ``h1`` / ``h2`` / ``h3``
  flags (bool, or the strings ``"marginal"`` / ``"possible"``), plus optional
  ``chains_with`` and ``amplifies`` cross-references (useful for H2).

This module converts that schema into the existing
:class:`~vulnchain.eval.ground_truth.ProjectGroundTruth` so the whole matching /
metrics pipeline keeps working unchanged, **and** exposes the richer per-vuln
records for the H2/H3 analyses.

Modelling decisions (cf. Story S17.1 "Décisions de modélisation"):

- **H1 truth key = (primary file, CWE)**, where the primary file is the first of
  ``files``. A multi-CWE vulnerability yields one key per CWE. This avoids
  inflating the recall denominator by counting every listed file as a distinct
  target. Documented and reversible.
- **No line number** → ``line=None``; matching falls back to ``(file, CWE)``.
- **commit_sha** → ``"0000000"`` (valid hex placeholder; matching ignores it).

Nothing here fabricates data: every field comes from the real YAML.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path

import yaml

from ..datasets.schema import UniformDetection
from .ground_truth import ProjectGroundTruth, VulnerabilityAnnotation

# Minimal CWE → human name map for the families exercised by test_data.
# Falls back to the CWE id itself when unknown (the field only needs to be
# non-empty for the existing model).
_CWE_NAMES: dict[str, str] = {
    "CWE-20": "Improper Input Validation",
    "CWE-22": "Path Traversal",
    "CWE-78": "OS Command Injection",
    "CWE-79": "Cross-site Scripting",
    "CWE-89": "SQL Injection",
    "CWE-94": "Code Injection",
    "CWE-200": "Exposure of Sensitive Information",
    "CWE-209": "Information Exposure Through an Error Message",
    "CWE-287": "Improper Authentication",
    "CWE-307": "Improper Restriction of Excessive Authentication Attempts",
    "CWE-312": "Cleartext Storage of Sensitive Information",
    "CWE-327": "Use of a Broken or Risky Cryptographic Algorithm",
    "CWE-352": "Cross-Site Request Forgery (CSRF)",
    "CWE-434": "Unrestricted Upload of File with Dangerous Type",
    "CWE-489": "Active Debug Code",
    "CWE-502": "Deserialization of Untrusted Data",
    "CWE-611": "XML External Entity (XXE)",
    "CWE-613": "Insufficient Session Expiration",
    "CWE-639": "Authorization Bypass Through User-Controlled Key",
    "CWE-798": "Use of Hard-coded Credentials",
    "CWE-918": "Server-Side Request Forgery (SSRF)",
}

_PLACEHOLDER_COMMIT = "0000000"
_TRUTHY = frozenset({"true", "yes", "marginal", "possible"})

# CWE "families": CWEs that denote the *same finding* under a different label.
# Conservative on purpose — only genuinely-equivalent weaknesses are grouped, so
# matching credits relabels (e.g. debug code CWE-489 vs its info-exposure
# consequence CWE-209) WITHOUT collapsing distinct weakness types (XSS ≠ SQLi,
# path-traversal ≠ IDOR). A CWE absent from the map only matches itself.
_CWE_FAMILY: dict[str, str] = {
    # Debug / error / information exposure (often the same root cause).
    "CWE-489": "info-exposure", "CWE-209": "info-exposure",
    "CWE-215": "info-exposure", "CWE-532": "info-exposure", "CWE-200": "info-exposure",
    "CWE-359": "info-exposure",  # S21.1 — PII exposure is a flavour of info exposure
    # Session management.
    "CWE-613": "session", "CWE-384": "session", "CWE-614": "session",
    # Authorization / broken access control (IDOR family — NOT path traversal).
    "CWE-639": "authz", "CWE-862": "authz", "CWE-863": "authz",
    "CWE-285": "authz", "CWE-566": "authz", "CWE-306": "authz",
    "CWE-269": "authz",  # S21.1 — Improper Privilege Management is an authz failure
    "CWE-732": "authz",  # S21.1 — Permission Assignment is an authz primitive
    # Secrets — hardcoded / cleartext.
    "CWE-798": "secret", "CWE-259": "secret", "CWE-321": "secret", "CWE-312": "secret",
    # Weak cryptography (algorithms, primitives, randomness).
    "CWE-327": "crypto", "CWE-326": "crypto", "CWE-328": "crypto", "CWE-916": "crypto",
    "CWE-330": "crypto",  # S21.1 — insufficient randomness is a crypto-strength issue
    "CWE-338": "crypto",  # S21.1 — non-crypto PRNG used in security context
    # Brute force / excessive auth attempts.
    "CWE-307": "bruteforce", "CWE-1216": "bruteforce",
    "CWE-640": "bruteforce",  # S21.1 — weak password recovery (predictable code)
}


def _cwe_equivalent(a: str, b: str) -> bool:
    """True if two CWE ids denote the same finding (equal or same family)."""
    if a == b:
        return True
    fa, fb = _CWE_FAMILY.get(a), _CWE_FAMILY.get(b)
    return fa is not None and fa == fb


def _as_bool(value: object) -> bool:
    """Coerce a detection_profile flag (bool or str) to a boolean.

    ``True`` / ``"true"`` / ``"marginal"`` / ``"possible"`` / ``"yes"`` are
    truthy; everything else (``False`` / ``"false"`` / ``None`` / missing) is
    falsey. The soft strings count as truthy because the annotator means "this
    hypothesis is in scope, with caveats", not "out of scope".
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.strip().lower() in _TRUTHY
    return False


_CWE_TOKEN = re.compile(r"CWE-(?:\d+|NONE)")


def _cwe_list(raw: object) -> list[str]:
    """Normalise the ``cwe`` field into a flat list of valid CWE ids.

    Accepts a single id (``CWE-89``), a packed string (``CWE-200/CWE-312``),
    a parenthesised label (``CWE-352 (CSRF)``), or a YAML list mixing forms
    (``[CWE-307, CWE-613]``). Only substrings matching ``CWE-<n>`` are kept;
    malformed fragments are dropped (defensive — never crash on a human YAML).
    Order-preserving, de-duplicated.
    """
    if isinstance(raw, str):
        tokens = [raw]
    elif isinstance(raw, Iterable):
        tokens = [str(c) for c in raw]
    else:
        raise ValueError(f"unexpected cwe value: {raw!r}")
    out: list[str] = []
    for tok in tokens:
        for m in _CWE_TOKEN.findall(tok):
            if m not in out:
                out.append(m)
    return out


@dataclass(frozen=True)
class TestDataVuln:
    __test__ = False

    """Full record of a test_data ground-truth vulnerability (all fields kept)."""

    id: str
    name: str
    category: str
    cwes: tuple[str, ...]
    severity: str
    files: tuple[str, ...]
    h1: bool
    h2: bool
    h3: bool
    chains_with: tuple[str, ...] = field(default_factory=tuple)
    amplifies: tuple[str, ...] = field(default_factory=tuple)

    @property
    def primary_file(self) -> str:
        return self.files[0] if self.files else ""

    def files_relative_to_project(self, project: str) -> tuple[str, ...]:
        """Strip a leading ``<project>/`` from each file path.

        The test_data ground truth writes paths prefixed with the project name
        (``webapp_alpha/app/routes.py``), whereas detections are emitted
        relative to the project root (``app/routes.py``). This harmonises both
        sides so matching can succeed.
        """
        prefix = f"{project}/"
        return tuple(f[len(prefix):] if f.startswith(prefix) else f for f in self.files)


@dataclass(frozen=True)
class TestDataGroundTruth:
    __test__ = False

    """Parsed test_data ground truth, with H1-compatible projection."""

    project: str
    source_url: str
    stack: tuple[str, ...]
    vulns: tuple[TestDataVuln, ...]

    def h1(self) -> list[TestDataVuln]:
        return [v for v in self.vulns if v.h1]

    def h2(self) -> list[TestDataVuln]:
        return [v for v in self.vulns if v.h2]

    def h3(self) -> list[TestDataVuln]:
        return [v for v in self.vulns if v.h3]

    def as_project_ground_truth(self) -> ProjectGroundTruth:
        """Project to the legacy :class:`ProjectGroundTruth` for H1 matching.

        One :class:`VulnerabilityAnnotation` per (H1 vuln, primary file, CWE).
        ``expected_in_propagated`` mirrors the ``h2`` flag.
        """
        annotations: list[VulnerabilityAnnotation] = []
        for v in self.h1():
            primary = v.files_relative_to_project(self.project)
            primary_file = primary[0] if primary else v.primary_file
            for cwe in v.cwes:
                annotations.append(
                    VulnerabilityAnnotation(
                        file=primary_file,
                        line=None,
                        cwe_id=cwe,
                        cwe_name=_CWE_NAMES.get(cwe, cwe),
                        severity=v.severity,  # type: ignore[arg-type]
                        description=v.name,
                        expected_in_baseline=True,
                        expected_in_propagated=v.h2,
                    )
                )
        return ProjectGroundTruth(
            project=self.project,
            source_url=self.source_url or "unknown",
            commit_sha=_PLACEHOLDER_COMMIT,
            description=f"Adapted from test_data ({', '.join(self.stack)})",
            vulnerabilities=annotations,
        )

    def match_h1(
        self,
        detections: Iterable[UniformDetection],
        project_root: Path | str,
        analyzed_files: Iterable[str] | None = None,
    ) -> dict[str, float | int]:
        """Vuln-level H1 matching, tolerant to secondary files and CWE family.

        A ground-truth vulnerability counts as detected (TP) when **any**
        detection lands in **one of its files** (primary or secondary) with an
        **equivalent CWE** (exact or same family, cf. :data:`_CWE_FAMILY`). This
        removes two measurement artefacts of the strict (primary-file, exact-CWE)
        scheme: a sink detected in a template (secondary file) and a relabel of
        the same finding (e.g. CWE-489↔CWE-209).

        ``analyzed_files`` restricts evaluation to the **scope of the approach**
        (Story S17.4): the set of files actually analysed by VulnChain (graph
        nodes), given as project-relative posix paths. When provided:

        - a ground-truth vulnerability is kept only if **at least one** of its
          files is in scope (the others leave the recall denominator); and
        - only detections landing in scope are considered (TP **and** FP),

        so every method (SAST, C2, C3, VulnChain) is judged on the same universe
        of files — the ones a code-dependency-graph tool can actually reach.
        ``analyzed_files=None`` preserves the historical behaviour exactly.

        Returns ``{precision, recall, f1, tp, fp, fn, n_predicted, n_truth}`` so
        it is drop-in compatible with the metrics the runner persists.
        """
        from pathlib import Path

        root = Path(project_root)

        def _rel(fp: str) -> str:
            p = Path(fp)
            if p.is_absolute():
                try:
                    return p.relative_to(root.resolve()).as_posix()
                except (ValueError, OSError):
                    return p.as_posix()
            return Path(fp).as_posix().lstrip("./")

        # Evaluation scope: relpaths + basenames of the analysed files (or None).
        scope_rel = scope_base = None
        if analyzed_files is not None:
            scope_rel = {Path(f).as_posix().lstrip("./") for f in analyzed_files}
            scope_base = {f.split("/")[-1] for f in scope_rel}

        def _in_scope(rel: str, base: str) -> bool:
            if scope_rel is None or scope_base is None:
                return True
            return rel in scope_rel or base in scope_base

        # Normalised detection records: (relpath, basename, cwe). Detections that
        # fall outside the analysis scope are dropped (no TP, no FP credit).
        dets = []
        for d in detections:
            rel = _rel(d.file_path)
            base = rel.split("/")[-1]
            if _in_scope(rel, base):
                dets.append((rel, base, d.cwe_id))

        # Ground-truth vulns in scope: at least one of their files was analysed.
        vulns = [
            v
            for v in self.h1()
            if scope_rel is None
            or any(
                _in_scope(f, f.split("/")[-1])
                for f in v.files_relative_to_project(self.project)
            )
        ]
        tp = 0
        used_det_idx: set[int] = set()
        for v in vulns:
            vfiles = set(v.files_relative_to_project(self.project))
            vbases = {f.split("/")[-1] for f in vfiles}
            matched = False
            for i, (rel, base, cwe) in enumerate(dets):
                file_ok = rel in vfiles or base in vbases
                cwe_ok = any(_cwe_equivalent(cwe, vc) for vc in v.cwes)
                if file_ok and cwe_ok:
                    used_det_idx.add(i)
                    matched = True
            if matched:
                tp += 1
        fn = len(vulns) - tp
        # False positives: detections matching no vuln, deduplicated by (file, cwe).
        fp_keys = {
            (rel, cwe) for i, (rel, base, cwe) in enumerate(dets) if i not in used_det_idx
        }
        fp = len(fp_keys)
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / len(vulns) if vulns else 0.0
        f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
        return {
            "precision": precision, "recall": recall, "f1": f1,
            "tp": tp, "fp": fp, "fn": fn,
            "n_predicted": len(dets), "n_truth": len(vulns),
        }


def load_test_data_ground_truth(yaml_path: Path | str) -> TestDataGroundTruth:
    """Load a ``test_data`` ground-truth YAML into :class:`TestDataGroundTruth`.

    Raises ``FileNotFoundError`` if missing and ``ValueError`` on a malformed
    document.
    """
    path = Path(yaml_path)
    if not path.exists():
        raise FileNotFoundError(f"test_data ground truth not found: {path}")
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError(f"malformed ground truth (not a mapping): {path}")

    vulns: list[TestDataVuln] = []
    for entry in raw.get("vulnerabilities", []):
        profile = entry.get("detection_profile", {}) or {}
        vulns.append(
            TestDataVuln(
                id=str(entry.get("id", "")),
                name=str(entry.get("name", "")),
                category=str(entry.get("category", "")),
                cwes=tuple(_cwe_list(entry.get("cwe", []))),
                severity=str(entry.get("severity", "medium")).lower(),
                files=tuple(entry.get("files", []) or []),
                h1=_as_bool(profile.get("h1")),
                h2=_as_bool(profile.get("h2")),
                h3=_as_bool(profile.get("h3")),
                chains_with=tuple(entry.get("chains_with", []) or []),
                amplifies=tuple(entry.get("amplifies", []) or []),
            )
        )

    return TestDataGroundTruth(
        project=str(raw.get("project", path.stem)),
        source_url=str(raw.get("source_url", "")),
        stack=tuple(raw.get("stack", []) or []),
        vulns=tuple(vulns),
    )


def find_ground_truth_yaml(project_dir: Path | str) -> Path:
    """Return the single ``*.yaml`` ground-truth file under ``project_dir``.

    ``test_data/ground_truth/<project>/`` contains one YAML (e.g. ``alpha.yaml``)
    plus per-vuln ``.md`` notes. Raises if zero or many YAML files are found.
    """
    d = Path(project_dir)
    yamls = sorted(p for p in d.glob("*.y*ml"))
    if not yamls:
        raise FileNotFoundError(f"no ground-truth YAML under {d}")
    if len(yamls) > 1:
        raise ValueError(f"multiple YAML files under {d}: {[p.name for p in yamls]}")
    return yamls[0]


__all__ = [
    "TestDataVuln",
    "TestDataGroundTruth",
    "load_test_data_ground_truth",
    "find_ground_truth_yaml",
]
