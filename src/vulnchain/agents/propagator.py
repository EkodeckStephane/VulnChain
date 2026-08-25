"""Propagator agent — propagated-mode vulnerability classification (spec §6.4).

Thin facade that wires together the three pieces delivered in S3.1–S3.3
plus the LLM layer of S2.2:

- the prompt builder :func:`vulnchain.prompts.build_propagator_prompt`,
- the LLM orchestrator :func:`vulnchain.llm.call_llm_validated`,
- the typed model :class:`vulnchain.agents.PropagatedReport`.

Per §6.4, the agent contains **no retry logic** — that concern belongs
to the LLM layer (§6.6, ``call_llm_validated``). The agent's job is to:

1. Build the propagator request from ``(file_path, code, context_reports)``.
2. Hand it to the orchestrator.
3. Re-validate the JSON content into a :class:`PropagatedReport`.
4. Normalise the ``file_path`` of the result on the input argument.
5. Apply the **prudent I4 fallback**: any inherited vulnerability whose
   justification cites a line outside the file is rewritten with
   ``status = PROPAGATED`` and a ``FALLBACK_I4:`` audit prefix on the
   justification (cf. §6.4 algorithm lines 9-12).
6. Convert any failure into a well-formed
   :class:`PropagatedReport` ``status=ERROR`` rather than propagating
   exceptions to the caller.
"""

from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Sequence
from pathlib import Path

from pydantic import ValidationError

from ..llm.base import LLMClient, LLMError
from ..llm.cache import DiskCache
from ..llm.cost import TokenCounter
from ..llm.orchestrator import call_llm_validated
from ..prompts import build_propagator_prompt
from ..security_flow import SecurityFlowEdge
from .models import (
    InheritedVuln,
    LocalReport,
    PropagatedReport,
    PropagationStatus,
    ReportStatus,
)

_FALLBACK_PREFIX = "FALLBACK_I4: "

# Heuristic citation patterns — see story S3.4 "Notes / décisions" for
# the assumed Pareto coverage and known limitations.
_LINE_PATTERNS = (
    re.compile(r"\b(?:ligne|line)\s+(\d+)\b", re.IGNORECASE),
    re.compile(r":(\d+)\b"),
)


class PropagatorAgent:
    """Propagated-mode Propagator agent (spec §6.4).

    Parameters
    ----------
    clients:
        Fallback chain of :class:`LLMClient` instances. Must contain at
        least one client.
    cache:
        Optional :class:`DiskCache` reused across calls.
    counter:
        Optional :class:`TokenCounter` for spend accounting.
    max_retries:
        Per-client retry budget. Defaults to 2 (``K_max`` from §6.6).
    """

    def __init__(
        self,
        clients: Sequence[LLMClient],
        *,
        cache: DiskCache | None = None,
        counter: TokenCounter | None = None,
        max_retries: int = 2,
    ) -> None:
        if not clients:
            raise ValueError("PropagatorAgent requires at least one LLMClient")
        self._clients = tuple(clients)
        self._cache = cache
        self._counter = counter
        self._max_retries = max_retries

    def propagate(
        self,
        file_path: str,
        code: str,
        context_reports: Iterable[LocalReport | PropagatedReport],
        *,
        dep_code_provider: Callable[[str], str | None] | None = None,
        security_evidence: Iterable[SecurityFlowEdge] = (),
    ) -> PropagatedReport:
        """Run the Propagator pipeline on a single file with its upstream context.

        Always returns a well-formed :class:`PropagatedReport`. On every
        failure path (orchestrator exhaustion, JSON drift, model_validator
        rejection) the report carries ``status=ERROR`` with a non-empty
        ``error`` message and **both** vulnerability lists empty.

        ``dep_code_provider`` (Story S20.4, optional) is forwarded to the
        prompt builder so the user message can carry short code excerpts
        of each inherited vuln's surrounding lines. ``None`` keeps the
        historical behaviour (summaries only).
        """
        # Materialise iterables: a generator could be passed once.
        ctx = tuple(context_reports)
        request = build_propagator_prompt(
            file_path,
            code,
            ctx,
            dep_code_provider=dep_code_provider,
            security_evidence=security_evidence,
        )
        try:
            response = call_llm_validated(
                request,
                self._clients,
                cache=self._cache,
                counter=self._counter,
                max_retries=self._max_retries,
            )
        except LLMError as exc:
            return _error_report(file_path, str(exc))

        try:
            report = PropagatedReport.model_validate_json(response.content)
        except ValidationError as exc:
            return _error_report(file_path, f"invalid PropagatedReport JSON: {exc}")

        # Force file_path to the caller's value — the LLM is free to
        # echo it back, but §6.4 ties P_f to the file the agent
        # analysed.
        if report.file_path != file_path:
            report = report.model_copy(update={"file_path": file_path})

        # Apply the prudent I4 fallback on every inherited vulnerability.
        report = _apply_i4_fallback(report, code)
        # Enforce the propagation gate (Story S18.2): a propagated/amplified
        # status without a concrete usage site is downgraded to not_applicable.
        report = _apply_propagation_gate(report)
        return report

    def propagate_file(
        self,
        path: str | Path,
        context_reports: Iterable[LocalReport | PropagatedReport],
    ) -> PropagatedReport:
        """Read ``path`` from disk (UTF-8) and delegate to :meth:`propagate`.

        I/O failures (missing file, decode error) are surfaced as a
        ``PropagatedReport(status=ERROR)`` rather than raised.
        """
        try:
            code = Path(path).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            return _error_report(str(path), f"cannot read file: {exc}")
        return self.propagate(file_path=str(path), code=code, context_reports=context_reports)


def _error_report(file_path: str, message: str) -> PropagatedReport:
    """Build a well-formed error :class:`PropagatedReport`.

    Centralises the cross-field invariant (``error`` non-empty AND both
    vulnerability lists empty) so the model_validator never disagrees
    with the agent's intent.
    """
    return PropagatedReport(
        file_path=file_path,
        vulnerabilities_local=[],
        vulnerabilities_inherited=[],
        status=ReportStatus.ERROR,
        error=message or "unknown error",
    )


def _apply_i4_fallback(report: PropagatedReport, code: str) -> PropagatedReport:
    """Rewrite inherited vulnerabilities whose justification cites a line
    outside ``code`` (spec §6.4 algorithm lines 9-12, prudent fallback).
    """
    if not report.vulnerabilities_inherited:
        return report
    total_lines = max(1, len(code.splitlines()))
    rewritten = [
        _force_propagated_if_line_off_file(w, total_lines)
        for w in report.vulnerabilities_inherited
    ]
    if rewritten == list(report.vulnerabilities_inherited):
        return report
    return report.model_copy(update={"vulnerabilities_inherited": rewritten})


_GATE_PREFIX = "GATE_S18: "
# Story S19.7 — lowered from 10 to 5 chars: short but informative usage
# explanations ("uses f()" = 9 chars; "f(x)" = 4 chars) used to be downgraded
# wrongly when emitted by laconic LLMs (notably Gemini Flash). 5 chars still
# screens out empty placeholders without sacrificing recall.
_MIN_USAGE_EXPLANATION = 5


def _apply_propagation_gate(report: PropagatedReport) -> PropagatedReport:
    """Downgrade unsubstantiated propagations to NOT_APPLICABLE (Story S18.2, softened S19.7).

    A vulnerability only propagates to an importer when that importer actually
    *uses* the vulnerable symbol. We require the LLM to provide concrete
    evidence — a usage site (``usage_line``) or a named symbol with at least
    a short usage explanation — for every ``PROPAGATED``/``AMPLIFIED`` entry.
    When the evidence is missing, the link is unproven graph-reachability
    noise, so we rewrite it to ``NOT_APPLICABLE`` with an audit prefix on the
    justification. The prompt asks for the evidence; this code enforces it
    deterministically.

    Story S19.7 softened the original (S18.2) criterion ``has_symbol AND
    (has_line OR has_expl≥10)`` to ``has_line OR (has_symbol AND has_expl≥5)``:
    a cited line stands on its own (mechanically verifiable), and a named
    symbol with a short concrete explanation no longer gets discarded for
    being terse.
    """
    if not report.vulnerabilities_inherited:
        return report
    gated = [_gate_one(w) for w in report.vulnerabilities_inherited]
    if gated == list(report.vulnerabilities_inherited):
        return report
    return report.model_copy(update={"vulnerabilities_inherited": gated})


def _gate_one(inherited: InheritedVuln) -> InheritedVuln:
    """Apply the usage-evidence gate to a single inherited vulnerability.

    Story S19.7 — accept the entry when **either**:

    - ``usage_line`` is provided (a mechanically-verifiable call-site number),
      **or**
    - both ``vulnerable_symbol`` is named **and** ``usage_explanation`` is at
      least :data:`_MIN_USAGE_EXPLANATION` characters long.

    Otherwise downgrade to :class:`PropagationStatus.NOT_APPLICABLE` with the
    ``GATE_S18:`` audit prefix on the justification.
    """
    if inherited.status not in (PropagationStatus.PROPAGATED, PropagationStatus.AMPLIFIED):
        return inherited
    has_symbol = len(inherited.vulnerable_symbol.strip()) > 0
    has_line = inherited.usage_line is not None
    has_expl = len(inherited.usage_explanation.strip()) >= _MIN_USAGE_EXPLANATION
    # S19.7 — softened criterion: a cited line is enough on its own; otherwise
    # require a named symbol plus a (short) explanation.
    if has_line or (has_symbol and has_expl):
        return inherited  # Substantiated: keep the propagation.
    justification = inherited.justification
    if not justification.startswith(_GATE_PREFIX):
        justification = (
            _GATE_PREFIX
            + "no usage site for the vulnerable symbol in this file; "
            + justification
        )
    return inherited.model_copy(
        update={
            "status": PropagationStatus.NOT_APPLICABLE,
            "justification": justification,
        }
    )


def _force_propagated_if_line_off_file(
    inherited: InheritedVuln,
    total_lines: int,
) -> InheritedVuln:
    """Apply the I4 prudent fallback to a single :class:`InheritedVuln`.

    If the justification cites at least one line and *any* cited line
    falls outside ``[1, total_lines]``, return a copy with
    ``status=PROPAGATED`` and a ``FALLBACK_I4:`` audit-prefixed
    justification. If no line is cited, leave the entry untouched (the
    spec only enforces ``LigneCitee(β) ∉ lignes(f)``).
    """
    cited = _extract_cited_lines(inherited.justification)
    if not cited:
        return inherited
    if all(1 <= n <= total_lines for n in cited):
        return inherited

    new_justification = inherited.justification
    if not new_justification.startswith(_FALLBACK_PREFIX):
        new_justification = _FALLBACK_PREFIX + new_justification
    return inherited.model_copy(
        update={
            "status": PropagationStatus.PROPAGATED,
            "justification": new_justification,
        }
    )


def _extract_cited_lines(text: str) -> list[int]:
    """Return all line numbers cited by ``text`` according to the patterns."""
    cited: list[int] = []
    for pattern in _LINE_PATTERNS:
        cited.extend(int(m) for m in pattern.findall(text))
    return cited


__all__ = ["PropagatorAgent"]
