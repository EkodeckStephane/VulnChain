"""Analyser agent — single-file vulnerability detection (spec §6.3, mode local).

Thin facade that wires together the three pieces delivered in
S2.1–S2.3:

- the prompt builder (:func:`vulnchain.prompts.build_analyzer_prompt`),
- the LLM orchestrator (:func:`vulnchain.llm.call_llm_validated`),
- the typed model (:class:`vulnchain.agents.LocalReport`).

Per spec §6.3, the agent itself contains **no retry logic** — that
concern belongs to the LLM layer (§6.6, ``call_llm_validated``). The
agent's job is to:

1. Build the request from ``(file_path, code)``.
2. Hand it to the orchestrator.
3. Re-validate the JSON content into a :class:`LocalReport`.
4. Normalise the ``file_path`` of the result on the input argument.
5. Convert any failure (provider exhaustion, malformed JSON, schema
   drift) into a well-formed ``LocalReport(status=error)`` rather than
   propagating exceptions to the caller.
"""

from __future__ import annotations

from collections.abc import Sequence
from pathlib import Path

from pydantic import ValidationError

from ..llm.base import LLMClient, LLMError
from ..llm.cache import DiskCache
from ..llm.cost import TokenCounter
from ..llm.orchestrator import call_llm_validated
from ..prompts import build_analyzer_prompt
from .models import LocalReport, ReportStatus


class AnalyzerAgent:
    """Local-mode Analyser agent (spec §6.3).

    Parameters
    ----------
    clients:
        Fallback chain of :class:`LLMClient` instances, tried in order
        by the orchestrator. Must contain at least one client.
    cache:
        Optional :class:`DiskCache` reused across calls. Idempotent
        replays cost nothing and incur no provider quota.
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
            raise ValueError("AnalyzerAgent requires at least one LLMClient")
        self._clients = tuple(clients)
        self._cache = cache
        self._counter = counter
        self._max_retries = max_retries

    def analyze(self, file_path: str, code: str) -> LocalReport:
        """Run the Analyser pipeline on a single in-memory source file.

        Always returns a well-formed :class:`LocalReport`. On every
        failure path (orchestrator exhaustion, JSON drift) the report
        carries ``status=ERROR`` with a non-empty ``error`` message and
        an empty ``vulnerabilities`` list — the contract demanded by
        the model validator and by spec §6.3.
        """
        request = build_analyzer_prompt(file_path, code)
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
            report = LocalReport.model_validate_json(response.content)
        except ValidationError as exc:
            return _error_report(file_path, f"invalid LocalReport JSON: {exc}")

        # Normalise the file_path on the caller's argument: §6.3 ties
        # L_F to the file path the orchestrator analysed, not whatever
        # string the LLM happened to echo back.
        if report.file_path != file_path:
            report = report.model_copy(update={"file_path": file_path})
        return report

    def analyze_file(self, path: str | Path) -> LocalReport:
        """Read ``path`` from disk (UTF-8) and delegate to :meth:`analyze`.

        I/O failures (missing file, decode error) are surfaced as a
        ``LocalReport(status=ERROR)`` rather than raised, so that
        higher-level orchestration loops never need a try/except per
        file.
        """
        try:
            code = Path(path).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            return _error_report(str(path), f"cannot read file: {exc}")
        return self.analyze(file_path=str(path), code=code)


def _error_report(file_path: str, message: str) -> LocalReport:
    """Build a well-formed error :class:`LocalReport`.

    Centralised so the model_validator constraints
    (``error`` non-empty, ``vulnerabilities`` empty) are honoured in
    one place. ``message`` is coerced to a non-empty string defensively.
    """
    return LocalReport(
        file_path=file_path,
        vulnerabilities=[],
        status=ReportStatus.ERROR,
        error=message or "unknown error",
    )


__all__ = ["AnalyzerAgent"]
