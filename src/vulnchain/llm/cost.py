"""Token accounting and USD cost computation for LLM calls.

The pricing table is best-effort and reflects publicly advertised rates
in USD per 1M tokens. It will drift over time; values are checked into
source so cost figures published in the thesis are reproducible. Prices
are loosely calibrated to early 2026 rates and should be revisited when
the experiments are run.
"""

from __future__ import annotations

import logging
import threading
from collections import defaultdict
from dataclasses import dataclass

from .base import TokenUsage

_logger = logging.getLogger(__name__)


# (input_per_million_usd, output_per_million_usd)
MODEL_PRICING: dict[str, tuple[float, float]] = {
    # Google
    "gemini-2.0-flash":    (0.075, 0.30),
    "gemini-2.5-pro":      (1.25, 10.00),
    "gemini-3-flash-preview": (0.0, 0.0),  # preview tier — no published price (runs billed $0)
    "gemini-3.5-flash":    (0.35, 1.05),   # Sprint 17 — tarifs fournis (USD / 1M tokens)
    # DeepSeek (OpenAI-compatible)
    "deepseek-chat":       (0.27, 1.10),
    "deepseek-reasoner":   (0.55, 2.19),
    # V14 — conservative peak, cache-miss rates frozen for reproducibility.
    # The provider also advertises lower off-peak and cache-hit rates, which
    # TokenUsage cannot distinguish. Actual invoices remain the authority.
    "deepseek-v4-flash":   (0.44, 1.32),
}


def compute_cost(usage: TokenUsage, model: str) -> float:
    """Cost in USD for ``usage`` on ``model``.

    Unknown models return ``0.0`` rather than raising — token accounting
    is observability, not correctness, and a missing entry should not
    crash an analysis run. A warning is logged once so the omission
    surfaces in long-running jobs.
    """
    if model not in MODEL_PRICING:
        _logger.warning("No pricing entry for model %r; reporting cost=0.0", model)
        return 0.0
    in_price, out_price = MODEL_PRICING[model]
    return (usage.input_tokens * in_price + usage.output_tokens * out_price) / 1_000_000


@dataclass(frozen=True)
class CostRecord:
    """A single ``(model, usage, cost)`` triple stored by the counter."""

    model: str
    usage: TokenUsage
    cost_usd: float


class TokenCounter:
    """Thread-safe accumulator of LLM usage for an analysis run.

    Use one instance per :func:`call_llm_validated` invocation, or share
    a global one across an entire scan. The lock keeps :meth:`record`
    safe under the few legitimate parallelism patterns we expect (an
    agent emitting concurrent calls when the orchestrator is broadened
    in future sprints).
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._records: list[CostRecord] = []

    def record(self, model: str, usage: TokenUsage) -> CostRecord:
        """Append a record and return it."""
        rec = CostRecord(model=model, usage=usage, cost_usd=compute_cost(usage, model))
        with self._lock:
            self._records.append(rec)
        return rec

    def total_cost(self) -> float:
        """Sum of recorded costs in USD."""
        with self._lock:
            return sum(r.cost_usd for r in self._records)

    def total_tokens(self) -> TokenUsage:
        """Aggregate input/output tokens across all records."""
        with self._lock:
            ins = sum(r.usage.input_tokens for r in self._records)
            outs = sum(r.usage.output_tokens for r in self._records)
        return TokenUsage(input_tokens=ins, output_tokens=outs)

    def breakdown(self) -> dict[str, dict[str, float | int]]:
        """Per-model summary: ``{model: {input, output, cost_usd}}``."""
        out: dict[str, dict[str, float | int]] = defaultdict(
            lambda: {"input_tokens": 0, "output_tokens": 0, "cost_usd": 0.0}
        )
        with self._lock:
            for r in self._records:
                bucket = out[r.model]
                bucket["input_tokens"] += r.usage.input_tokens
                bucket["output_tokens"] += r.usage.output_tokens
                bucket["cost_usd"] += r.cost_usd
        return dict(out)

    def __len__(self) -> int:
        with self._lock:
            return len(self._records)


__all__ = [
    "CostRecord",
    "MODEL_PRICING",
    "TokenCounter",
    "compute_cost",
]
