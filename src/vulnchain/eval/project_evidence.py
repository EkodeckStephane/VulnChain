"""Exact project-level evidence utilities for prospective V14 planning."""

from __future__ import annotations

from math import comb
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

Alternative = Literal["greater", "less", "two-sided"]


class SignTestResult(BaseModel):
    """Auditable summary of an exact sign test over project effects."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    wins: int = Field(ge=0)
    losses: int = Field(ge=0)
    ties: int = Field(ge=0)
    non_tied: int = Field(ge=0)
    alternative: Alternative
    p_value: float = Field(ge=0.0, le=1.0)


def exact_sign_test(
    deltas: list[float] | tuple[float, ...],
    *,
    alternative: Alternative = "two-sided",
    tie_tolerance: float = 1e-9,
) -> SignTestResult:
    """Run the exact binomial sign test over independent project effects.

    Ties are reported and removed from the binomial denominator. The default
    is bilateral; a directional alternative must be selected explicitly.
    """

    if tie_tolerance < 0:
        raise ValueError("tie_tolerance must be non-negative")
    wins = sum(delta > tie_tolerance for delta in deltas)
    losses = sum(delta < -tie_tolerance for delta in deltas)
    ties = len(deltas) - wins - losses
    non_tied = wins + losses
    p_value = _binomial_p_value(wins, non_tied, alternative)
    return SignTestResult(
        wins=wins,
        losses=losses,
        ties=ties,
        non_tied=non_tied,
        alternative=alternative,
        p_value=p_value,
    )


def exact_sign_test_power(
    non_tied_projects: int,
    *,
    win_probability: float,
    alpha: float = 0.05,
    alternative: Alternative = "two-sided",
) -> float:
    """Return exact power under a specified conditional win probability."""

    if non_tied_projects < 1:
        raise ValueError("non_tied_projects must be at least 1")
    if not 0.0 < win_probability < 1.0:
        raise ValueError("win_probability must lie strictly between 0 and 1")
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must lie strictly between 0 and 1")

    power = 0.0
    for wins in range(non_tied_projects + 1):
        if _binomial_p_value(wins, non_tied_projects, alternative) <= alpha:
            probability = (
                comb(non_tied_projects, wins)
                * win_probability**wins
                * (1.0 - win_probability) ** (non_tied_projects - wins)
            )
            power += probability
    return min(1.0, power)


def minimum_non_tied_projects(
    *,
    win_probability: float,
    target_power: float = 0.8,
    alpha: float = 0.05,
    alternative: Alternative = "two-sided",
    maximum: int = 10_000,
) -> int:
    """Find the smallest exact-test sample reaching ``target_power``."""

    if not 0.0 < target_power < 1.0:
        raise ValueError("target_power must lie strictly between 0 and 1")
    for count in range(1, maximum + 1):
        power = exact_sign_test_power(
            count,
            win_probability=win_probability,
            alpha=alpha,
            alternative=alternative,
        )
        if power >= target_power:
            return count
    raise ValueError(f"target power was not reached by {maximum} projects")


def _binomial_p_value(wins: int, total: int, alternative: Alternative) -> float:
    if total == 0:
        return 1.0
    if not 0 <= wins <= total:
        raise ValueError("wins must lie between zero and total")

    denominator = 2**total
    if alternative == "greater":
        return float(sum(comb(total, k) for k in range(wins, total + 1)) / denominator)
    if alternative == "less":
        return float(sum(comb(total, k) for k in range(0, wins + 1)) / denominator)
    if alternative == "two-sided":
        lower = sum(comb(total, k) for k in range(0, wins + 1)) / denominator
        upper = sum(comb(total, k) for k in range(wins, total + 1)) / denominator
        return float(min(1.0, 2.0 * min(lower, upper)))
    raise ValueError(f"unsupported alternative: {alternative!r}")


__all__ = [
    "SignTestResult",
    "exact_sign_test",
    "exact_sign_test_power",
    "minimum_non_tied_projects",
]
