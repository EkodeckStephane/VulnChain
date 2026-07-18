"""Wilcoxon signed-rank test for H3 (Story S11.5).

Compares paired E scores (:math:`E_{\\text{VC}}^{(i)}` vs
:math:`E_{\\text{SAST}}^{(i)}`) on the same set of evaluated reports
(guide §4.6).

Wraps :func:`scipy.stats.wilcoxon` with the unilateral
``alternative='greater'`` answering the H3 question "is method A
strictly better than method B?". Edge cases (empty input, all zero
differences) are handled explicitly to avoid the SciPy warnings or
``ValueError`` on degenerate inputs.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import Literal

Alternative = Literal["greater", "less", "two-sided"]


def wilcoxon_signed_test(
    x: Sequence[float],
    y: Sequence[float],
    *,
    alternative: Alternative = "greater",
    alpha: float = 0.05,
) -> dict[str, float | int | bool | str]:
    """Paired Wilcoxon signed-rank test.

    Parameters
    ----------
    x, y:
        Equal-length sequences of paired scores. ``x[i]`` and ``y[i]``
        come from the same evaluated subject.
    alternative:
        ``'greater'`` (default) — does ``x`` dominate ``y`` ?
        ``'less'`` — does ``y`` dominate ``x`` ?
        ``'two-sided'`` — any difference.
    alpha:
        Significance threshold for ``reject_null``.

    Returns
    -------
    dict
        ``statistic`` (float), ``p_value`` (float),
        ``reject_null`` (bool), ``n`` (int),
        ``alternative`` (str), ``alpha`` (float).

    Edge cases
    ----------
    - ``len(x) == 0`` → ``statistic=0``, ``p_value=1.0``, ``reject=False``.
    - All differences zero → same as above (no signal).
    """
    if len(x) != len(y):
        raise ValueError(
            f"x and y must have the same length; got {len(x)} vs {len(y)}"
        )

    n = len(x)
    diffs = [a - b for a, b in zip(x, y, strict=False)]
    n_nonzero = sum(1 for d in diffs if d != 0)

    if n == 0 or n_nonzero == 0:
        return {
            "statistic": 0.0,
            "p_value": 1.0,
            "reject_null": False,
            "n": n,
            "alternative": alternative,
            "alpha": alpha,
        }

    from scipy.stats import wilcoxon  # type: ignore[import-untyped]

    result = wilcoxon(x, y, alternative=alternative)
    statistic = float(result.statistic)
    p_value = float(result.pvalue)

    return {
        "statistic": statistic,
        "p_value": p_value,
        "reject_null": p_value < alpha,
        "n": n,
        "alternative": alternative,
        "alpha": alpha,
    }


__all__ = ["wilcoxon_signed_test"]
