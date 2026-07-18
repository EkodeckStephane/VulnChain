"""Wilson 95 % confidence interval on a proportion (Story S11.2).

Used for H2: given :math:`N_{\\text{tot}}` annotated cases and
:math:`N_{\\text{corr}}` correctly classified, compute
:math:`\\text{Precision}_{N \\cup A}` and its 95 % Wilson CI (guide §4.4).

Wraps :func:`statsmodels.stats.proportion.proportion_confint` with
``method='wilson'`` and the standard 95 % α. The wrapper:

- handles the empty case (``n_total == 0``) without raising,
- validates the input bounds (``0 ≤ n_correct ≤ n_total``),
- returns a flat dict directly consumable by ``pandas.DataFrame``.
"""

from __future__ import annotations


def wilson_precision_ci(
    n_correct: int,
    n_total: int,
    *,
    alpha: float = 0.05,
) -> dict[str, float | int]:
    """Compute precision and Wilson CI on a paired count.

    Parameters
    ----------
    n_correct:
        Number of correctly classified cases. Must be in
        ``[0, n_total]``.
    n_total:
        Total number of annotated cases. Must be ≥ 0.
    alpha:
        Significance level (0.05 → 95 % CI).

    Returns
    -------
    dict
        ``precision``, ``lo``, ``hi`` (float),
        ``n_correct``, ``n_total`` (int),
        ``alpha`` (float).
    """
    if n_total < 0:
        raise ValueError(f"n_total must be ≥ 0; got {n_total}")
    if n_correct < 0:
        raise ValueError(f"n_correct must be ≥ 0; got {n_correct}")
    if n_correct > n_total:
        raise ValueError(
            f"n_correct ({n_correct}) must be ≤ n_total ({n_total})"
        )

    if n_total == 0:
        return {
            "precision": 0.0,
            "lo": 0.0,
            "hi": 0.0,
            "n_correct": 0,
            "n_total": 0,
            "alpha": alpha,
        }

    from statsmodels.stats.proportion import proportion_confint  # type: ignore[import-untyped]

    precision = n_correct / n_total
    lo, hi = proportion_confint(
        n_correct, n_total, method="wilson", alpha=alpha
    )

    return {
        "precision": precision,
        "lo": float(lo),
        "hi": float(hi),
        "n_correct": int(n_correct),
        "n_total": int(n_total),
        "alpha": alpha,
    }


__all__ = ["wilson_precision_ci"]
