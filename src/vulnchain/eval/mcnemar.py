"""Paired McNemar test for H1 (Story S10.4).

Tests whether two classifiers (e.g. VulnChain vs ``C_2`` LLM isolated)
disagree systematically on the same items, given a ground truth. The
formula (guide §4.2):

.. math::

    \\chi^2 = \\frac{(|b - c| - 1)^2}{b + c} \\sim \\chi^2_1

where :math:`b` counts items where method A is correct and B is wrong,
and :math:`c` is the symmetric count. The continuity correction (Yates)
is applied by default — recommended for the M2 corpus where items in
disagreement are typically below 25.

Implementation note — ``statsmodels.stats.contingency_tables.mcnemar``
expects a 2×2 numpy array; we feed ``[[a, b], [c, d]]`` even though the
``mcnemar`` test only uses the off-diagonal cells.
"""

from __future__ import annotations

from collections.abc import Hashable, Iterable


def mcnemar_test(
    method_a_keys: Iterable[Hashable],
    method_b_keys: Iterable[Hashable],
    truth_keys: Iterable[Hashable],
    *,
    universe: Iterable[Hashable] | None = None,
    alpha: float = 0.05,
) -> dict[str, float | int | bool]:
    """Run a paired McNemar test on two methods against a shared ground truth.

    Parameters
    ----------
    method_a_keys, method_b_keys, truth_keys:
        Sets of canonical keys (e.g. ``(file, line, cwe_id)``) — see
        :func:`vulnchain.eval.detection_keys` for extraction from
        :class:`UniformDetection` lists.
    universe:
        When non-``None``, the universe of items considered. By default
        :math:`U = A \\cup B \\cup T` — items absent from the union are
        ignored (true negatives latent at the corpus level).
    alpha:
        Significance threshold for ``reject_null``. Default 0.05 per
        protocol §3.

    Returns
    -------
    dict
        Keys: ``b``, ``c``, ``a``, ``d`` (ints), ``chi2`` (float, ``nan``
        when ``b + c = 0``), ``p_value`` (float, 1.0 when ``b + c = 0``),
        ``reject_null`` (bool), ``alpha`` (float).
    """
    a_set = frozenset(method_a_keys)
    b_set = frozenset(method_b_keys)
    t_set = frozenset(truth_keys)

    u_set = a_set | b_set | t_set if universe is None else frozenset(universe)

    a_count = 0
    b_count = 0
    c_count = 0
    d_count = 0
    for item in u_set:
        a_correct = (item in a_set) == (item in t_set)
        b_correct = (item in b_set) == (item in t_set)
        if a_correct and b_correct:
            a_count += 1
        elif a_correct and not b_correct:
            b_count += 1
        elif not a_correct and b_correct:
            c_count += 1
        else:
            d_count += 1

    if b_count + c_count == 0:
        return {
            "b": b_count,
            "c": c_count,
            "a": a_count,
            "d": d_count,
            "chi2": float("nan"),
            "p_value": 1.0,
            "reject_null": False,
            "alpha": alpha,
        }

    import numpy as np
    from statsmodels.stats.contingency_tables import mcnemar  # type: ignore[import-untyped]

    table = np.array([[a_count, b_count], [c_count, d_count]])
    result = mcnemar(table, exact=False, correction=True)
    chi2 = float(result.statistic)
    p_value = float(result.pvalue)

    return {
        "b": b_count,
        "c": c_count,
        "a": a_count,
        "d": d_count,
        "chi2": chi2,
        "p_value": p_value,
        "reject_null": p_value < alpha,
        "alpha": alpha,
    }


__all__ = ["mcnemar_test"]
