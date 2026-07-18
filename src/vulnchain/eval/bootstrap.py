"""Bootstrap 95 % confidence interval on F1 (Story S10.5).

The guide §4.3 prescribes :math:`B = 1\\,000` resamples with replacement,
percentiles 2,5 % and 97,5 %. Implementation choices:

- Resample the **universe** of items (each item is a triple
  ``(file, line, cwe_id)`` that is either predicted or not, either in
  the truth or not). For each draw, recompute predicted ∩ sample and
  truth ∩ sample, evaluate F1.
- Use ``numpy.random.default_rng(seed)`` with seed 42 to match
  ``PYTHONHASHSEED=42`` in ``.env`` and the protocol §6.1 default.
- ``return_samples=False`` by default — the list of B floats is rarely
  useful and bloats memory.
"""

from __future__ import annotations

from collections.abc import Hashable, Iterable


def bootstrap_f1_ci(
    predicted_keys: Iterable[Hashable],
    truth_keys: Iterable[Hashable],
    *,
    universe: Iterable[Hashable] | None = None,
    B: int = 1000,  # noqa: N803 - public API follows the statistical notation B
    alpha: float = 0.05,
    seed: int = 42,
    return_samples: bool = False,
) -> dict[str, float | int | list[float]]:
    """Bootstrap CI on F1 — sample the universe of items with replacement.

    Parameters
    ----------
    predicted_keys, truth_keys:
        Sets of canonical keys (e.g. ``(file, line, cwe_id)``). Inputs
        are normalised to ``frozenset`` internally.
    universe:
        When non-``None``, the items eligible for resampling. Default
        :math:`U = A \\cup T`. Items absent from the universe are
        ignored — they cannot become TP/FP/FN in any draw.
    B:
        Number of bootstrap iterations. Default 1000 (guide §4.3).
    alpha:
        Two-sided significance level for the CI. Default 0.05 →
        percentiles 2.5 % / 97.5 %.
    seed:
        Random seed for reproducibility. Default 42 (matches
        ``.env:PYTHONHASHSEED``).
    return_samples:
        When ``True``, the returned dict contains a ``samples`` key
        with the list of ``B`` F1 values. Off by default.

    Returns
    -------
    dict
        Keys:

        - ``f1_mean`` — average F1 over the B samples.
        - ``f1_lo``, ``f1_hi`` — alpha/2 and 1-alpha/2 percentiles.
        - ``B``, ``alpha``, ``seed``, ``n_universe`` — echo + diag.
        - ``samples`` (optional) — list of B floats.
    """
    pred_set = frozenset(predicted_keys)
    truth_set = frozenset(truth_keys)
    u_seq = list(frozenset(universe) if universe is not None else pred_set | truth_set)

    n = len(u_seq)
    if n == 0:
        result: dict[str, float | int | list[float]] = {
            "f1_mean": 0.0,
            "f1_lo": 0.0,
            "f1_hi": 0.0,
            "B": B,
            "alpha": alpha,
            "seed": seed,
            "n_universe": 0,
        }
        if return_samples:
            result["samples"] = []
        return result

    import numpy as np

    rng = np.random.default_rng(seed)
    samples: list[float] = []
    for _ in range(B):
        indices = rng.integers(0, n, size=n)
        # ``np.unique`` deduplicates so each item is counted once per draw —
        # set semantics consistent with precision_recall_f1.
        sampled = {u_seq[i] for i in indices}
        pred_b = pred_set & sampled
        truth_b = truth_set & sampled
        tp = len(pred_b & truth_b)
        fp = len(pred_b - truth_b)
        fn = len(truth_b - pred_b)
        precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
        recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
        f1 = (
            2 * precision * recall / (precision + recall)
            if (precision + recall) > 0
            else 0.0
        )
        samples.append(f1)

    arr = np.array(samples)
    lo = float(np.percentile(arr, 100 * alpha / 2))
    hi = float(np.percentile(arr, 100 * (1 - alpha / 2)))
    mean = float(arr.mean())

    result = {
        "f1_mean": mean,
        "f1_lo": lo,
        "f1_hi": hi,
        "B": B,
        "alpha": alpha,
        "seed": seed,
        "n_universe": n,
    }
    if return_samples:
        result["samples"] = samples
    return result


__all__ = ["bootstrap_f1_ci"]
