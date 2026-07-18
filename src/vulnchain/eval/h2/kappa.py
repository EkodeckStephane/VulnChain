"""Cohen's kappa for inter-annotator agreement (Story S11.2).

Used for H2 when a second annotator (e.g. encadrant) annotates the
same vulnerabilities — see guide §4.5. Implementation is manual rather
than via ``sklearn.metrics.cohen_kappa_score`` to keep the dependency
graph lean (sklearn brings ~30 MB; the formula is 5 lines).

.. math::

    \\kappa = \\frac{p_o - p_e}{1 - p_e}

with :math:`p_o` observed agreement and :math:`p_e` chance agreement
:math:`= \\sum_c P_a(c) \\cdot P_b(c)`.

Interpretation per Landis & Koch (1977):

- ``[-1, 0)``  : poor / discordant
- ``[0, 0.20)`` : slight
- ``[0.20, 0.40)`` : fair
- ``[0.40, 0.60)`` : moderate
- ``[0.60, 0.80)`` : substantial
- ``[0.80, 1.00]`` : almost perfect
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Hashable, Sequence


def _interpret(kappa: float) -> str:
    if kappa < 0:
        return "poor"
    if kappa < 0.20:
        return "slight"
    if kappa < 0.40:
        return "fair"
    if kappa < 0.60:
        return "moderate"
    if kappa < 0.80:
        return "substantial"
    return "almost_perfect"


def cohen_kappa(
    annotator_a: Sequence[Hashable],
    annotator_b: Sequence[Hashable],
) -> dict[str, float | int | str]:
    """Compute Cohen's κ between two annotators.

    Parameters
    ----------
    annotator_a, annotator_b:
        Sequences of categorical labels (strings, enums) of equal
        length. Items at the same index correspond to the same
        annotated subject.

    Returns
    -------
    dict
        ``kappa`` (float), ``p_observed`` (float), ``p_expected`` (float),
        ``n`` (int), ``interpretation`` (str).

    Edge cases
    ----------
    - ``len(a) == 0`` → ``kappa = 0.0`` with ``interpretation='poor'``.
    - ``p_expected == 1`` (degenerate: a single category, all items
      labelled identically) → return ``kappa = 1.0`` if all matched,
      ``0.0`` otherwise (κ undefined; conservative fallback).
    """
    if len(annotator_a) != len(annotator_b):
        raise ValueError(
            f"annotator sequences must have the same length; "
            f"got {len(annotator_a)} vs {len(annotator_b)}"
        )

    n = len(annotator_a)
    if n == 0:
        return {
            "kappa": 0.0,
            "p_observed": 0.0,
            "p_expected": 0.0,
            "n": 0,
            "interpretation": "poor",
        }

    matches = sum(1 for a, b in zip(annotator_a, annotator_b, strict=False) if a == b)
    p_o = matches / n

    counts_a = Counter(annotator_a)
    counts_b = Counter(annotator_b)
    categories = set(counts_a) | set(counts_b)
    p_e = sum(
        (counts_a.get(c, 0) / n) * (counts_b.get(c, 0) / n)
        for c in categories
    )

    kappa = (1.0 if matches == n else 0.0) if p_e >= 1.0 else (p_o - p_e) / (1 - p_e)

    return {
        "kappa": float(kappa),
        "p_observed": float(p_o),
        "p_expected": float(p_e),
        "n": int(n),
        "interpretation": _interpret(kappa),
    }


__all__ = ["cohen_kappa"]
