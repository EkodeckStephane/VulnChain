"""H3 aggregator (Story S11.5).

Pairs blind evaluations of the same vulnerability (across two methods,
default ``vulnchain`` vs ``sast``), computes mean E scores, ΔE, runs
the paired Wilcoxon test, and validates the H3 criterion (guide §3):

.. math::

    \\overline{E_{\\text{VC}}} \\geq 0.80
    \\quad \\land \\quad
    \\Delta E \\geq 0.20
    \\quad \\land \\quad
    p_{\\text{Wilcoxon}} < \\alpha

When several annotators have evaluated the same ``(vuln_id, method)``
pair, the score is averaged per pair before pairing across methods.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable

from .schema import ExploitabilityAnnotation
from .wilcoxon import wilcoxon_signed_test

_H3_MEAN_THRESHOLD = 0.80
_H3_DELTA_THRESHOLD = 0.20


def aggregate_h3(
    annotations: Iterable[ExploitabilityAnnotation],
    *,
    method_a: str = "vulnchain",
    method_b: str = "sast",
    alpha: float = 0.05,
) -> dict[str, object]:
    """Aggregate paired E scores and validate H3.

    Returns
    -------
    dict
        ``mean_a``, ``mean_b``, ``delta_e`` (float),
        ``n_pairs`` (int),
        ``wilcoxon`` (dict — see :func:`wilcoxon_signed_test`),
        ``h3_validated`` (bool),
        ``method_a``, ``method_b`` (str).
    """
    by_pair: dict[tuple[str, str], list[float]] = defaultdict(list)
    for ann in annotations:
        by_pair[(ann.vuln_id, ann.method)].append(ann.score)

    avg_per_pair: dict[tuple[str, str], float] = {
        k: sum(v) / len(v) for k, v in by_pair.items()
    }

    # Find vuln_ids that have evaluations for both methods.
    vulns_a = {v for (v, m) in avg_per_pair if m == method_a}
    vulns_b = {v for (v, m) in avg_per_pair if m == method_b}
    common = sorted(vulns_a & vulns_b)

    if not common:
        return {
            "mean_a": 0.0,
            "mean_b": 0.0,
            "delta_e": 0.0,
            "n_pairs": 0,
            "wilcoxon": wilcoxon_signed_test([], [], alpha=alpha),
            "h3_validated": False,
            "method_a": method_a,
            "method_b": method_b,
        }

    e_a = [avg_per_pair[(v, method_a)] for v in common]
    e_b = [avg_per_pair[(v, method_b)] for v in common]
    mean_a = sum(e_a) / len(e_a)
    mean_b = sum(e_b) / len(e_b)
    delta_e = mean_a - mean_b

    wx = wilcoxon_signed_test(e_a, e_b, alternative="greater", alpha=alpha)

    validated = (
        mean_a >= _H3_MEAN_THRESHOLD
        and delta_e >= _H3_DELTA_THRESHOLD
        and bool(wx["reject_null"])
    )

    return {
        "mean_a": float(mean_a),
        "mean_b": float(mean_b),
        "delta_e": float(delta_e),
        "n_pairs": len(common),
        "wilcoxon": wx,
        "h3_validated": validated,
        "method_a": method_a,
        "method_b": method_b,
    }


__all__ = ["aggregate_h3"]
