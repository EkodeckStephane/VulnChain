"""Evaluation helpers for VulnChain notebooks.

Originally a flat module (Story S6.2). Promoted to a package in S10.3 to
make room for H1-specific helpers without crowding the top-level
namespace:

- ``vulnchain.eval.precision_recall_f1`` — generic set-based metrics
  (S6.2, kept verbatim).
- ``vulnchain.eval.vuln_keys`` — extract canonical triples from a
  :class:`FinalReport` (S6.2, kept verbatim).
- ``vulnchain.eval.detection_keys`` — extract the same triples from a
  list of :class:`UniformDetection` (S10.3, used by N6).
- ``vulnchain.eval.compare_against_truth`` — alias enrichi de
  ``precision_recall_f1`` qui ajoute ``n_predicted`` / ``n_truth``
  (S10.3, pour les tableaux de la cellule N6).
- ``vulnchain.eval.mcnemar_test`` — paired McNemar test for H1
  (S10.4).
- ``vulnchain.eval.bootstrap_f1_ci`` — bootstrap 95 % CI on F1
  (S10.5).

Backward compatibility — all S6.2 imports continue to work:

>>> from vulnchain.eval import precision_recall_f1, vuln_keys

The 15 tests in ``tests/test_eval.py`` are unchanged.
"""

from __future__ import annotations

from collections.abc import Hashable, Iterable

from ..agents.models import FinalReport


def precision_recall_f1(
    predicted: Iterable[Hashable],
    truth: Iterable[Hashable],
) -> dict[str, float | int]:
    """Compute precision, recall, F1 over two sets of hashable items.

    Inputs may be any iterable of hashable items (sets, lists, generators);
    they are normalised to ``frozenset`` internally so duplicates are
    collapsed.

    The ``zero_division=0`` convention applies: when a denominator is
    zero (no positives detected, or no positives in truth), the
    corresponding metric is reported as ``0.0`` rather than raising or
    returning ``nan``. This matches sklearn's default behaviour and keeps
    downstream ``pandas`` aggregations finite.

    Returns a dict with keys ``precision``, ``recall``, ``f1`` (floats)
    and ``tp``, ``fp``, ``fn`` (ints) — directly consumable by
    ``pandas.DataFrame([metrics_a, metrics_b])``.
    """
    pred_set = frozenset(predicted)
    truth_set = frozenset(truth)
    tp = len(pred_set & truth_set)
    fp = len(pred_set - truth_set)
    fn = len(truth_set - pred_set)

    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (
        2 * precision * recall / (precision + recall)
        if (precision + recall) > 0
        else 0.0
    )

    return {
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "tp": tp,
        "fp": fp,
        "fn": fn,
    }


def vuln_keys(
    report: FinalReport,
    *,
    exclude_neutralized: bool = True,
) -> set[tuple[str, int, str]]:
    """Extract canonical key triples ``(source_file, line, cwe_id)`` from a report.

    The output set is directly consumable by :func:`precision_recall_f1`
    as the ``predicted`` argument. The ground truth on the other side
    must use the same triple format.

    When ``exclude_neutralized`` is ``True`` (default), every vulnerability
    whose ``id`` appears in ``report.neutralized`` is filtered out of the
    returned set — neutralised cases are not real detections from
    VulnChain's perspective. Pass ``exclude_neutralized=False`` for
    error analyses or for matching against a ground truth that includes
    detected-but-neutralised cases.
    """
    neutralised_ids = (
        {v.id for v in report.neutralized} if exclude_neutralized else set()
    )
    return {
        (v.source_file, v.line, v.cwe_id)
        for v in report.detailed_vulnerabilities
        if v.id not in neutralised_ids
    }


from .bootstrap import bootstrap_f1_ci  # noqa: E402
from .ground_truth import (  # noqa: E402
    ProjectGroundTruth,
    VulnerabilityAnnotation,
    load_all_ground_truths,
    load_project_ground_truth,
    match_detection,
    predicted_keys_against_gt,
    truth_keys,
)
from .h2 import (  # noqa: E402
    StatusAnnotation,
    aggregate_h2,
    cohen_kappa,
    wilson_precision_ci,
)
from .h3 import (  # noqa: E402
    ExploitabilityAnnotation,
    aggregate_h3,
    compute_e_score,
    wilcoxon_signed_test,
)
from .matching import compare_against_truth, detection_keys  # noqa: E402
from .mcnemar import mcnemar_test  # noqa: E402
from .project_evidence import (  # noqa: E402
    SignTestResult,
    exact_sign_test,
    exact_sign_test_power,
    minimum_non_tied_projects,
)

__all__ = [
    "ExploitabilityAnnotation",
    "ProjectGroundTruth",
    "SignTestResult",
    "StatusAnnotation",
    "VulnerabilityAnnotation",
    "aggregate_h2",
    "aggregate_h3",
    "bootstrap_f1_ci",
    "cohen_kappa",
    "compare_against_truth",
    "compute_e_score",
    "detection_keys",
    "exact_sign_test",
    "exact_sign_test_power",
    "load_all_ground_truths",
    "load_project_ground_truth",
    "match_detection",
    "mcnemar_test",
    "minimum_non_tied_projects",
    "precision_recall_f1",
    "predicted_keys_against_gt",
    "truth_keys",
    "vuln_keys",
    "wilcoxon_signed_test",
    "wilson_precision_ci",
]
