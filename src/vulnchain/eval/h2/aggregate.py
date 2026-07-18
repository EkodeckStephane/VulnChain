"""H2 aggregator (Story S11.3).

Loads :class:`StatusAnnotation` instances and computes the H2 metrics:

- ``precision_n_a`` — fraction of correctly classified items among the
  non-trivial cases (annotated as ``NEUTRALIZED`` or ``AMPLIFIED``).
- ``wilson_lo``, ``wilson_hi`` — 95 % CI on that precision.
- ``breakdown`` — per-status counts and accuracies, useful for error
  analysis.
- ``kappa`` — Cohen's κ between the two most prolific annotators when
  ≥ 2 annotators have annotated overlapping ``vuln_id`` sets;
  ``None`` otherwise.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable

from ...agents.models import PropagationStatus
from .kappa import cohen_kappa
from .schema import StatusAnnotation
from .wilson import wilson_precision_ci

_NON_TRIVIAL: frozenset[PropagationStatus] = frozenset(
    {PropagationStatus.NEUTRALIZED, PropagationStatus.AMPLIFIED}
)


def aggregate_h2(
    annotations: Iterable[StatusAnnotation],
) -> dict[str, object]:
    """Aggregate H2 metrics from a list of status annotations.

    Returns
    -------
    dict
        ``precision_n_a`` (float), ``wilson_lo``, ``wilson_hi`` (float),
        ``n_n_a``, ``n_correct_n_a`` (int),
        ``breakdown`` (dict[str, dict] keyed by status),
        ``kappa`` (dict | None).
    """
    annotations = list(annotations)

    # Use the first annotator-per-vuln to compute the primary precision —
    # multi-annotator agreement is reported separately via Cohen κ.
    first_per_vuln: dict[str, StatusAnnotation] = {}
    for ann in annotations:
        first_per_vuln.setdefault(ann.vuln_id, ann)

    primary = list(first_per_vuln.values())

    # --- Primary precision on N ∪ A ---
    n_a_set = [a for a in primary if a.annotated_status in _NON_TRIVIAL]
    n_n_a = len(n_a_set)
    n_correct_n_a = sum(1 for a in n_a_set if a.is_correct)
    wilson = wilson_precision_ci(n_correct_n_a, n_n_a)

    # --- Per-status breakdown ---
    breakdown: dict[str, dict[str, float | int]] = {}
    for status in PropagationStatus:
        same_status = [
            a for a in primary if a.annotated_status is status
        ]
        n = len(same_status)
        n_correct = sum(1 for a in same_status if a.is_correct)
        breakdown[status.value] = {
            "n": n,
            "n_correct": n_correct,
            "precision": (n_correct / n) if n > 0 else 0.0,
        }

    # --- Cohen κ between top two annotators ---
    kappa_result = _compute_kappa(annotations)

    return {
        "precision_n_a": wilson["precision"],
        "wilson_lo": wilson["lo"],
        "wilson_hi": wilson["hi"],
        "n_n_a": n_n_a,
        "n_correct_n_a": n_correct_n_a,
        "alpha": wilson["alpha"],
        "breakdown": breakdown,
        "kappa": kappa_result,
    }


def _compute_kappa(
    annotations: list[StatusAnnotation],
) -> dict[str, float | int | str] | None:
    """Compute Cohen κ on the top two annotators' overlapping vulns."""
    by_annotator: dict[str, dict[str, StatusAnnotation]] = defaultdict(dict)
    for ann in annotations:
        by_annotator[ann.annotator_id][ann.vuln_id] = ann

    if len(by_annotator) < 2:
        return None

    # Take the two most prolific annotators.
    sorted_annotators = sorted(
        by_annotator.items(), key=lambda kv: -len(kv[1])
    )
    a_id, a_map = sorted_annotators[0]
    b_id, b_map = sorted_annotators[1]
    common_ids = sorted(set(a_map) & set(b_map))
    if not common_ids:
        return None

    a_labels = [a_map[v].annotated_status.value for v in common_ids]
    b_labels = [b_map[v].annotated_status.value for v in common_ids]
    result = cohen_kappa(a_labels, b_labels)
    result["annotator_a"] = a_id
    result["annotator_b"] = b_id
    return result


__all__ = ["aggregate_h2"]
