"""Tests for vulnchain.eval.h2.aggregate (Story S11.3)."""

from __future__ import annotations

from vulnchain.agents.models import PropagationStatus
from vulnchain.eval.h2 import StatusAnnotation, aggregate_h2


def _ann(
    *,
    vuln_id: str,
    predicted: PropagationStatus,
    annotated: PropagationStatus,
    annotator: str = "delano",
    confidence: float = 0.9,
) -> StatusAnnotation:
    return StatusAnnotation(
        vuln_id=vuln_id,
        predicted_status=predicted,
        annotated_status=annotated,
        justification="Sufficient justification text.",
        annotator_id=annotator,
        confidence=confidence,
    )


# ---------------------------------------------------------------------------
# Empty / sanity
# ---------------------------------------------------------------------------


def test_empty_annotations_returns_zeros() -> None:
    res = aggregate_h2([])
    assert res["precision_n_a"] == 0.0
    assert res["wilson_lo"] == 0.0
    assert res["wilson_hi"] == 0.0
    assert res["n_n_a"] == 0
    assert res["n_correct_n_a"] == 0
    assert res["kappa"] is None


def test_all_correct_n_a_yields_precision_one() -> None:
    anns = [
        _ann(vuln_id="v1",
             predicted=PropagationStatus.NEUTRALIZED,
             annotated=PropagationStatus.NEUTRALIZED),
        _ann(vuln_id="v2",
             predicted=PropagationStatus.AMPLIFIED,
             annotated=PropagationStatus.AMPLIFIED),
    ]
    res = aggregate_h2(anns)
    assert res["precision_n_a"] == 1.0
    assert res["n_n_a"] == 2
    assert res["n_correct_n_a"] == 2


def test_all_wrong_n_a_yields_precision_zero() -> None:
    anns = [
        _ann(vuln_id="v1",
             predicted=PropagationStatus.PROPAGATED,
             annotated=PropagationStatus.NEUTRALIZED),
        _ann(vuln_id="v2",
             predicted=PropagationStatus.PROPAGATED,
             annotated=PropagationStatus.AMPLIFIED),
    ]
    res = aggregate_h2(anns)
    assert res["precision_n_a"] == 0.0
    assert res["n_n_a"] == 2
    assert res["n_correct_n_a"] == 0


# ---------------------------------------------------------------------------
# Filtering : N ∪ A only
# ---------------------------------------------------------------------------


def test_propagated_excluded_from_n_a_precision() -> None:
    anns = [
        _ann(vuln_id="v1",
             predicted=PropagationStatus.PROPAGATED,
             annotated=PropagationStatus.PROPAGATED),
        _ann(vuln_id="v2",
             predicted=PropagationStatus.NEUTRALIZED,
             annotated=PropagationStatus.NEUTRALIZED),
    ]
    res = aggregate_h2(anns)
    assert res["n_n_a"] == 1
    assert res["n_correct_n_a"] == 1


def test_not_applicable_excluded_from_n_a_precision() -> None:
    anns = [
        _ann(vuln_id="v1",
             predicted=PropagationStatus.NOT_APPLICABLE,
             annotated=PropagationStatus.NOT_APPLICABLE),
        _ann(vuln_id="v2",
             predicted=PropagationStatus.AMPLIFIED,
             annotated=PropagationStatus.AMPLIFIED),
    ]
    res = aggregate_h2(anns)
    assert res["n_n_a"] == 1


# ---------------------------------------------------------------------------
# Breakdown
# ---------------------------------------------------------------------------


def test_breakdown_per_status() -> None:
    anns = [
        _ann(vuln_id="v1",
             predicted=PropagationStatus.NEUTRALIZED,
             annotated=PropagationStatus.NEUTRALIZED),
        _ann(vuln_id="v2",
             predicted=PropagationStatus.NEUTRALIZED,
             annotated=PropagationStatus.AMPLIFIED),
        _ann(vuln_id="v3",
             predicted=PropagationStatus.AMPLIFIED,
             annotated=PropagationStatus.AMPLIFIED),
        _ann(vuln_id="v4",
             predicted=PropagationStatus.PROPAGATED,
             annotated=PropagationStatus.PROPAGATED),
    ]
    res = aggregate_h2(anns)
    breakdown = res["breakdown"]
    assert breakdown["neutralized"]["n"] == 1
    assert breakdown["neutralized"]["n_correct"] == 1
    assert breakdown["amplified"]["n"] == 2
    assert breakdown["amplified"]["n_correct"] == 1
    assert breakdown["amplified"]["precision"] == 0.5
    assert breakdown["propagated"]["n"] == 1
    assert breakdown["propagated"]["n_correct"] == 1
    assert breakdown["not_applicable"]["n"] == 0


# ---------------------------------------------------------------------------
# Cohen κ
# ---------------------------------------------------------------------------


def test_single_annotator_no_kappa() -> None:
    anns = [
        _ann(vuln_id="v1",
             predicted=PropagationStatus.NEUTRALIZED,
             annotated=PropagationStatus.NEUTRALIZED,
             annotator="delano"),
    ]
    res = aggregate_h2(anns)
    assert res["kappa"] is None


def test_two_annotators_kappa_computed() -> None:
    anns = [
        _ann(vuln_id="v1",
             predicted=PropagationStatus.NEUTRALIZED,
             annotated=PropagationStatus.NEUTRALIZED,
             annotator="delano"),
        _ann(vuln_id="v1",
             predicted=PropagationStatus.NEUTRALIZED,
             annotated=PropagationStatus.NEUTRALIZED,
             annotator="encadrant"),
        _ann(vuln_id="v2",
             predicted=PropagationStatus.AMPLIFIED,
             annotated=PropagationStatus.AMPLIFIED,
             annotator="delano"),
        _ann(vuln_id="v2",
             predicted=PropagationStatus.AMPLIFIED,
             annotated=PropagationStatus.AMPLIFIED,
             annotator="encadrant"),
    ]
    res = aggregate_h2(anns)
    kappa = res["kappa"]
    assert kappa is not None
    assert kappa["kappa"] == 1.0  # type: ignore[index]
    assert kappa["interpretation"] == "almost_perfect"  # type: ignore[index]
    assert kappa["annotator_a"] in {"delano", "encadrant"}  # type: ignore[index]
    assert kappa["annotator_b"] in {"delano", "encadrant"}  # type: ignore[index]


def test_two_annotators_no_common_vuln_no_kappa() -> None:
    anns = [
        _ann(vuln_id="v1",
             predicted=PropagationStatus.NEUTRALIZED,
             annotated=PropagationStatus.NEUTRALIZED,
             annotator="delano"),
        _ann(vuln_id="v2",
             predicted=PropagationStatus.AMPLIFIED,
             annotated=PropagationStatus.AMPLIFIED,
             annotator="encadrant"),
    ]
    res = aggregate_h2(anns)
    assert res["kappa"] is None


def test_first_annotator_used_for_primary_precision() -> None:
    """When the same vuln has 2 annotations, only the first counts toward
    the primary precision (Cohen κ measures the rest)."""
    anns = [
        _ann(vuln_id="v1",
             predicted=PropagationStatus.NEUTRALIZED,
             annotated=PropagationStatus.NEUTRALIZED,  # delano: correct
             annotator="delano"),
        _ann(vuln_id="v1",
             predicted=PropagationStatus.NEUTRALIZED,
             annotated=PropagationStatus.AMPLIFIED,    # encadrant: wrong
             annotator="encadrant"),
    ]
    res = aggregate_h2(anns)
    assert res["n_n_a"] == 1
    assert res["n_correct_n_a"] == 1  # delano's annotation wins


# ---------------------------------------------------------------------------
# Wilson invariants
# ---------------------------------------------------------------------------


def test_wilson_ci_invariant_lo_le_precision_le_hi() -> None:
    anns = [
        _ann(vuln_id=f"v{i}",
             predicted=PropagationStatus.AMPLIFIED,
             annotated=PropagationStatus.AMPLIFIED if i < 8 else PropagationStatus.NEUTRALIZED)
        for i in range(10)
    ]
    res = aggregate_h2(anns)
    assert res["wilson_lo"] <= res["precision_n_a"] <= res["wilson_hi"]
