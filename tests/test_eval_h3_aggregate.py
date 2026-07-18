"""Tests for vulnchain.eval.h3.aggregate (Story S11.5)."""

from __future__ import annotations

import pytest

pytest.importorskip("scipy")

from vulnchain.eval.h3 import (  # noqa: E402
    ExploitabilityAnnotation,
    aggregate_h3,
)


def _ann(
    *,
    vuln_id: str,
    method: str,
    has_path: bool = True,
    l_exp: int = 4,
    verified: bool = True,
    annotator_id: str = "delano",
) -> ExploitabilityAnnotation:
    return ExploitabilityAnnotation(
        vuln_id=vuln_id,
        method=method,  # type: ignore[arg-type]
        has_path=has_path,
        l_exp=l_exp,
        verified=verified,
        annotator_id=annotator_id,
    )


# ---------------------------------------------------------------------------
# Empty / no pairs
# ---------------------------------------------------------------------------


def test_no_annotations_returns_zero_pairs() -> None:
    res = aggregate_h3([])
    assert res["mean_a"] == 0.0
    assert res["mean_b"] == 0.0
    assert res["delta_e"] == 0.0
    assert res["n_pairs"] == 0
    assert res["h3_validated"] is False


def test_only_one_method_no_pairs() -> None:
    anns = [
        _ann(vuln_id="v1", method="vulnchain"),
        _ann(vuln_id="v2", method="vulnchain"),
    ]
    res = aggregate_h3(anns)
    assert res["n_pairs"] == 0
    assert res["h3_validated"] is False


def test_unmatched_vuln_id_excluded() -> None:
    anns = [
        _ann(vuln_id="v1", method="vulnchain"),
        _ann(vuln_id="v2", method="sast"),
    ]
    res = aggregate_h3(anns)
    assert res["n_pairs"] == 0


# ---------------------------------------------------------------------------
# Pairing + mean
# ---------------------------------------------------------------------------


def test_paired_means_correct() -> None:
    # vulnchain: (T,5,T) → 7/7 = 1.0  ;  sast: (F,1,F) → 1/7 ≈ 0.143
    anns = [
        _ann(vuln_id="v1", method="vulnchain", has_path=True, l_exp=5, verified=True),
        _ann(vuln_id="v1", method="sast",      has_path=False, l_exp=1, verified=False),
    ]
    res = aggregate_h3(anns)
    assert res["n_pairs"] == 1
    assert res["mean_a"] == pytest.approx(1.0)
    assert res["mean_b"] == pytest.approx(1 / 7)
    assert res["delta_e"] == pytest.approx(1.0 - 1 / 7)


# ---------------------------------------------------------------------------
# H3 validation criteria
# ---------------------------------------------------------------------------


def _build_pairs(n: int, vc_score: tuple[bool, int, bool],
                 sast_score: tuple[bool, int, bool]) -> list[ExploitabilityAnnotation]:
    out: list[ExploitabilityAnnotation] = []
    for i in range(n):
        out.append(_ann(
            vuln_id=f"v{i}",
            method="vulnchain",
            has_path=vc_score[0], l_exp=vc_score[1], verified=vc_score[2],
        ))
        out.append(_ann(
            vuln_id=f"v{i}",
            method="sast",
            has_path=sast_score[0], l_exp=sast_score[1], verified=sast_score[2],
        ))
    return out


def test_h3_validated_when_all_three_conditions_met() -> None:
    # vc = 6/7 ≈ 0.857, sast = 2/7 ≈ 0.286, delta ≈ 0.571 > 0.20
    anns = _build_pairs(20, (True, 5, False), (False, 2, False))
    res = aggregate_h3(anns)
    assert res["mean_a"] >= 0.80
    assert res["delta_e"] >= 0.20
    assert res["h3_validated"] is True


def test_h3_not_validated_when_mean_below_080() -> None:
    # vc = 5/7 ≈ 0.714 (below 0.80)
    anns = _build_pairs(20, (False, 4, True), (False, 1, False))
    res = aggregate_h3(anns)
    assert res["mean_a"] < 0.80
    assert res["h3_validated"] is False


def test_h3_not_validated_when_delta_below_020() -> None:
    # vc = 6/7 ≈ 0.857, sast = 5/7 ≈ 0.714, delta ≈ 0.143 < 0.20
    anns = _build_pairs(20, (True, 5, False), (False, 4, True))
    res = aggregate_h3(anns)
    assert res["mean_a"] >= 0.80
    assert res["delta_e"] < 0.20
    assert res["h3_validated"] is False


def test_h3_not_validated_when_p_value_high() -> None:
    # Equal scores → p_value high → reject_null=False
    anns = _build_pairs(20, (True, 5, True), (True, 5, True))
    res = aggregate_h3(anns)
    assert res["mean_a"] == 1.0
    assert res["delta_e"] == 0.0
    assert res["h3_validated"] is False


# ---------------------------------------------------------------------------
# Multi-annotator averaging
# ---------------------------------------------------------------------------


def test_multiple_annotators_averaged_per_vuln_method() -> None:
    """Two annotators on same (vuln, method) → average their scores."""
    anns = [
        # v1, vulnchain: annotator delano gives E=1.0, encadrant gives E=4/7 → avg=11/14
        _ann(vuln_id="v1", method="vulnchain",
             has_path=True, l_exp=5, verified=True, annotator_id="delano"),
        _ann(vuln_id="v1", method="vulnchain",
             has_path=True, l_exp=2, verified=True, annotator_id="encadrant"),
        # v1, sast: 0/7 + 1/7 = avg 1/14
        _ann(vuln_id="v1", method="sast",
             has_path=False, l_exp=1, verified=False, annotator_id="delano"),
        _ann(vuln_id="v1", method="sast",
             has_path=False, l_exp=2, verified=False, annotator_id="encadrant"),
    ]
    res = aggregate_h3(anns)
    assert res["n_pairs"] == 1
    expected_a = ((7 / 7) + (4 / 7)) / 2
    expected_b = ((1 / 7) + (2 / 7)) / 2
    assert res["mean_a"] == pytest.approx(expected_a)
    assert res["mean_b"] == pytest.approx(expected_b)


# ---------------------------------------------------------------------------
# Custom method labels
# ---------------------------------------------------------------------------


def test_custom_method_labels() -> None:
    anns = [
        _ann(vuln_id="v1", method="vulnchain", has_path=True, l_exp=5, verified=True),
        _ann(vuln_id="v1", method="C2",        has_path=False, l_exp=1, verified=False),
    ]
    res = aggregate_h3(anns, method_a="vulnchain", method_b="C2")
    assert res["method_a"] == "vulnchain"
    assert res["method_b"] == "C2"
    assert res["n_pairs"] == 1
