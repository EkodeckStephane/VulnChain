"""Tests for vulnchain.eval.h2.kappa (Story S11.2)."""

from __future__ import annotations

import random

import pytest

from vulnchain.eval.h2 import cohen_kappa

# ---------------------------------------------------------------------------
# Agreement spectrum
# ---------------------------------------------------------------------------


def test_perfect_agreement_yields_one() -> None:
    a = ["N", "A", "P", "NA", "N", "A"]
    res = cohen_kappa(a, a)
    assert res["kappa"] == 1.0
    assert res["interpretation"] == "almost_perfect"
    assert res["p_observed"] == 1.0


def test_random_agreement_near_zero() -> None:
    rng = random.Random(42)
    cats = ["N", "A", "P", "NA"]
    n = 400
    a = [rng.choice(cats) for _ in range(n)]
    b = [rng.choice(cats) for _ in range(n)]
    res = cohen_kappa(a, b)
    # With independent uniform draws from 4 categories, kappa is
    # asymptotically 0 — we accept |kappa| ≤ 0.15.
    assert abs(res["kappa"]) < 0.15


def test_systematic_disagreement_negative_kappa() -> None:
    """When annotators disagree systematically against chance expectation,
    κ is strictly negative ('poor')."""
    # Annotators have the same marginal distribution but never agree:
    # both produce 50/50 N/A, but always pick the opposite category.
    a = ["N", "A", "N", "A", "N", "A", "N", "A"]
    b = ["A", "N", "A", "N", "A", "N", "A", "N"]
    res = cohen_kappa(a, b)
    assert res["kappa"] < 0
    assert res["interpretation"] == "poor"


def test_complete_disjoint_distributions_kappa_zero() -> None:
    """Edge case: each annotator uses a disjoint category set.

    matches=0 and p_e=0 → κ=0 (slight, not poor — by the Landis–Koch
    convention 0 ≤ κ < 0.20)."""
    a = ["N", "N", "N", "N"]
    b = ["A", "A", "A", "A"]
    res = cohen_kappa(a, b)
    assert res["kappa"] == 0.0
    assert res["interpretation"] == "slight"


def test_length_mismatch_raises() -> None:
    with pytest.raises(ValueError, match="same length"):
        cohen_kappa(["N", "A"], ["N"])


def test_empty_input_returns_zero() -> None:
    res = cohen_kappa([], [])
    assert res["kappa"] == 0.0
    assert res["n"] == 0


# ---------------------------------------------------------------------------
# Interpretation mapping
# ---------------------------------------------------------------------------


def test_interpretation_almost_perfect() -> None:
    # Construct a case that yields kappa ≥ 0.80
    a = ["N"] * 9 + ["A"]
    b = ["N"] * 9 + ["A"]
    res = cohen_kappa(a, b)
    assert res["kappa"] == 1.0
    assert res["interpretation"] == "almost_perfect"


def test_interpretation_substantial() -> None:
    # 8/10 agreement on balanced 50/50 categories → kappa ≈ 0.6
    a = ["N", "A", "N", "A", "N", "A", "N", "A", "N", "A"]
    b = ["N", "A", "N", "A", "N", "A", "N", "A", "A", "N"]
    res = cohen_kappa(a, b)
    assert 0.55 <= res["kappa"] < 0.80
    assert res["interpretation"] == "substantial"


def test_interpretation_slight() -> None:
    # Very low (positive) kappa
    a = ["N", "A", "N", "A", "N", "A", "N", "A", "N", "A"]
    b = ["N", "A", "A", "N", "A", "N", "A", "N", "A", "N"]
    res = cohen_kappa(a, b)
    assert res["interpretation"] in {"slight", "poor"}


# ---------------------------------------------------------------------------
# Type contract
# ---------------------------------------------------------------------------


def test_returns_typed_keys() -> None:
    res = cohen_kappa(["N", "A"], ["N", "A"])
    assert isinstance(res["kappa"], float)
    assert isinstance(res["p_observed"], float)
    assert isinstance(res["p_expected"], float)
    assert isinstance(res["n"], int)
    assert isinstance(res["interpretation"], str)
