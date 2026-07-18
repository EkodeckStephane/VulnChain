"""Tests for vulnchain.eval.mcnemar (Story S10.4)."""

from __future__ import annotations

import math

import pytest

# Skip cleanly when statsmodels is not installed (extra ``[eval]`` not pulled).
pytest.importorskip("statsmodels")

from vulnchain.eval import mcnemar_test  # noqa: E402

# ---------------------------------------------------------------------------
# Trivial cases
# ---------------------------------------------------------------------------


def test_identical_predictions_no_disagreement() -> None:
    """A == B == T → b=c=0, p=1.0, reject=False."""
    keys = {("a", 1, "x"), ("b", 2, "y")}
    res = mcnemar_test(keys, keys, keys)
    assert res["b"] == 0
    assert res["c"] == 0
    assert res["p_value"] == 1.0
    assert res["reject_null"] is False
    assert math.isnan(res["chi2"])  # type: ignore[arg-type]


def test_no_disagreement_returns_p_one() -> None:
    """Even when both methods are wrong on the same items, b+c = 0."""
    truth = {("a", 1, "x")}
    pred_a = {("b", 2, "y")}  # both wrong on the same set of items
    pred_b = {("b", 2, "y")}
    res = mcnemar_test(pred_a, pred_b, truth)
    assert res["b"] + res["c"] == 0
    assert res["p_value"] == 1.0


# ---------------------------------------------------------------------------
# Disagreement detection
# ---------------------------------------------------------------------------


def test_a_strictly_better_rejects_null() -> None:
    """A finds everything, B finds nothing → b is large, c=0 → reject."""
    truth = {(f"f{i}", 1, "CWE-89") for i in range(30)}
    pred_a = truth  # perfect
    pred_b: set[tuple[str, int, str]] = set()  # nothing
    res = mcnemar_test(pred_a, pred_b, truth)
    assert res["b"] == 30
    assert res["c"] == 0
    assert res["reject_null"] is True
    assert res["p_value"] < 0.05


def test_b_strictly_better_rejects_null() -> None:
    """Symmetric of the above — B perfect, A empty → c is large."""
    truth = {(f"f{i}", 1, "CWE-89") for i in range(30)}
    pred_a: set[tuple[str, int, str]] = set()
    pred_b = truth
    res = mcnemar_test(pred_a, pred_b, truth)
    assert res["b"] == 0
    assert res["c"] == 30
    assert res["reject_null"] is True


def test_b_equals_c_no_significant_difference() -> None:
    """Balanced disagreement — null not rejected."""
    truth = {(f"f{i}", 1, "CWE-89") for i in range(20)}
    # A correct on first 10, wrong on last 10; B mirror image
    pred_a = {(f"f{i}", 1, "CWE-89") for i in range(10)}
    pred_b = {(f"f{i}", 1, "CWE-89") for i in range(10, 20)}
    res = mcnemar_test(pred_a, pred_b, truth)
    assert res["b"] == 10
    assert res["c"] == 10
    assert res["reject_null"] is False
    assert res["p_value"] > 0.05


# ---------------------------------------------------------------------------
# Universe parameter
# ---------------------------------------------------------------------------


def test_universe_param_extends_a_count() -> None:
    """Universe items neither method nor truth claims → both correct (a_count++)."""
    truth = {("a", 1, "x")}
    pred_a = {("a", 1, "x"), ("b", 2, "y")}  # FP on b
    pred_b = {("a", 1, "x")}
    res_default = mcnemar_test(pred_a, pred_b, truth)
    # Add an item that no one claims → both methods correctly say "no"
    res_explicit = mcnemar_test(
        pred_a,
        pred_b,
        truth,
        universe={("a", 1, "x"), ("b", 2, "y"), ("c", 3, "z")},
    )
    assert res_explicit["a"] == res_default["a"] + 1
    # b and c counts must stay invariant — universe extension only adds true negatives
    assert res_explicit["b"] == res_default["b"]
    assert res_explicit["c"] == res_default["c"]


def test_universe_param_increases_d_when_both_miss_truth() -> None:
    """A truth item that neither method finds → both wrong (d_count)."""
    truth = {("a", 1, "x"), ("hidden", 99, "CWE-200")}
    pred_a = {("a", 1, "x")}
    pred_b = {("a", 1, "x")}
    # Default universe = pred_a ∪ pred_b ∪ truth includes "hidden" already
    res = mcnemar_test(pred_a, pred_b, truth)
    assert res["d"] == 1  # both miss "hidden"
    assert res["a"] == 1  # both correct on "a"
    assert res["b"] == 0
    assert res["c"] == 0


# ---------------------------------------------------------------------------
# Alpha threshold
# ---------------------------------------------------------------------------


def test_alpha_threshold_05_default() -> None:
    truth = {(f"f{i}", 1, "CWE-89") for i in range(30)}
    res = mcnemar_test(truth, set(), truth)
    assert res["alpha"] == 0.05
    assert res["reject_null"] == (res["p_value"] < 0.05)  # type: ignore[operator]


def test_alpha_threshold_custom() -> None:
    truth = {(f"f{i}", 1, "CWE-89") for i in range(5)}
    pred_a = truth
    pred_b: set[tuple[str, int, str]] = set()
    res = mcnemar_test(pred_a, pred_b, truth, alpha=0.001)
    assert res["alpha"] == 0.001
    # b=5, c=0 — chi2 ≈ 3.2 (continuity correction) ; p ≈ 0.07
    # at alpha=0.001 we should NOT reject
    assert res["reject_null"] == (res["p_value"] < 0.001)  # type: ignore[operator]


# ---------------------------------------------------------------------------
# Type contract
# ---------------------------------------------------------------------------


def test_returns_int_b_c_a_d_float_chi2_p() -> None:
    truth = {(f"f{i}", 1, "CWE-89") for i in range(10)}
    res = mcnemar_test(truth, set(), truth)
    for k in ("a", "b", "c", "d"):
        assert isinstance(res[k], int)
    assert isinstance(res["chi2"], float)
    assert isinstance(res["p_value"], float)
    assert isinstance(res["reject_null"], bool)


def test_keys_can_be_lists_or_iterables() -> None:
    truth_list = [("a", 1, "x"), ("b", 2, "y")]
    pred_a_list = [("a", 1, "x")]
    pred_b_list = [("a", 1, "x"), ("b", 2, "y")]
    res = mcnemar_test(pred_a_list, pred_b_list, truth_list)
    assert res["b"] == 0
    assert res["c"] == 1
