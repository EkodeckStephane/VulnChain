"""Tests for vulnchain.eval.h3.wilcoxon (Story S11.5)."""

from __future__ import annotations

import pytest

pytest.importorskip("scipy")

from vulnchain.eval.h3 import wilcoxon_signed_test  # noqa: E402

# ---------------------------------------------------------------------------
# Trivial cases
# ---------------------------------------------------------------------------


def test_identical_lists_p_one() -> None:
    res = wilcoxon_signed_test([1, 2, 3], [1, 2, 3])
    assert res["p_value"] == 1.0
    assert res["reject_null"] is False


def test_empty_input_handled() -> None:
    res = wilcoxon_signed_test([], [])
    assert res["statistic"] == 0.0
    assert res["p_value"] == 1.0
    assert res["reject_null"] is False
    assert res["n"] == 0


def test_length_mismatch_raises() -> None:
    with pytest.raises(ValueError, match="same length"):
        wilcoxon_signed_test([1, 2], [1])


# ---------------------------------------------------------------------------
# Direction
# ---------------------------------------------------------------------------


def test_x_strictly_greater_rejects_null() -> None:
    x = [5.0] * 30
    y = [1.0] * 30
    res = wilcoxon_signed_test(x, y, alternative="greater")
    assert res["p_value"] < 0.05
    assert res["reject_null"] is True


def test_x_strictly_lower_does_not_reject_greater() -> None:
    x = [1.0] * 30
    y = [5.0] * 30
    res = wilcoxon_signed_test(x, y, alternative="greater")
    assert res["p_value"] > 0.5
    assert res["reject_null"] is False


def test_alternative_less() -> None:
    x = [1.0] * 30
    y = [5.0] * 30
    res = wilcoxon_signed_test(x, y, alternative="less")
    assert res["p_value"] < 0.05
    assert res["reject_null"] is True


def test_alternative_two_sided() -> None:
    x = [5.0] * 20
    y = [1.0] * 20
    res = wilcoxon_signed_test(x, y, alternative="two-sided")
    assert res["p_value"] < 0.05
    assert res["alternative"] == "two-sided"


# ---------------------------------------------------------------------------
# Edge cases
# ---------------------------------------------------------------------------


def test_all_zero_differences_treated_as_no_signal() -> None:
    x = [3.0, 3.0, 3.0]
    y = [3.0, 3.0, 3.0]
    res = wilcoxon_signed_test(x, y)
    assert res["p_value"] == 1.0
    assert res["reject_null"] is False


def test_alpha_threshold() -> None:
    x = [5.0] * 10
    y = [1.0] * 10
    res = wilcoxon_signed_test(x, y, alpha=0.001)
    assert res["alpha"] == 0.001
    assert res["reject_null"] == (res["p_value"] < 0.001)  # type: ignore[operator]


def test_returns_dict_with_expected_keys() -> None:
    res = wilcoxon_signed_test([1, 2, 3], [3, 2, 1])
    assert {
        "statistic", "p_value", "reject_null", "n", "alternative", "alpha"
    } <= set(res.keys())


def test_n_equals_input_length() -> None:
    x = [0.5, 0.7, 0.9]
    y = [0.4, 0.6, 0.8]
    res = wilcoxon_signed_test(x, y)
    assert res["n"] == 3
