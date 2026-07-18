"""Tests for vulnchain.eval.h2.wilson (Story S11.2)."""

from __future__ import annotations

import pytest

pytest.importorskip("statsmodels")

from vulnchain.eval.h2 import wilson_precision_ci  # noqa: E402


def test_basic_proportion() -> None:
    res = wilson_precision_ci(7, 10)
    assert res["precision"] == 0.7
    # statsmodels reference values
    assert 0.39 < res["lo"] < 0.41
    assert 0.89 < res["hi"] < 0.90
    assert res["n_correct"] == 7
    assert res["n_total"] == 10
    assert res["alpha"] == 0.05


def test_perfect_match() -> None:
    res = wilson_precision_ci(10, 10)
    assert res["precision"] == 1.0
    assert res["lo"] < 1.0
    assert res["hi"] == 1.0


def test_zero_correct() -> None:
    res = wilson_precision_ci(0, 10)
    assert res["precision"] == 0.0
    assert res["lo"] == 0.0
    assert res["hi"] > 0.0


def test_n_total_zero_returns_zeros() -> None:
    res = wilson_precision_ci(0, 0)
    assert res["precision"] == 0.0
    assert res["lo"] == 0.0
    assert res["hi"] == 0.0
    assert res["n_total"] == 0


def test_n_correct_exceeds_n_total_raises() -> None:
    with pytest.raises(ValueError, match="must be ≤"):
        wilson_precision_ci(11, 10)


def test_negative_n_correct_raises() -> None:
    with pytest.raises(ValueError, match="≥ 0"):
        wilson_precision_ci(-1, 10)


def test_negative_n_total_raises() -> None:
    with pytest.raises(ValueError, match="≥ 0"):
        wilson_precision_ci(0, -5)


def test_alpha_default_05() -> None:
    res = wilson_precision_ci(5, 10)
    assert res["alpha"] == 0.05


def test_lo_le_precision_le_hi() -> None:
    for n_correct, n_total in [(3, 10), (7, 30), (15, 30), (50, 100)]:
        res = wilson_precision_ci(n_correct, n_total)
        assert res["lo"] <= res["precision"] <= res["hi"]


def test_returns_floats_and_ints() -> None:
    res = wilson_precision_ci(7, 10)
    assert isinstance(res["precision"], float)
    assert isinstance(res["lo"], float)
    assert isinstance(res["hi"], float)
    assert isinstance(res["n_correct"], int)
    assert isinstance(res["n_total"], int)


def test_alpha_001_yields_wider_ci() -> None:
    res_05 = wilson_precision_ci(7, 10, alpha=0.05)
    res_01 = wilson_precision_ci(7, 10, alpha=0.01)
    width_05 = res_05["hi"] - res_05["lo"]
    width_01 = res_01["hi"] - res_01["lo"]
    assert width_01 > width_05
