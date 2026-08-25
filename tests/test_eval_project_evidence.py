"""Exact checks for the V14 project-level statistical design."""

from __future__ import annotations

import pytest

from vulnchain.eval import (
    exact_sign_test,
    exact_sign_test_power,
    minimum_non_tied_projects,
)


def test_current_v13_sign_test_is_explicitly_one_sided() -> None:
    result = exact_sign_test([0.05, 0.04, 0.03, 0.02, 0.0, 0.0], alternative="greater")

    assert result.wins == 4
    assert result.losses == 0
    assert result.ties == 2
    assert result.non_tied == 4
    assert result.p_value == pytest.approx(0.0625)


def test_current_v13_two_sided_sensitivity_is_point_125() -> None:
    result = exact_sign_test([0.05, 0.04, 0.03, 0.02, 0.0, 0.0])

    assert result.alternative == "two-sided"
    assert result.p_value == pytest.approx(0.125)


def test_two_additional_wins_cross_bilateral_point_05_arithmetically() -> None:
    result = exact_sign_test([1.0] * 6, alternative="two-sided")

    assert result.p_value == pytest.approx(0.03125)


def test_exact_power_example_is_reproducible() -> None:
    power = exact_sign_test_power(
        20,
        win_probability=0.8,
        alpha=0.05,
        alternative="two-sided",
    )

    assert power == pytest.approx(0.8042079657359468)
    assert minimum_non_tied_projects(win_probability=0.8) == 20


def test_power_inputs_are_validated() -> None:
    with pytest.raises(ValueError):
        exact_sign_test_power(0, win_probability=0.8)
    with pytest.raises(ValueError):
        minimum_non_tied_projects(win_probability=1.0)
