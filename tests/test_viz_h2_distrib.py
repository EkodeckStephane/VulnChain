"""Tests for Story S12.5 — viz.h2_distrib (figures §5.9-5.10)."""

from __future__ import annotations

import matplotlib.pyplot as plt
import pytest

from vulnchain.viz import (
    apply_theme,
    plot_propagation_depth,
    plot_status_distribution,
)


@pytest.fixture(autouse=True)
def _theme():
    apply_theme()
    yield
    plt.close("all")


def test_status_distribution_returns_axes() -> None:
    counts = {"neutralized": 4, "amplified": 8, "propagated": 12, "not_applicable": 6}
    ax = plot_status_distribution(counts)
    assert ax is not None
    assert len(ax.patches) >= 1


def test_status_distribution_all_zero_counts() -> None:
    counts = {"neutralized": 0, "amplified": 0}
    with pytest.warns(UserWarning, match="zero"):
        ax = plot_status_distribution(counts)
    assert ax is not None


def test_status_distribution_unknown_status_raises() -> None:
    counts = {"neutralized": 1, "fictional_status": 2}
    with pytest.raises(ValueError, match="unknown status"):
        plot_status_distribution(counts)


def test_status_distribution_partial_status() -> None:
    counts = {"propagated": 12}
    ax = plot_status_distribution(counts)
    assert ax is not None


def test_propagation_depth_returns_axes() -> None:
    depths = [1, 2, 2, 3, 3, 3, 4, 4, 5, 6]
    ax = plot_propagation_depth(depths)
    assert ax is not None
    assert len(ax.patches) >= 1


def test_propagation_depth_baseline_line_drawn() -> None:
    depths = [1, 2, 3, 4, 5]
    ax = plot_propagation_depth(depths, baseline=2.8)
    # 1 baseline line expected
    vlines = [
        line
        for line in ax.lines
        if line.get_linestyle() == "--" and line.get_color() == "red"
    ]
    assert len(vlines) == 1


def test_propagation_depth_baseline_none_no_line() -> None:
    depths = [1, 2, 3, 4, 5]
    ax = plot_propagation_depth(depths, baseline=None)
    assert len(ax.lines) == 0


def test_propagation_depth_empty_array() -> None:
    with pytest.warns(UserWarning, match="empty"):
        ax = plot_propagation_depth([])
    assert ax is not None


def test_propagation_depth_custom_baseline() -> None:
    depths = [1, 2, 3, 4, 5]
    ax = plot_propagation_depth(depths, baseline=4.0)
    vlines = [line for line in ax.lines if line.get_linestyle() == "--"]
    assert len(vlines) == 1
    xs = vlines[0].get_xdata()
    assert xs[0] == pytest.approx(4.0)
