"""Tests for Story S12.6 — viz.h3_decomp (figures §5.13-5.15)."""

from __future__ import annotations

import matplotlib.pyplot as plt
import pandas as pd
import pytest

from vulnchain.viz import (
    apply_theme,
    plot_cost_latency,
    plot_e_decomposition,
    plot_e_score_box,
)


@pytest.fixture(autouse=True)
def _theme():
    apply_theme()
    yield
    plt.close("all")


def _e_long() -> pd.DataFrame:
    return pd.DataFrame(
        [
            *[{"method": "VulnChain", "E": 0.86} for _ in range(20)],
            *[{"method": "VulnChain", "E": 0.71} for _ in range(15)],
            *[{"method": "VulnChain", "E": 1.0} for _ in range(15)],
            *[{"method": "SAST", "E": 0.29} for _ in range(20)],
            *[{"method": "SAST", "E": 0.43} for _ in range(20)],
            *[{"method": "SAST", "E": 0.14} for _ in range(10)],
        ]
    )


def test_e_score_box_returns_axes() -> None:
    ax = plot_e_score_box(_e_long())
    assert ax is not None


def test_e_score_box_threshold_line_drawn() -> None:
    ax = plot_e_score_box(_e_long())
    threshold_lines = [
        line
        for line in ax.lines
        if line.get_linestyle() == "--" and line.get_color() == "green"
    ]
    assert len(threshold_lines) == 1


def test_e_score_box_missing_column() -> None:
    df = pd.DataFrame({"method": ["VulnChain"]})
    with pytest.raises(KeyError, match="missing column"):
        plot_e_score_box(df)


def test_e_score_box_empty_dataframe() -> None:
    with pytest.warns(UserWarning, match="empty"):
        ax = plot_e_score_box(pd.DataFrame())
    assert ax is not None


def _decomp() -> pd.DataFrame:
    return pd.DataFrame(
        {
            "path": [1.0, 0.30],
            "l_exp_normalized": [0.72 * 5 / 7, 0.20 * 5 / 7],
            "verif": [0.86 / 7, 0.0 / 7],
        },
        index=pd.Index(["VulnChain", "SAST"], name="method"),
    ).clip(upper=1.0)


def test_e_decomposition_returns_axes() -> None:
    df = pd.DataFrame(
        {
            "path": [0.40, 0.10],
            "l_exp_normalized": [0.30, 0.15],
            "verif": [0.20, 0.0],
        },
        index=["VulnChain", "SAST"],
    )
    ax = plot_e_decomposition(df)
    assert ax is not None


def test_e_decomposition_stacked_3_components() -> None:
    df = pd.DataFrame(
        {
            "path": [0.40, 0.10],
            "l_exp_normalized": [0.30, 0.15],
            "verif": [0.20, 0.0],
        },
        index=["VulnChain", "SAST"],
    )
    ax = plot_e_decomposition(df)
    # 3 components × 2 methods = 6 patches
    assert len(ax.patches) == 6


def test_e_decomposition_invalid_components_raises() -> None:
    bad = pd.DataFrame(
        {
            "path": [0.5],
            "l_exp_normalized": [0.4],
            "verif": [0.3],
        },
        index=["bad"],
    )
    with pytest.raises(ValueError, match="components sum"):
        plot_e_decomposition(bad)


def test_e_decomposition_empty_dataframe() -> None:
    with pytest.warns(UserWarning, match="empty"):
        ax = plot_e_decomposition(pd.DataFrame())
    assert ax is not None


def _cost_df() -> pd.DataFrame:
    return pd.DataFrame(
        [
            {"project": "vulpy", "n_files": 18, "cost_usd": 0.05, "latency_s": 232.4},
            {"project": "pygoat", "n_files": 32, "cost_usd": 0.09, "latency_s": 410.1},
            {"project": "dvpwa", "n_files": 24, "cost_usd": 0.07, "latency_s": 318.7},
            {"project": "pyloan", "n_files": 12, "cost_usd": 0.03, "latency_s": 154.2},
        ]
    )


def test_cost_latency_returns_tuple_axes() -> None:
    out = plot_cost_latency(_cost_df())
    assert isinstance(out, tuple)
    assert len(out) == 2


def test_cost_latency_twin_axis() -> None:
    ax_cost, ax_lat = plot_cost_latency(_cost_df())
    # twin_x sharex
    assert ax_lat.get_shared_x_axes().joined(ax_cost, ax_lat)


def test_cost_latency_missing_column() -> None:
    df = _cost_df().drop(columns=["latency_s"])
    with pytest.raises(KeyError, match="missing column"):
        plot_cost_latency(df)


def test_cost_latency_empty_dataframe() -> None:
    with pytest.warns(UserWarning, match="empty"):
        ax_cost, ax_lat = plot_cost_latency(pd.DataFrame())
    assert ax_cost is not None
    assert ax_lat is not None
