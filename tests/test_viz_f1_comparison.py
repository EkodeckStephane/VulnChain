"""Tests for Story S12.3 — viz.f1_comparison (figures §5.5-5.6)."""

from __future__ import annotations

import matplotlib.pyplot as plt
import pandas as pd
import pytest

from vulnchain.viz import (
    apply_theme,
    plot_delta_f1_heatmap,
    plot_f1_grouped_bar,
)


@pytest.fixture(autouse=True)
def _theme():
    apply_theme()
    yield
    plt.close("all")


def _f1_df() -> pd.DataFrame:
    return pd.DataFrame(
        {
            "SAST": [0.45, 0.40, 0.50],
            "C2": [0.55, 0.52, 0.58],
            "C3": [0.62, 0.60, 0.65],
            "VulnChain": [0.78, 0.75, 0.81],
        },
        index=pd.Index(["vulpy", "pygoat", "dvpwa"], name="dataset"),
    )


def _ci_df() -> pd.DataFrame:
    return pd.DataFrame(
        {
            "SAST": [0.07, 0.06, 0.05],
            "C2": [0.08, 0.07, 0.06],
            "C3": [0.07, 0.06, 0.05],
            "VulnChain": [0.06, 0.05, 0.04],
        },
        index=pd.Index(["vulpy", "pygoat", "dvpwa"], name="dataset"),
    )


def test_f1_grouped_bar_returns_axes() -> None:
    ax = plot_f1_grouped_bar(_f1_df(), _ci_df())
    assert ax is not None
    assert len(ax.patches) >= 4


def test_f1_grouped_bar_n_patches_matches_methods() -> None:
    ax = plot_f1_grouped_bar(_f1_df(), _ci_df())
    assert len(ax.patches) == 12  # 3 datasets × 4 methods


def test_f1_grouped_bar_with_zero_ci() -> None:
    zero_ci = _ci_df().copy()
    zero_ci.iloc[:, :] = 0.0
    ax = plot_f1_grouped_bar(_f1_df(), zero_ci)
    assert ax is not None


def test_f1_grouped_bar_no_ci() -> None:
    ax = plot_f1_grouped_bar(_f1_df(), None)
    assert ax is not None
    assert len(ax.patches) == 12


def test_f1_grouped_bar_empty_dataframe() -> None:
    with pytest.warns(UserWarning, match="empty"):
        ax = plot_f1_grouped_bar(pd.DataFrame())
    assert ax is not None


def _delta_df() -> pd.DataFrame:
    return pd.DataFrame(
        {
            "SAST": [-0.10, -0.18, -0.05, -0.02, -0.25],
            "C3": [0.05, 0.02, 0.10, 0.08, -0.05],
            "VulnChain": [0.32, 0.28, 0.21, 0.18, 0.15],
        },
        index=pd.Index(
            ["CWE-89", "CWE-78", "CWE-22", "CWE-79", "CWE-918"], name="cwe"
        ),
    )


def test_delta_f1_heatmap_returns_axes() -> None:
    ax = plot_delta_f1_heatmap(_delta_df())
    assert ax is not None


def test_delta_f1_heatmap_cell_count() -> None:
    df = _delta_df()
    ax = plot_delta_f1_heatmap(df)
    # 5 CWEs × 3 methods = 15 cell text annotations
    annot_texts = [t for t in ax.texts if t.get_text() not in {""}]
    assert len(annot_texts) == 15


def test_delta_f1_heatmap_centered_on_zero() -> None:
    ax = plot_delta_f1_heatmap(_delta_df())
    quad = ax.collections[0]
    vmin, vmax = quad.get_clim()
    assert vmin == pytest.approx(-vmax)


def test_delta_f1_heatmap_empty_dataframe() -> None:
    with pytest.warns(UserWarning, match="empty"):
        ax = plot_delta_f1_heatmap(pd.DataFrame())
    assert ax is not None
