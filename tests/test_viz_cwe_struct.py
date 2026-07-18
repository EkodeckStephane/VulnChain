"""Tests for Story S12.2 — viz.cwe_struct (figures §5.2-5.3)."""

from __future__ import annotations

import matplotlib.pyplot as plt
import pandas as pd
import pytest

from vulnchain.viz import (
    apply_theme,
    plot_cwe_distribution,
    plot_project_stats,
)


@pytest.fixture(autouse=True)
def _theme():
    apply_theme()
    yield
    plt.close("all")


def _detections(cwes: list[str]) -> pd.DataFrame:
    return pd.DataFrame({"cwe_id": cwes})


def test_cwe_distribution_returns_axes() -> None:
    df = _detections(["CWE-89", "CWE-79", "CWE-89"])
    ax = plot_cwe_distribution(df)
    assert ax is not None
    assert len(ax.patches) >= 1


def test_cwe_distribution_top_n_caps_bars() -> None:
    cwes = [f"CWE-{i}" for i in range(30)] * 2
    ax = plot_cwe_distribution(_detections(cwes), top_n=15)
    assert len(ax.patches) == 15


def test_cwe_distribution_top_n_lt_unique() -> None:
    cwes = ["CWE-89", "CWE-79", "CWE-78", "CWE-22"]
    ax = plot_cwe_distribution(_detections(cwes), top_n=15)
    assert len(ax.patches) == 4


def test_cwe_distribution_empty_dataframe() -> None:
    with pytest.warns(UserWarning, match="empty"):
        ax = plot_cwe_distribution(_detections([]))
    assert ax is not None


def test_cwe_distribution_missing_column() -> None:
    df = pd.DataFrame({"foo": ["bar"]})
    with pytest.raises(KeyError, match="cwe_id"):
        plot_cwe_distribution(df)


def test_cwe_distribution_uses_provided_axes() -> None:
    fig, ax_in = plt.subplots()
    ax_out = plot_cwe_distribution(_detections(["CWE-89"]), ax=ax_in)
    assert ax_out is ax_in


def _stats() -> pd.DataFrame:
    return pd.DataFrame(
        [
            {"project": "vulpy", "n_files": 18, "n_edges": 24},
            {"project": "pygoat", "n_files": 32, "n_edges": 47},
            {"project": "dvpwa", "n_files": 24, "n_edges": 31},
        ]
    )


def test_project_stats_returns_axes() -> None:
    ax = plot_project_stats(_stats())
    assert ax is not None
    assert len(ax.patches) >= 3


def test_project_stats_custom_metric() -> None:
    ax = plot_project_stats(_stats(), metric="n_edges")
    assert ax.get_ylabel() == "n_edges"


def test_project_stats_unknown_metric_raises() -> None:
    with pytest.raises(KeyError, match="missing column"):
        plot_project_stats(_stats(), metric="not_a_column")


def test_project_stats_empty_dataframe() -> None:
    with pytest.warns(UserWarning, match="empty"):
        ax = plot_project_stats(pd.DataFrame())
    assert ax is not None
