"""Block 1 — guide §5.2-5.3: CWE distribution + project structural stats."""

from __future__ import annotations

import warnings

import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns
from matplotlib.axes import Axes


def plot_cwe_distribution(
    detections_df: pd.DataFrame,
    *,
    top_n: int = 15,
    ax: Axes | None = None,
) -> Axes:
    """Horizontal bar chart of the most frequent CWEs (§5.2).

    Parameters
    ----------
    detections_df:
        Must contain a ``cwe_id`` column.
    top_n:
        Cap the number of bars; default 15.
    ax:
        If ``None``, a new figure + axes is created.
    """
    if ax is None:
        _, ax = plt.subplots(figsize=(8, max(3, top_n * 0.35)))

    if "cwe_id" not in detections_df.columns:
        raise KeyError("detections_df must contain a 'cwe_id' column")

    if detections_df.empty:
        warnings.warn("plot_cwe_distribution: empty DataFrame", stacklevel=2)
        ax.set_title("Distribution CWE — corpus vide")
        return ax

    counts = (
        detections_df["cwe_id"]
        .value_counts()
        .head(top_n)
        .sort_values(ascending=True)
    )
    counts.plot.barh(ax=ax, color=sns.color_palette("colorblind", n_colors=1)[0])
    ax.set_xlabel("Nombre d'occurrences")
    ax.set_ylabel("CWE")
    ax.set_title(f"Distribution des CWE (top {min(top_n, len(counts))})")
    return ax


def plot_project_stats(
    stats_df: pd.DataFrame,
    *,
    metric: str = "n_files",
    ax: Axes | None = None,
) -> Axes:
    """Boxplot/violinplot of structural metrics per project (§5.3).

    Parameters
    ----------
    stats_df:
        Must contain ``project`` and ``metric`` columns.
    metric:
        Column to plot on the Y axis; default ``n_files``.
    ax:
        Pre-existing axes, optional.
    """
    if ax is None:
        _, ax = plt.subplots(figsize=(9, 5))

    if stats_df.empty:
        warnings.warn("plot_project_stats: empty DataFrame", stacklevel=2)
        ax.set_title("Statistiques structurelles — aucun projet")
        return ax

    if metric not in stats_df.columns:
        raise KeyError(f"stats_df missing column: {metric!r}")
    if "project" not in stats_df.columns:
        raise KeyError("stats_df must contain a 'project' column")

    sns.barplot(
        data=stats_df,
        x="project",
        y=metric,
        ax=ax,
        palette="colorblind",
        hue="project",
        legend=False,
    )
    ax.set_xlabel("Projet")
    ax.set_ylabel(metric)
    ax.set_title(f"Statistiques structurelles — {metric} par projet")
    ax.tick_params(axis="x", rotation=30)
    return ax


__all__ = ["plot_cwe_distribution", "plot_project_stats"]
