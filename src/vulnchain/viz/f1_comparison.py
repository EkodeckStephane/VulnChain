"""Block 2 — guide §5.5-5.6: F1 grouped bar (H1 main figure) + ΔF1 heatmap."""

from __future__ import annotations

import warnings

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns
from matplotlib.axes import Axes


def plot_f1_grouped_bar(
    f1_df: pd.DataFrame,
    ci_df: pd.DataFrame | None = None,
    *,
    ax: Axes | None = None,
) -> Axes:
    """Grouped bar chart of F1 per (dataset, method) with bootstrap CI 95 % bars.

    Parameters
    ----------
    f1_df:
        Index = dataset, columns = method, values = F1.
    ci_df:
        Same shape as ``f1_df``; values = half-width of the 95 % CI
        (typically ``(f1_hi - f1_lo) / 2``). Pass ``None`` or a zero
        frame to suppress error bars.
    ax:
        Pre-existing axes, optional.
    """
    if ax is None:
        _, ax = plt.subplots(figsize=(10, 5))

    if f1_df.empty:
        warnings.warn("plot_f1_grouped_bar: empty F1 DataFrame", stacklevel=2)
        ax.set_title("F1 par méthode — données vides")
        return ax

    yerr = None
    if ci_df is not None and not ci_df.empty:
        yerr = ci_df.reindex_like(f1_df).fillna(0).T.values

    f1_df.plot.bar(ax=ax, yerr=yerr, capsize=4, rot=0)
    ax.set_ylabel("F1-score")
    ax.set_xlabel("Dataset")
    ax.set_title("Comparaison F1 par méthode (H1)")
    ax.set_ylim(0, 1.05)
    ax.legend(title="Méthode", loc="best")
    return ax


def plot_delta_f1_heatmap(
    delta_df: pd.DataFrame,
    *,
    ax: Axes | None = None,
    cmap: str = "RdYlGn",
) -> Axes:
    """Heatmap of ΔF1 per (CWE, method) vs C₂ (§5.6).

    Parameters
    ----------
    delta_df:
        Index = CWE id, columns = method, values = ΔF1 (signed).
    ax:
        Pre-existing axes, optional.
    cmap:
        Diverging colormap; default ``RdYlGn``.
    """
    if ax is None:
        _, ax = plt.subplots(figsize=(8, max(3, len(delta_df) * 0.5)))

    if delta_df.empty:
        warnings.warn("plot_delta_f1_heatmap: empty ΔF1 DataFrame", stacklevel=2)
        ax.set_title("Gains $\\Delta F_1$ par CWE — données vides")
        return ax

    vmax = float(np.nanmax(np.abs(delta_df.values)))
    sns.heatmap(
        delta_df,
        annot=True,
        fmt=".2f",
        cmap=cmap,
        center=0.0,
        vmin=-vmax,
        vmax=vmax,
        ax=ax,
        cbar_kws={"label": "$\\Delta F_1$"},
    )
    ax.set_title("Gains $\\Delta F_1$ par CWE (vs $C_2$)")
    ax.set_xlabel("Méthode")
    ax.set_ylabel("CWE")
    return ax


__all__ = ["plot_f1_grouped_bar", "plot_delta_f1_heatmap"]
