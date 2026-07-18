"""Block 5 — guide §5.13-5.15: E score box plot + decomposition + cost/latency (H3)."""

from __future__ import annotations

import warnings

import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns
from matplotlib.axes import Axes

_H3_THRESHOLD = 0.80


def plot_e_score_box(
    e_df: pd.DataFrame,
    *,
    ax: Axes | None = None,
) -> Axes:
    """Box plot of E scores per method (§5.13, main H3 figure).

    Parameters
    ----------
    e_df:
        Long-format DataFrame with columns ``method`` (categorical) and
        ``E`` (float in [0, 1]).
    ax:
        Pre-existing axes, optional.
    """
    if ax is None:
        _, ax = plt.subplots(figsize=(7, 6))

    if e_df.empty:
        warnings.warn("plot_e_score_box: empty DataFrame", stacklevel=2)
        ax.set_title("Score $E$ — données vides")
        return ax

    for col in ("method", "E"):
        if col not in e_df.columns:
            raise KeyError(f"e_df missing column: {col!r}")

    sns.boxplot(
        data=e_df,
        x="method",
        y="E",
        ax=ax,
        palette="colorblind",
        hue="method",
        legend=False,
        showfliers=False,
    )
    sns.stripplot(
        data=e_df,
        x="method",
        y="E",
        ax=ax,
        color="black",
        size=3,
        alpha=0.5,
        jitter=0.2,
    )
    ax.axhline(
        _H3_THRESHOLD,
        ls="--",
        color="green",
        label=f"seuil H3 ({_H3_THRESHOLD})",
    )
    ax.set_ylim(-0.02, 1.05)
    ax.set_ylabel("Score d'exploitabilité $E$")
    ax.set_xlabel("Méthode")
    ax.set_title("Score d'exploitabilité $E$ par méthode (H3)")
    ax.legend(loc="lower right")
    return ax


def plot_e_decomposition(
    decomp_df: pd.DataFrame,
    *,
    ax: Axes | None = None,
) -> Axes:
    """Stacked bar chart of E components (§5.14).

    Parameters
    ----------
    decomp_df:
        Index = method, columns = ``path``, ``l_exp_normalized``, ``verif``,
        each in [0, 1]. Sum across columns must be ≤ 1.0.
    ax:
        Pre-existing axes, optional.
    """
    if ax is None:
        _, ax = plt.subplots(figsize=(7, 5))

    if decomp_df.empty:
        warnings.warn("plot_e_decomposition: empty DataFrame", stacklevel=2)
        ax.set_title("Décomposition de $E$ — données vides")
        return ax

    required = ("path", "l_exp_normalized", "verif")
    for col in required:
        if col not in decomp_df.columns:
            raise KeyError(f"decomp_df missing column: {col!r}")

    sums = decomp_df[list(required)].sum(axis=1)
    if (sums > 1.0 + 1e-9).any():
        bad = sums[sums > 1.0 + 1e-9].index.tolist()
        raise ValueError(
            f"decomp_df: components sum > 1.0 for method(s) {bad}"
        )

    decomp_df[list(required)].plot.bar(stacked=True, ax=ax, rot=0)
    ax.set_ylim(0, 1.05)
    ax.set_ylabel("Composantes normalisées de $E$")
    ax.set_xlabel("Méthode")
    ax.set_title("Décomposition du score $E$")
    ax.legend(title="Composante", loc="upper right")
    return ax


def plot_cost_latency(
    cost_df: pd.DataFrame,
    *,
    ax: Axes | None = None,
) -> tuple[Axes, Axes]:
    """Double-axis cost (USD) + latency (s) vs project size (§5.15).

    Parameters
    ----------
    cost_df:
        Columns ``n_files``, ``cost_usd``, ``latency_s``.
    ax:
        Pre-existing axes for the cost trace; latency goes on a twinx.

    Returns
    -------
    tuple[Axes, Axes]
        ``(ax_cost, ax_latency)``.
    """
    if ax is None:
        _, ax = plt.subplots(figsize=(8, 5))

    if cost_df.empty:
        warnings.warn("plot_cost_latency: empty DataFrame", stacklevel=2)
        ax.set_title("Coût et latence — données vides")
        ax2 = ax.twinx()
        return ax, ax2

    for col in ("n_files", "cost_usd", "latency_s"):
        if col not in cost_df.columns:
            raise KeyError(f"cost_df missing column: {col!r}")

    sorted_df = cost_df.sort_values("n_files")
    ax.plot(
        sorted_df["n_files"],
        sorted_df["cost_usd"],
        marker="o",
        color="tab:blue",
        label="Coût (USD)",
    )
    ax.set_xlabel("Taille du projet ($n$ fichiers)")
    ax.set_ylabel("Coût (USD)", color="tab:blue")
    ax.tick_params(axis="y", labelcolor="tab:blue")

    ax2 = ax.twinx()
    ax2.plot(
        sorted_df["n_files"],
        sorted_df["latency_s"],
        marker="s",
        color="tab:orange",
        label="Latence (s)",
    )
    ax2.set_ylabel("Latence (s)", color="tab:orange")
    ax2.tick_params(axis="y", labelcolor="tab:orange")
    ax2.grid(False)

    ax.set_title("Coût et latence vs taille de projet (H3)")
    return ax, ax2


__all__ = ["plot_e_score_box", "plot_e_decomposition", "plot_cost_latency"]
