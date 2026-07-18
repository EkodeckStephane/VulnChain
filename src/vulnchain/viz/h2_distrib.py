"""Block 4 — guide §5.9-5.10: status σ distribution + propagation depth (H2)."""

from __future__ import annotations

import warnings
from collections.abc import Mapping, Sequence

import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from matplotlib.axes import Axes

from ._theme import STATUS_COLORS

_VALID_STATUSES: frozenset[str] = frozenset(STATUS_COLORS)

# Ordre canonique dans le barplot (haut → bas) : neutralized en haut (sûr),
# amplified et propagated au milieu (mauvais signal), not_applicable en bas.
_STATUS_ORDER: tuple[str, ...] = ("neutralized", "amplified", "propagated", "not_applicable")


def plot_status_distribution(
    status_counts: Mapping[str, int] | pd.Series,
    *,
    ax: Axes | None = None,
) -> Axes:
    """Barplot horizontal de la distribution des statuts σ (§5.9, H2).

    Représentation barh remplaçant le pie chart historique (S14.5) : le pie
    devenait illisible dès qu'un statut dominait à plus de 90 % — les
    petits secteurs ont leurs étiquettes qui se superposent au sommet du
    cercle. Le barh garde toujours les 4 statuts visuellement séparés et
    annote chaque barre avec ``compte (pourcentage %)``.

    Parameters
    ----------
    status_counts:
        Mapping ``status → count`` (statuts canoniques :
        ``neutralized`` / ``amplified`` / ``propagated`` / ``not_applicable``).
    ax:
        Pre-existing axes, optional.
    """
    if ax is None:
        _, ax = plt.subplots(figsize=(8, 4.5))

    counts = dict(status_counts)
    unknown = set(counts) - _VALID_STATUSES
    if unknown:
        raise ValueError(f"unknown status(es): {sorted(unknown)}")

    total = sum(counts.values())
    if total == 0:
        warnings.warn("plot_status_distribution: all counts are zero", stacklevel=2)
        ax.set_title("Distribution σ — aucun cas annoté")
        ax.set_axis_off()
        return ax

    # Ordre canonique, statuts absents traités comme 0.
    ordered_labels = list(_STATUS_ORDER)
    ordered_sizes = [counts.get(k, 0) for k in ordered_labels]
    ordered_colors = [STATUS_COLORS[k] for k in ordered_labels]

    bars = ax.barh(
        ordered_labels,
        ordered_sizes,
        color=ordered_colors,
        edgecolor="#1a1a1a",
        linewidth=0.6,
        height=0.65,
    )

    # Annoter chaque barre : "compte (xx.x %)" à droite de la barre.
    x_max = max(ordered_sizes) or 1
    for bar, size in zip(bars, ordered_sizes, strict=False):
        pct = 100.0 * size / total if total else 0.0
        ax.text(
            bar.get_width() + x_max * 0.02,
            bar.get_y() + bar.get_height() / 2,
            f"{size}  ({pct:.1f} %)",
            va="center", ha="left",
            fontsize=10,
            color="#1a1a1a",
        )

    ax.set_xlabel(f"Nombre de cas annotés (total = {total})")
    ax.set_title("Distribution des statuts $\\sigma$ (H2)")
    ax.set_xlim(0, x_max * 1.22)
    # Inverser l'axe y pour avoir l'ordre canonique du haut vers le bas.
    ax.invert_yaxis()
    ax.grid(axis="x", alpha=0.3)
    ax.grid(axis="y", visible=False)
    return ax


def plot_propagation_depth(
    depths: Sequence[int] | pd.Series | np.ndarray,
    *,
    ax: Axes | None = None,
    baseline: float | None = 2.8,
) -> Axes:
    """Histogram of propagation path depths $\\pi$ (§5.10).

    Parameters
    ----------
    depths:
        Iterable of integer path depths.
    ax:
        Pre-existing axes, optional.
    baseline:
        Reference vertical line. Default 2.8 = InterPVD baseline
        [Li et al., 2024]. Pass ``None`` to suppress the line.
    """
    if ax is None:
        _, ax = plt.subplots(figsize=(8, 5))

    arr = np.asarray(list(depths))
    if arr.size == 0:
        warnings.warn("plot_propagation_depth: empty depths array", stacklevel=2)
        ax.set_title("Profondeur des chemins — aucun chemin")
        return ax

    bins = max(1, min(20, int(arr.max() - arr.min()) + 1))
    ax.hist(arr, bins=bins, edgecolor="white", linewidth=0.6)
    if baseline is not None:
        ax.axvline(
            baseline,
            ls="--",
            color="red",
            label=f"InterPVD baseline ({baseline})",
        )
        ax.legend()
    ax.set_xlabel("Profondeur du chemin $\\pi$")
    ax.set_ylabel("Fréquence")
    ax.set_title("Profondeur des chemins de propagation")
    return ax


__all__ = ["plot_status_distribution", "plot_propagation_depth"]
