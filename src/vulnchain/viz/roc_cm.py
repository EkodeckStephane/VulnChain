"""Block 3 — guide §5.7-5.8: ROC curves + confusion matrices per method."""

from __future__ import annotations

import warnings
from collections.abc import Mapping, Sequence

import matplotlib.pyplot as plt
import numpy as np
import seaborn as sns
from matplotlib.axes import Axes
from sklearn.metrics import auc, confusion_matrix, roc_curve


def plot_roc_curves(
    scores: Mapping[str, Sequence[float]],
    y_true: Sequence[int],
    *,
    ax: Axes | None = None,
) -> Axes:
    """Superimposed ROC curves with AUC in legend (§5.7).

    Parameters
    ----------
    scores:
        Mapping ``method -> y_score`` (float array, same length as ``y_true``).
    y_true:
        Binary ground-truth labels (0/1).
    ax:
        Pre-existing axes, optional.
    """
    if ax is None:
        _, ax = plt.subplots(figsize=(7, 6))

    y_arr = np.asarray(y_true)
    mono_class = len(np.unique(y_arr)) < 2

    for method, y_score in scores.items():
        score_arr = np.asarray(y_score)
        if mono_class or len(score_arr) == 0:
            warnings.warn(
                f"plot_roc_curves: degenerate input for {method!r}", stacklevel=2
            )
            ax.plot([0, 1], [0, 1], label=f"{method} (AUC=nan)")
            continue
        fpr, tpr, _ = roc_curve(y_arr, score_arr)
        a = auc(fpr, tpr)
        ax.plot(fpr, tpr, label=f"{method} (AUC={a:.2f})")

    ax.plot([0, 1], [0, 1], ls="--", color="grey", alpha=0.6, label="référence aléatoire")
    ax.set_xlim(-0.02, 1.02)
    ax.set_ylim(-0.02, 1.02)
    ax.set_xlabel("Taux de faux positifs (FPR)")
    ax.set_ylabel("Taux de vrais positifs (TPR)")
    ax.set_title("Courbes ROC par méthode")
    ax.legend(loc="lower right")
    return ax


def plot_confusion_matrices(
    y_true: Sequence[int],
    y_preds: Mapping[str, Sequence[int]],
    *,
    axes: Sequence[Axes] | None = None,
) -> list[Axes]:
    """Plot one 2×2 confusion matrix per method (§5.8).

    Parameters
    ----------
    y_true:
        Binary ground-truth labels.
    y_preds:
        Mapping ``method -> y_pred`` (binary predictions).
    axes:
        Optional iterable of axes, one per method.

    Returns
    -------
    list[Axes]
        The axes used, in the order of ``y_preds``.
    """
    methods = list(y_preds.keys())
    if axes is None:
        n = max(1, len(methods))
        _, ax_array = plt.subplots(1, n, figsize=(4 * n, 4), squeeze=False)
        axes_used = list(ax_array[0])
    else:
        axes_used = list(axes)
        if len(axes_used) != len(methods):
            raise ValueError(
                f"axes length {len(axes_used)} != number of methods {len(methods)}"
            )

    if len(y_true) == 0:
        for ax, method in zip(axes_used, methods, strict=False):
            ax.set_title(f"{method}\n(données vides)")
        warnings.warn("plot_confusion_matrices: empty y_true", stacklevel=2)
        return axes_used

    y_arr = np.asarray(y_true)
    for ax, method in zip(axes_used, methods, strict=False):
        cm = confusion_matrix(y_arr, np.asarray(y_preds[method]), labels=[0, 1])
        sns.heatmap(
            cm,
            annot=True,
            fmt="d",
            cmap="Blues",
            cbar=False,
            ax=ax,
            xticklabels=["Négatif", "Positif"],
            yticklabels=["Négatif", "Positif"],
        )
        ax.set_xlabel("Prédit")
        ax.set_ylabel("Réel")
        ax.set_title(method)
    return axes_used


__all__ = ["plot_roc_curves", "plot_confusion_matrices"]
