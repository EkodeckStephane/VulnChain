"""Matplotlib + seaborn theme shared by all viz modules.

Use a non-interactive Agg backend so tests pass headless. ``apply_theme`` is
idempotent: it only sets the rcParams it cares about, so calling it repeatedly
or alongside user-set params is safe.
"""

from __future__ import annotations

import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt
import seaborn as sns

_RC_PARAMS = {
    "figure.dpi": 100,
    "savefig.dpi": 300,
    "savefig.bbox": "tight",
    "savefig.pad_inches": 0.1,
    "axes.titlesize": 13,
    "axes.labelsize": 11,
    "xtick.labelsize": 10,
    "ytick.labelsize": 10,
    "legend.fontsize": 10,
    "legend.frameon": True,
    "axes.grid": True,
    "grid.alpha": 0.3,
    "axes.spines.top": False,
    "axes.spines.right": False,
    "font.family": "sans-serif",
}

PALETTE = "colorblind"

METHOD_ORDER: tuple[str, ...] = ("SAST", "C2", "C3", "VulnChain")

STATUS_COLORS = {
    "neutralized": "#2ca02c",
    "amplified": "#d62728",
    "propagated": "#ff7f0e",
    "not_applicable": "#7f7f7f",
}


def apply_theme() -> None:
    """Configure matplotlib + seaborn for scientific publication-quality plots.

    Idempotent. Sets only the rcParams listed in ``_RC_PARAMS`` and applies the
    seaborn ``colorblind`` palette as the default cycle.
    """
    sns.set_theme(style="whitegrid", palette=PALETTE)
    plt.rcParams.update(_RC_PARAMS)
