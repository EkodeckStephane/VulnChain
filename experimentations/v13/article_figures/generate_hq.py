"""Régénération haute qualité (niveau revue) des figures bitmap de l'article.

Réutilise le module ``vulnchain.viz`` en LECTURE SEULE (aucune modification du
``src``) puis post-traite chaque axe pour agrandir polices/annotations, et
exporte en 300 DPI avec marges rognées directement dans le dossier de l'article
Springer (``doc/article/sn-article/figures``).

Cible : fig_01 (taille de chaîne), fig_04 (F1 cross-projet), fig_06 (statuts Σ).
Usage : python3 experimentations/v13/article_figures/generate_hq.py
"""
from __future__ import annotations

import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "src"))

from vulnchain.viz import (  # noqa: E402
    apply_theme,
    load_run_artifacts,
    plot_chain_size_distribution,
    plot_f1_cross_project,
    plot_status_distribution_aggregated,
)

PROJECTS = ["webapp_alpha", "webapp_epsilon", "webapp_zeta", "webapp_eta"]
HOLDOUT = ["webapp_eta"]
RUN_ROOT = REPO / "experimentations" / "v13" / "deepseek-chat"
OUT = REPO / "doc" / "article" / "sn-article" / "figures"


def boost(ax, *, title=17, label=15, tick=13, legend=13, ann_min=12, ann_scale=1.5):
    """Agrandit toutes les polices d'un axe pour un rendu lisible à l'impression."""
    if ax.get_title():
        ax.title.set_fontsize(title)
        ax.title.set_fontweight("bold")
    ax.xaxis.label.set_fontsize(label)
    ax.yaxis.label.set_fontsize(label)
    ax.tick_params(axis="both", labelsize=tick)
    for t in ax.texts:                       # annotations dans le tracé (valeurs)
        t.set_fontsize(max(ann_min, t.get_fontsize() * ann_scale))
    leg = ax.get_legend()
    if leg is not None:
        for txt in leg.get_texts():
            txt.set_fontsize(legend)
        if leg.get_title() is not None:
            leg.get_title().set_fontsize(legend)


def save(fig, name):
    fig.savefig(OUT / f"{name}.png", dpi=300, bbox_inches="tight", pad_inches=0.08)
    plt.close(fig)
    print(f"[hq] {name}.png (300 dpi) -> {OUT}")


def main() -> int:
    apply_theme()
    # rcParams APRÈS apply_theme : nos réglages priment pour ce qui n'est pas figé.
    plt.rcParams.update({
        "font.size": 14, "axes.labelsize": 15, "axes.titlesize": 17,
        "xtick.labelsize": 13, "ytick.labelsize": 13, "legend.fontsize": 13,
        "savefig.dpi": 300,
    })

    artifacts = {p: load_run_artifacts(RUN_ROOT, p) for p in PROJECTS}
    metrics = {p: art.h1_metrics for p, art in artifacts.items()}
    finals = {p: art.final_report for p, art in artifacts.items()}
    gts = [art.gt for art in artifacts.values()]

    fig, ax = plt.subplots(figsize=(9, 5.2))
    plot_chain_size_distribution(gts, ax=ax)
    boost(ax)
    save(fig, "fig_01_chain_size_distribution")

    fig, ax = plt.subplots(figsize=(11, 6))
    plot_f1_cross_project(metrics, holdout_projects=HOLDOUT, ax=ax)
    boost(ax)
    save(fig, "fig_04_f1_cross_project_headline")

    fig, ax = plt.subplots(figsize=(10.5, 6))
    plot_status_distribution_aggregated(finals, ax=ax)
    boost(ax)
    save(fig, "fig_06_status_distribution_aggregated")

    print("[hq] DONE")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
