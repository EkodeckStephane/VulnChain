"""Génération des 8 figures pour l'article (Story S23.1).

Lit les artefacts v13 (4 projets : alpha, epsilon, zeta, eta) et produit
les figures agrégées sous PNG (300 DPI) + SVG dans le dossier courant.

Usage :
    .venv/bin/python experimentations/v13/article_figures/generate.py

Sortie : 8 figures conceptuelles + 4 chaînes canoniques = 12 paires
PNG/SVG dans ``experimentations/v13/article_figures/``.
"""

from __future__ import annotations

import sys
from pathlib import Path

import matplotlib.pyplot as plt

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "src"))

from vulnchain.viz import (  # noqa: E402
    apply_theme,
    load_run_artifacts,
    plot_canonical_chain,
    plot_chain_size_distribution,
    plot_cost_vs_quality,
    plot_delta_f1_summary,
    plot_disagreement_matrix,
    plot_f1_cross_project,
    plot_status_distribution_aggregated,
    save_figure,
)

# F2 (pipeline architecture) est gérée séparément via Mermaid (cf.
# fig_02_pipeline_architecture.mmd). La fonction
# ``plot_pipeline_architecture`` reste disponible dans
# ``vulnchain.viz.article_figures`` pour les usages notebook.

PROJECTS = ["webapp_alpha", "webapp_epsilon", "webapp_zeta", "webapp_eta"]
HOLDOUT = ["webapp_eta"]
RUN_ROOT = REPO / "experimentations" / "v13" / "deepseek-chat"
OUT = REPO / "experimentations" / "v13" / "article_figures"
FORMATS = ("png", "svg")


def main() -> int:
    apply_theme()
    OUT.mkdir(parents=True, exist_ok=True)

    print(f"[gen] loading artifacts for {len(PROJECTS)} projects from {RUN_ROOT}",
          flush=True)
    artifacts = {p: load_run_artifacts(RUN_ROOT, p) for p in PROJECTS}
    metrics = {p: art.h1_metrics for p, art in artifacts.items()}
    finals = {p: art.final_report for p, art in artifacts.items()}
    gts = [art.gt for art in artifacts.values()]
    graphs = {p: art.graph for p, art in artifacts.items()}

    # F1 — Distribution taille de chaîne
    print("[gen] F1 — chain size distribution", flush=True)
    fig, ax = plt.subplots(figsize=(8, 5))
    plot_chain_size_distribution(gts, ax=ax)
    save_figure(fig, "fig_01_chain_size_distribution", out_dir=OUT, formats=FORMATS)
    plt.close(fig)

    # F2 — Architecture pipeline (Mermaid, pas matplotlib)
    # La version Mermaid est la source de vérité (voir
    # fig_02_pipeline_architecture.mmd). Pour régénérer le PNG/SVG :
    #   cd experimentations/v13/article_figures
    #   npx -y --package=@mermaid-js/mermaid-cli mmdc \
    #       -i fig_02_pipeline_architecture.mmd \
    #       -o fig_02_pipeline_architecture.png \
    #       -b transparent -w 1600 -H 800 -s 2
    # Et de même avec -o fig_02_pipeline_architecture.svg.
    # La fonction Python ``plot_pipeline_architecture`` reste disponible
    # dans ``viz/article_figures.py`` pour les usages notebook.
    print("[gen] F2 — pipeline architecture (Mermaid, skipped here)", flush=True)

    # F3 — Chaîne canonique par projet (×4)
    for p in PROJECTS:
        print(f"[gen] F3 — canonical chain for {p}", flush=True)
        fig, ax = plt.subplots(figsize=(12, 8))
        plot_canonical_chain(graphs[p], artifacts[p].gt, ax=ax)
        suffix = p.replace("webapp_", "")
        save_figure(fig, f"fig_03_canonical_chain_{suffix}",
                    out_dir=OUT, formats=FORMATS)
        plt.close(fig)

    # F4 — Comparaison F1 cross-projet (HEADLINE)
    print("[gen] F4 — F1 cross-project headline", flush=True)
    fig, ax = plt.subplots(figsize=(11, 5.5))
    plot_f1_cross_project(metrics, holdout_projects=HOLDOUT, ax=ax)
    save_figure(fig, "fig_04_f1_cross_project_headline",
                out_dir=OUT, formats=FORMATS)
    plt.close(fig)

    # F5 — ΔF1 (VC−C2) et (VC−C3) par projet
    print("[gen] F5 — delta F1 summary", flush=True)
    fig, ax = plt.subplots(figsize=(9, 5))
    plot_delta_f1_summary(metrics, ax=ax)
    save_figure(fig, "fig_05_delta_f1_summary", out_dir=OUT, formats=FORMATS)
    plt.close(fig)

    # F6 — Distribution Σ agrégée
    print("[gen] F6 — Sigma status distribution (aggregated)", flush=True)
    fig, ax = plt.subplots(figsize=(10, 5.5))
    plot_status_distribution_aggregated(finals, ax=ax)
    save_figure(fig, "fig_06_status_distribution_aggregated",
                out_dir=OUT, formats=FORMATS)
    plt.close(fig)

    # F7 — Désaccords VC vs C2
    print("[gen] F7 — disagreement matrix VC vs C2", flush=True)
    fig, ax = plt.subplots(figsize=(6.5, 5.5))
    plot_disagreement_matrix(metrics, ax=ax)
    save_figure(fig, "fig_07_disagreement_matrix",
                out_dir=OUT, formats=FORMATS)
    plt.close(fig)

    # F8 — Coût vs F1
    print("[gen] F8 — cost vs quality scatter", flush=True)
    fig, ax = plt.subplots(figsize=(9, 6))
    plot_cost_vs_quality(artifacts, ax=ax)
    save_figure(fig, "fig_08_cost_vs_quality", out_dir=OUT, formats=FORMATS)
    plt.close(fig)

    n_files = len(list(OUT.glob("*.png")))
    print(f"[gen] DONE — {n_files} PNG + {n_files} SVG dans {OUT}", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
