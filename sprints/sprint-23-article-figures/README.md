# Sprint 23 — Figures de l'article (8 figures essentielles)

- Date de début : 2026-05-30
- Date de fin cible : 2026-06-02
- Objectif : produire les 8 figures qui structureront l'article (mémoire +
  version courte workshop). Sortie cible :
  `experimentations/v13/article_figures/` (PNG 300 DPI + SVG pour LaTeX).

## Motivation

Les figures actuelles sont **générées par projet** par le runner (cf.
`experiment/runner.py::_fig_vulnchain_set`) — utile pour le debug, mais
inadapté à l'article qui a besoin de figures **agrégées cross-projets**
et de visuels conceptuels.

## Liste des 8 figures

| # | Figure | Section article | Type | Source |
|---|---|---|---|---|
| F1 | Distribution taille de chaîne dans le GT | Motivation | Histogramme | nouveau |
| F2 | Architecture pipeline VulnChain | Approche | Diagramme NetworkX | nouveau |
| F3 | Chaîne canonique par projet (4 figures) | Approche | Code-graph annoté | adapt. `ground_truth_graph` |
| F4 | Comparaison F1 cross-projet (HEADLINE) | Résultats | Bar group + hold-out highlight | nouveau |
| F5 | ΔF1 (VC−C2) et (VC−C3) par projet | Résultats | Bar horizontal | adapt. `delta_f1_heatmap` |
| F6 | Distribution Σ agrégée | Résultats | Stacked bar | nouveau |
| F7 | Désaccords VC vs C2 (matrice agrégée) | Discussion | Heatmap 2×2 | nouveau |
| F8 | Coût LLM vs F1 | Discussion | Scatter | nouveau |

## Epics & stories

### Epic 1 — Module viz + script
- [`S23.1` — Module `viz/article_figures.py` + script de génération](stories/S23.1-article-figures.md) — `À faire`

## Bilan
<À remplir en fin de sprint>
