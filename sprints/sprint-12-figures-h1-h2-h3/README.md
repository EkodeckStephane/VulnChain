# Sprint 12 — Figures §5 (H0/H1/H2/H3)

- Date de début : 2026-05-08
- Date de fin cible : 2026-05-22
- Objectif : produire le **module `vulnchain.viz`** couvrant les 5 blocs de figures du guide §5 (lignes 909-1006), consommant les sorties `metrics_summary.json` produites par les sprints 10-11. Chaque fonction de plotting est pure (signature `(data, *, ax=None) -> Axes`), testée avec des fixtures mockées, et exportable en PNG 300 DPI + SVG pour le mémoire LaTeX.

## Contexte

Sprint 10 a livré H1 ($\Delta F_1 \geq 0{,}15$ + McNemar + bootstrap CI 95 %) et Sprint 11 a livré H2 (Wilson + Cohen κ) et H3 (Wilcoxon $E$). Toutes les métriques sont sérialisées dans `metrics_summary.json` par la cellule N6 du notebook.

Les **stubs N7** actuels (`_build.py:1319-1387`) sont du pseudo-code inline référençant des DataFrames implicites (`df_f1`, `delta_f1_by_cwe`, `status_counts`, `propagation_depths`, `E_data`, `E_components`, `cost_latency`). Sprint 12 les remplace par :

1. Un **module Python testable** (`src/vulnchain/viz/`) avec une fonction publique par figure.
2. Des **schémas pandas** documentés (colonnes attendues, types) pour les DataFrames d'entrée.
3. Des **cellules N7 live démo** consommant des fixtures mockées (cohérent avec N6 H1/H2/H3 démo de S11.6).
4. Des **tests structurels** vérifiant que les fonctions retournent une `matplotlib.axes.Axes` valide et savent traiter les cas dégénérés (DataFrame vide, méthode manquante).

Le rendu visuel n'est pas testé pixel-par-pixel ; on teste la structure des Axes (titre, labels, nombre de patches/lines).

## Epics

### Epic 40 — Foundation viz
- Objectif : socle commun pour les 5 blocs (theme, save helper, chargement `metrics_summary.json`, fixture builder).
- Stories :
  - [`S12.1` — Module `viz` foundation](stories/S12.1-viz-foundation.md) — `Terminé`

### Epic 41 — Bloc 1 : §5.2-5.3 Distribution CWE + stats structurelles
- Objectif : bar chart H des top-15 CWE + violinplot des stats structurelles par projet.
- Stories :
  - [`S12.2` — `viz.cwe_struct`](stories/S12.2-cwe-struct.md) — `Terminé`

### Epic 42 — Bloc 2 : §5.5-5.6 F1 H1 + heatmap ΔF1 (figure principale)
- Objectif : grouped bar chart F1 par méthode avec barres d'erreur IC bootstrap, heatmap ΔF1 par CWE vs $C_2$.
- Stories :
  - [`S12.3` — `viz.f1_comparison`](stories/S12.3-f1-comparison.md) — `Terminé`

### Epic 43 — Bloc 3 : §5.7-5.8 ROC + matrices de confusion
- Objectif : ROC superposées (4 méthodes, AUC en légende) + matrices 2×2 par méthode.
- Stories :
  - [`S12.4` — `viz.roc_cm`](stories/S12.4-roc-cm.md) — `Terminé`

### Epic 44 — Bloc 4 : §5.9-5.10 Distribution σ + profondeur chemins (H2)
- Objectif : pie+bar des statuts σ, histogramme des profondeurs avec ligne de référence InterPVD (2,8).
- Stories :
  - [`S12.5` — `viz.h2_distrib`](stories/S12.5-h2-distrib.md) — `Terminé`

### Epic 45 — Bloc 5 : §5.13-5.15 Score $E$ + décomposition + coût/latence (H3)
- Objectif : box plot $E$ par méthode, stacked bar décomposition (path + l_exp + verif), double-axis coût/latence vs taille projet.
- Stories :
  - [`S12.6` — `viz.h3_decomp`](stories/S12.6-h3-decomp.md) — `Terminé`

### Epic 46 — Cellules N7 production
- Objectif : remplacer les 5 stubs `if RUN_BATCH_CELLS:` par des cellules live démo (mock) + stubs Drive (run réel), cohérent avec N6 S11.6.
- Stories :
  - [`S12.7` — Cellules N7 production](stories/S12.7-cellules-n7.md) — `Terminé`

## Hors périmètre

- **Figures §5.4 (graphes de dépendances Graphviz)** — narratif, non métrique. Reportées Sprint 13 si besoin.
- **Figures §5.11-5.12 (cas d'études TikZ)** — schémas LaTeX manuels, non automatisables. Sprint 13.
- **Figures §5.16-5.17 (radar LLM, stabilité 5 réexécutions)** — nécessitent des runs multi-modèles non encore exécutés. Reportées.
- **Figures §5.18 (évolution chronologique)** — annexe optionnelle.
- **Run réel sur corpus** — toujours bloqué sur validation utilisateur. Les figures se contentent des fixtures mockées tant que `metrics_summary.json` réel n'est pas disponible.

## Bilan

Date de clôture : 2026-05-08.

### Livré

- **S12.1 — `viz` foundation** : `_theme.py` (apply_theme idempotent + palette
  colorblind + `STATUS_COLORS` + `METHOD_ORDER`), `_io.py` (`save_figure` PNG
  300 DPI / SVG + `load_metrics_summary`), `fixtures.py`
  (`MOCK_METRICS_SUMMARY` reflétant exactement le schéma N6 H1/H2/H3 +
  `corpus`). 12 tests structurels.

- **S12.2 — `viz.cwe_struct` (§5.2-5.3)** : `plot_cwe_distribution`
  (bar H, top N, gestion DataFrame vide + colonne manquante) ;
  `plot_project_stats` (barplot par projet, métrique paramétrable). 10 tests.

- **S12.3 — `viz.f1_comparison` (§5.5-5.6)** : `plot_f1_grouped_bar`
  (grouped bar + IC bootstrap, `ci_df` optionnel) ; `plot_delta_f1_heatmap`
  (palette divergente RdYlGn, `center=0`, vmin/vmax symétriques). 9 tests.

- **S12.4 — `viz.roc_cm` (§5.7-5.8)** : `plot_roc_curves` (4 méthodes +
  diagonale, AUC en légende, gestion mono-classe avec warning) ;
  `plot_confusion_matrices` (axes pré-fournis ou créés, validation longueur).
  9 tests.

- **S12.5 — `viz.h2_distrib` (§5.9-5.10, figure clé H2)** :
  `plot_status_distribution` (pie chart 4 statuts, palette sémantique,
  validation statuts canoniques) ; `plot_propagation_depth` (histogramme
  + ligne InterPVD 2,8 cf. [Li et al., 2024], désactivable via
  `baseline=None`). 9 tests.

- **S12.6 — `viz.h3_decomp` (§5.13-5.15, figure principale H3)** :
  `plot_e_score_box` (boxplot + stripplot + ligne seuil 0,80) ;
  `plot_e_decomposition` (stacked bar 3 composantes, validation
  `sum ≤ 1.0`) ; `plot_cost_latency` (twinx coût/latence vs taille
  projet). 12 tests.

- **S12.7 — Cellules N7 production** : 5 stubs pseudo-code remplacés par
  10 cellules (5 live démo `MOCK_METRICS_SUMMARY` + 5 stubs Drive
  `RUN_BATCH_CELLS`). N7 passe de 6 à 16 cellules (1 intro + 5 markdown
  par bloc + 5 live + 5 stub). Notebook total : 76 cellules.
  +5 tests structurels (`vulnchain.viz` import, `apply_theme()`,
  ≥5 live + ≥5 stub, no obsolete inline names, save_figure dans stubs).

### Décisions techniques

- **`extra="ignore"`-style policy pour le mock** — `MOCK_METRICS_SUMMARY`
  contient des champs supplémentaires (`roc_points`, `confusion`,
  `propagation_depths`, `cost_latency`) absents du dict produit par
  `aggregate_h*`. Justification : les figures consomment ces données et
  on doit pouvoir les exercer en démo. Le run réel les recalculera côté
  cellule N6 avant l'écriture du JSON.

- **`pyproject.toml:[viz]` distinct de `[eval]`** — viz tire matplotlib
  + seaborn + scikit-learn (~120 MB) ; eval reste léger (numpy + scipy
  + statsmodels). Permet d'installer `pip install -e v2[eval]` sans
  les figures pour les tests CI rapides, et `pip install -e v2[viz]`
  pour les notebooks.

- **`apply_theme()` idempotent** — appel répété sûr, aucun side effect
  global au-delà des rcParams listés. Le backend Agg est forcé au
  niveau du module `_theme.py` pour permettre les tests headless.

- **Validation `sum ≤ 1.0` sur `plot_e_decomposition`** — protège
  contre des entrées non normalisées (ex : ``l_exp_normalized`` = 4
  au lieu de 4/7). Découvert pendant le smoke test des 5 cellules N7,
  fixture `e_decomposition` corrigée.

- **Stripplot superposé sur boxplot E** — bonne pratique data viz pour
  les distributions à n=50 paires : on voit la variance ET le résumé
  statistique. Convention scientifique [Weissgerber et al., 2015].

- **Figures hors périmètre** : §5.4 Graphviz, §5.11-5.12 cas TikZ,
  §5.16 radar LLM, §5.17 stabilité, §5.18 chronologie. Reportées
  Sprint 13 (rédaction) ou nécessitent un run multi-modèles non encore
  exécuté.

### Métriques

- **Stories** : 7 livrées (S12.1–S12.7), 0 reportée.
- **Tests** : 931 passants, 1 skip (vs 865/1 ouverture, **+66 tests**).
- **Code** : ~860 LOC nouvelles dans `src/vulnchain/viz/` (8 fichiers),
  ~600 LOC tests.
- **Notebook** : section N7 réécrite ; 76 cellules totales (vs 60 fin S11).

### Préparation Sprint 13

Sprint 13 cible la **rédaction du mémoire** (Phase 5 RAID-CS, mai-juin 2026) :

1. Lecture des artefacts `output_raid/planning-artifacts/` et
   `experiment-artifacts/` pour reproduire la trame.
2. Production des sections résultats à partir du `metrics_summary.json`
   réel + des figures PNG/SVG produites par le module `viz`.
3. Reportées de S12 si pertinentes : §5.4 (Graphviz), §5.11-5.12 (TikZ
   narratif), §5.16-5.18 (figures secondaires).
4. Pré-requis : run réel sur corpus (utilisateur, non bloqué côté code).

Le module `vulnchain.viz` est déjà importable depuis Colab avec
`pip install vulnchain[viz]` (une fois publié). En local, les cellules
N7 démo + stub fonctionnent directement sur fixture mockée.
