# Sprint 11 — H2 (statuts σ + Wilson) et H3 (score $E$ + Wilcoxon)

- Date de début : 2026-05-08
- Date de fin cible : 2026-05-22
- Objectif : poser l'**infrastructure d'annotation et d'évaluation** pour H2 (precision sur les statuts $\sigma \in \{N, A, \text{propagated}, \text{NA}\}$ avec IC Wilson) et H3 (score d'exploitabilité $E$ avec test de Wilcoxon signé). Le run réel des annotations manuelles reste à exécuter par l'utilisateur après le run du corpus, mais le code d'évaluation est testé et exécutable de bout en bout.

## Contexte

Le sprint 10 a livré H1 ($\Delta F_1 \geq 0{,}15$) end-to-end. Sprint 11 attaque les deux hypothèses qualitatives :

- **H2** (guide §4.4-4.5) — VulnChain doit correctement classer ≥ 70 % des cas non triviaux ($N \cup A$) sur ≥ 10 cas annotés. Métrique : $\text{Precision}_{N \cup A}$ avec IC Wilson 95 %. Optionnel : Cohen $\kappa$ avec un second annotateur (encadrant).
- **H3** (guide §4.6) — score d'exploitabilité moyen $E \geq 0{,}80$ avec $\Delta E \geq 0{,}20$ vs SAST. Métrique :
  $$E = \frac{\mathbb{1}[\text{chemin}] + L_{\text{exp}} + \mathbb{1}[\text{vérif}]}{7}, \quad L_{\text{exp}} \in \{1,2,3,4,5\}$$
  Test de Wilcoxon signé pairé entre $E_{\text{VulnChain}}^{(i)}$ et $E_{\text{SAST}}^{(i)}$ sur 50 rapports évalués en aveugle.

Schémas Pydantic pour stocker les annotations en JSONL (cohérent avec `UniformDetection`/`UniformVulnRecord` S7.x). Modules d'évaluation purs, testés sans LLM ni annotation réelle. Cellule N6 du notebook réécrite pour consommer les annotations.

## Epics

### Epic 37 — H2 : statuts $\sigma$ + Wilson
- Objectif : schéma + module + agrégateur pour précision sur les classifications $N/A$.
- Stories :
  - [`S11.1` — Schéma `StatusAnnotation`](stories/S11.1-status-annotation-schema.md) — `Terminé`
  - [`S11.2` — Module `eval.h2` (Wilson CI + Cohen κ)](stories/S11.2-eval-h2-wilson-kappa.md) — `Terminé`
  - [`S11.3` — Agrégateur `aggregate_h2`](stories/S11.3-aggregator-h2.md) — `Terminé`

### Epic 38 — H3 : score $E$ + Wilcoxon
- Objectif : schéma + formule + test apparié pour l'exploitabilité.
- Stories :
  - [`S11.4` — Schéma `ExploitabilityAnnotation` + `compute_e_score`](stories/S11.4-exploitability-annotation-schema.md) — `Terminé`
  - [`S11.5` — `wilcoxon_signed_test` + Agrégateur `aggregate_h3`](stories/S11.5-wilcoxon-aggregator-h3.md) — `Terminé`

### Epic 39 — Cellule N6 H2/H3 production
- Objectif : remplacer le stub H2/H3 actuel par un bloc qui charge les fichiers d'annotation, calcule les métriques, et persiste dans `metrics_summary.json`.
- Stories :
  - [`S11.6` — Cellule N6 H2/H3 production](stories/S11.6-cellule-n6-h2-h3.md) — `Terminé`

## Hors périmètre

- **Annotations manuelles réelles** — utilisateur. Le sprint livre l'infrastructure, pas les données.
- **Visualisations §5 H2/H3** — Sprint 12 (figures dédiées).
- **Run réel sur corpus** — déclenché par l'utilisateur après ce sprint, en activant les stubs Drive de N4/N5/N6.

## Bilan

Date de clôture : 2026-05-08.

### Livré

- **S11.1 — `StatusAnnotation` schema (H2)**
  - `src/vulnchain/eval/h2/schema.py` — `StatusAnnotation` Pydantic v2,
    `frozen=True`, `extra="ignore"` (compat round-trip JSONL avec
    `computed_field is_correct`).
  - 14 tests : construction, immutabilité, validation des bornes,
    propagation de `is_correct` à travers la sérialisation.

- **S11.2 — Module `eval.h2` (Wilson + Cohen κ)**
  - `eval/h2/wilson.py` — `wilson_precision_ci(n_correct, n_total, *, alpha=0.05)`
    via `statsmodels.stats.proportion.proportion_confint`. Cas `n_total=0`
    géré, validation des bornes.
  - `eval/h2/kappa.py` — `cohen_kappa(annotator_a, annotator_b)` calcul
    manuel (5 lignes) avec interprétation Landis & Koch (poor/slight/
    fair/moderate/substantial/almost_perfect).
  - 21 tests (10 Wilson + 11 κ).

- **S11.3 — `aggregate_h2`**
  - `eval/h2/aggregate.py` — pipeline complet : filtrage $N \\cup A$,
    Wilson CI, breakdown par status, Cohen κ entre top 2 annotateurs
    sur l'intersection des `vuln_id`.
  - 11 tests.

- **S11.4 — `ExploitabilityAnnotation` schema + `compute_e_score`**
  - `eval/h3/schema.py` — formule pure $E = (\\mathbb{1}[\\text{path}] +
    L_{\\text{exp}} + \\mathbb{1}[\\text{verif}])/7$ et modèle Pydantic
    `ExploitabilityAnnotation` avec `computed_field score`.
  - `method: Literal['vulnchain', 'sast', 'C2', 'C3']`.
  - 17 tests (formule + bornes + JSONL round-trip).

- **S11.5 — `wilcoxon_signed_test` + `aggregate_h3`**
  - `eval/h3/wilcoxon.py` — wrapper `scipy.stats.wilcoxon` avec
    gestion des cas dégénérés (empty input, all-zero diffs).
  - `eval/h3/aggregate.py` — pairing par `vuln_id` × `method`,
    moyenne par paire si multi-annotateurs, calcul $\\Delta E$,
    validation H3 = (mean_vc ≥ 0.80 ∧ ΔE ≥ 0.20 ∧ p < α).
  - 21 tests (10 Wilcoxon + 11 aggregate).
  - Ajout `scipy>=1.11` à `pyproject.toml:[eval]`.

- **S11.6 — Cellule N6 H2/H3 production**
  - Réécriture du dernier stub combiné en : 2 markdown intro, 2 cellules
    live démo (mock 8 annotations H2 + 8 paires H3), 2 stubs Drive
    H2/H3, 1 stub `metrics_summary.json` mis à jour pour pull
    `aggregate_h2`/`aggregate_h3` complets (plus de placeholder).
  - Notebook régénéré : 60 cellules (16 md + 44 code).
  - +5 tests structurels (`aggregate_h2`, `aggregate_h3`,
    `StatusAnnotation`, `ExploitabilityAnnotation`, no Sprint 11 placeholder).

### Décisions techniques

- **`extra="ignore"` sur les schémas d'annotation** — choix nécessaire
  pour que `computed_field` round-trip via JSONL (Pydantic dumps
  `is_correct` / `score` mais ne les accepte pas en input avec
  `forbid`). Sécurise le round-trip sans perdre la rigueur sur les
  champs typés.

- **Cohen κ implémenté manuellement** plutôt que `sklearn.metrics.cohen_kappa_score`
  — la formule fait 5 lignes, importer sklearn pour ça pénaliserait
  inutilement la chaîne de dépendances. Cohérent avec la décision S10.5
  (`precision_recall_f1` manuel plutôt que sklearn).

- **`p_e == 1` géré spécifiquement** dans `cohen_kappa` — κ est
  mathématiquement indéfini ; on retourne 1.0 si tout matché, 0.0 sinon.
  Documente dans le docstring.

- **Tie-break inter-annotateurs côté `aggregate_h2`** — la précision
  primaire utilise le **premier annotateur** rencontré pour chaque
  `vuln_id` ; la cohérence inter-annotateurs est mesurée séparément
  par Cohen κ entre les deux annotateurs les plus prolifiques.

- **Moyenne par `(vuln_id, method)` dans `aggregate_h3`** — si plusieurs
  évaluateurs scorent le même rapport, on agrège leurs scores avant
  pairage cross-method. Évite des paires mal définies.

- **`alternative='greater'` par défaut pour Wilcoxon** — H3 est
  unilatérale (VC est-il **meilleur** que SAST). `'two-sided'` et
  `'less'` exposés pour analyses post-hoc.

### Métriques

- **Stories** : 6 livrées (S11.1–S11.6), 0 reportée, 0 supprimée.
- **Tests** : 863 passants, 3 skips (vs 774/3 ouverture, **+89 tests**).
- **Code** : ~530 LOC nouvelles dans `src/vulnchain/eval/h2/` et
  `eval/h3/`, ~700 LOC tests.
- **Notebook** : section N6 entièrement réécrite ; 60 cellules totales
  (vs 55 ouverture).

### Préparation Sprint 12

Sprint 12 cible les 5 blocs de **figures §5** consommant les sorties
`metrics_summary.json` produites par les sprints 10-11 :

1. Distribution CWE + stats structurelles (figure §5.2-5.3).
2. F1 H1 + heatmap $\\Delta F_1$ par CWE (figure principale).
3. ROC + matrices de confusion (figure §5.7-5.8).
4. Distribution σ + profondeur des chemins H2 (figure §5.9-5.10).
5. Score $E$ + coût/latence H3 (figure §5.13-5.15).

Pré-requis pour le run réel : annotations manuelles H2 (≥ 30 cas dont
≥ 10 dans $N \\cup A$) et H3 (≥ 50 paires en aveugle), non couvertes
par ce sprint.
