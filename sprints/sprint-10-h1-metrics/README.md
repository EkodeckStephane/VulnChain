# Sprint 10 — Métriques H1 (F1, McNemar, bootstrap)

- Date de début : 2026-05-07
- Date de fin cible : 2026-05-21
- Objectif : valider l'hypothèse H1 — $F_1^{\text{VulnChain}} - F_1^{C_2} \geq 0{,}15$ — sur le corpus consolidé (8 CTF + 3 CVE), avec tests statistiques (McNemar) et intervalles de confiance bootstrap.

## Contexte

Les sprints 07-09 ont livré l'infrastructure :
- Schéma `UniformDetection` (S7.x) — single source of truth Annexe B.
- Baselines C₁ SAST (S8.x) → `baseline_sast.jsonl`.
- Baselines C₂ LLM isolé / C₃ LLM contexte brut (S9.x) → `baseline_llm_isolated.jsonl`, `baseline_llm_raw_context.jsonl`.

**Manquant pour H1** :
1. Wrapper VulnChain → `vulnchain_results.jsonl` (mapper `FinalReport` → `UniformDetection[]`).
2. Module d'évaluation `vulnchain.eval.h1` : matching `(file, line, cwe_id)`, F1/precision/recall, McNemar, bootstrap IC 95 %.
3. Cellule N6 production-ready : agréger les 4 sources, comparer contre vérité terrain, produire `metrics_summary.json`.
4. Run réel sur les 11 projets (8 CTF + 3 CVE) — Drive monté, budget ~0,50 $.

## Epics

### Epic 33 — Hotfix LLM provider DeepSeek
- Objectif : `OpenAIClient` doit fonctionner avec DeepSeek (pas seulement OpenAI canonique). Bug bloquant découvert en pré-démo : `strict_json_schema=True` cause `BadRequestError 400 — "This response_format type is unavailable now"`.
- Stories :
  - [`S10.0` — Hotfix DeepSeek json_schema](stories/S10.0-hotfix-deepseek-json-schema.md) — `Terminé`

### Epic 34 — Wrapper VulnChain → JSONL
- Objectif : produire `vulnchain_results.jsonl` au format `UniformDetection`, pour comparaison directe avec les baselines.
- Stories :
  - [`S10.1` — `final_report_to_detections`](stories/S10.1-final-report-to-detections.md) — `Terminé`
  - [`S10.2` — Wrapper batch sur corpus](stories/S10.2-batch-runner-vulnchain.md) — `Terminé`

### Epic 35 — Module `vulnchain.eval.h1`
- Objectif : aggrégateur métriques H1 testé.
- Stories :
  - [`S10.3` — Matching `(file, line, cwe_id)` + TP/FP/FN](stories/S10.3-matching-tpfpfn.md) — `Terminé`
  - [`S10.4` — Test de McNemar pairé](stories/S10.4-mcnemar.md) — `Terminé`
  - [`S10.5` — Bootstrap IC 95 % F1](stories/S10.5-bootstrap.md) — `Terminé`

### Epic 36 — Cellule N6 production
- Objectif : N6 du notebook complet, calcule H1 sur les 4 sources, produit `metrics_summary.json` + tableau de synthèse.
- Stories :
  - [`S10.6` — Cellule N6 production-ready](stories/S10.6-cellule-n6.md) — `Terminé`

## Hors périmètre (renvoyé Sprint 11+)

- H2 (statuts σ neutralized/amplified) — annotation manuelle requise.
- H3 (score $E$ d'exploitabilité) — protocole d'évaluation Likert à définir.
- Visualisations §5 (bloc 2 figure principale F1) — Sprint 12.

## Bilan

Date de clôture : 2026-05-08.

### Livré

- **S10.0 — Hotfix DeepSeek `strict_json_schema=False`** (committed `c2ff9b1`).
  Résout `BadRequestError 400` détecté en pré-démo soutenance. `_build_client`
  désactive le mode strict pour DeepSeek, OpenAI canonique conserve le strict.
  +2 tests `tests/test_llm_config.py`. Validation live : `vulnchain scan
  /tmp/demo_vulns` détecte 4 vulns (2× SQLi, 1× cmd injection, 1× path
  traversal) en ~30 s.

- **S10.1 — `final_report_to_detections`** (mapping pur).
  `src/vulnchain/baselines/vulnchain/mapping.py`. `FinalReport →
  list[UniformDetection]` avec `tool=Tool.VULNCHAIN`, `confidence=1.0`
  (constante documentée), exclusion neutralisés par défaut (symétrie avec
  `vuln_keys`). 20 tests, ~110 LOC.

- **S10.2 — `run_vulnchain_baseline`** (wrapper batch).
  `src/vulnchain/baselines/vulnchain/runner.py`. Compose `ScanOrchestrator`
  + mapping. Signature alignée sur les wrappers C₂/C₃ (`clients`, `cache`,
  `counter`, `max_retries`, `on_error`). `languages=(PYTHON,)` par défaut
  (plus strict que le CLI). 12 tests, ~125 LOC.

- **S10.3 — Conversion `eval.py` → package `eval/` + matching.**
  `eval/__init__.py` re-exporte `precision_recall_f1` + `vuln_keys` (15 tests
  S6.2 passent inchangés). `eval/matching.py` : `detection_keys(detections,
  *, by_tool=None)` extrait `(file, line, cwe_id)` depuis `UniformDetection[]`,
  `compare_against_truth` enrichit `precision_recall_f1` avec `n_predicted`,
  `n_truth`. 16 nouveaux tests.

- **S10.4 — `mcnemar_test`** (test pairé).
  `eval/mcnemar.py`. Construit la matrice 2×2 `(a, b, c, d)` sur l'univers
  $A \cup B \cup T$ (ou explicite), applique `statsmodels.stats.contingency_tables.mcnemar`
  avec correction Yates. Cas `b+c=0` géré (chi2=nan, p=1.0, reject=False).
  11 tests. Ajoute `statsmodels>=0.14` + `numpy>=1.26` à l'extra `[eval]`.

- **S10.5 — `bootstrap_f1_ci`** (IC 95 %).
  `eval/bootstrap.py`. Rééchantillonne l'univers d'items avec remise, $B=1000$
  par défaut, `seed=42`, percentiles 2,5/97,5. `return_samples=False` par
  défaut. 12 tests (déterminisme, invariants `lo ≤ mean ≤ hi`, cas dégénérés).

- **S10.6 — Cellule N6 production-ready.**
  Réécriture complète de `notebooks/_build.py:N6` : 1 markdown intro + 1
  markdown algo + 2 cellules live démo (`compare_against_truth` sur résultat
  N5 + `final_report_to_detections`/`run_vulnchain_baseline` mocké) + 4 stubs
  Drive (`df_h1` matrice, McNemar pairé, bootstrap, sauvegarde
  `metrics_summary.json`) + 1 stub H2/H3 reporté Sprint 11. Notebook régénéré
  (55 cellules, 14 md + 41 code). +5 tests structurels.

### Décisions techniques

- **`UniformDetection.confidence` est obligatoire dans `[0, 1]`** — le mapping
  VulnChain matérialise `1.0` (verdict système consolidé). H1 matche sur
  `(file, line, cwe_id)` donc la confidence ne participe pas aux comptes
  TP/FP/FN.

- **`vulnchain.eval` promu module → package** en S10.3. Aucune régression :
  `from vulnchain.eval import precision_recall_f1, vuln_keys` reste valide,
  les 15 tests S6.2 passent inchangés. Choix justifié par la prolifération
  de sous-modules H1 (`matching`, `mcnemar`, `bootstrap`) et l'anticipation
  des sous-modules H2/H3 (Sprint 11).

- **Univers McNemar/Bootstrap = $A \cup B \cup T$ par défaut** — exclut les
  items "true negatives latents" qu'aucune méthode et la vérité ne signalent.
  Cela correspond au design classique du test de désaccord (b et c) et évite
  un univers gonflé artificiellement.

- **`statsmodels` + `numpy` rangés sous l'extra `[eval]`** — évite d'imposer
  ces dépendances lourdes au cœur de `vulnchain` (graphe, parser, agents).
  Notebook + tests dédiés les pullent explicitement.

- **`ScanOrchestrator` jamais instancié dans les tests S10.2** — patch
  `vulnchain.baselines.vulnchain.runner.ScanOrchestrator`. Garantit zéro appel
  LLM en CI.

### Métriques

- **Stories** : 7 livrées (S10.0–S10.6), 0 reportée, 0 supprimée.
- **Tests** : 774 passants, 3 skips (vs 698/3 ouverture, **+76 tests**).
- **Code** : ~360 LOC nouvelles dans `src/`, ~700 LOC tests.
- **Notebook** : section N6 réécrite (55 cellules totales), 0 régression
  structurelle.

### Préparation Sprint 11

Le Sprint 11 reprend l'agenda H2/H3 :
- **H2** — annotation manuelle des statuts $\sigma \in \{N, A, \text{propagated}, \text{NA}\}$
  sur ~30 vulns héritées du corpus + précision Wilson IC 95 %.
- **H3** — protocole d'évaluation Likert pour le score d'exploitabilité
  $E$ + Wilcoxon VulnChain vs SAST sur ~50 rapports.
- **Wrapper SAST → JSONL pour run réel** — déjà livré S8.4 mais le run sur
  le corpus reste à exécuter.
- **Run réel des 11 projets (8 CTF + 3 CVE) sur Drive** — activation des stubs
  N4/N5/N6, budget LLM ~0,50 $.
