# Sprint 14 — Notebooks d'expérimentation par projet (article)

- Date de début : 2026-05-15
- Date de fin cible : 2026-05-29
- Objectif : livrer **un notebook Jupyter autonome par projet expérimental** (pygoat, DVPWA), déroulant intégralement le protocole d'expérimentation §3 du guide ([doc/rapport/guide-experimentation.pdf](../../doc/rapport/guide-experimentation.pdf)), avec écriture isolée des artefacts sous `v2/experimentations/<projet>/`. À l'issue du sprint, l'utilisateur peut ouvrir chaque notebook indépendamment, exécuter toutes les cellules dans l'ordre, et récolter directement les données nécessaires à la rédaction de l'article (H1 + H2 + H3 + figures locales).

## Périmètre

À la sortie du sprint :

```
v2/
  notebooks/
    nb_pygoat.ipynb                    # Story S14.1
    nb_dvpwa.ipynb                     # Story S14.2
  experimentations/
    README.md                          # convention de stockage des artefacts
    pygoat/                            # créé par nb_pygoat.ipynb au runtime
      graph.json
      baseline_sast.jsonl
      baseline_llm_isolated.jsonl
      baseline_llm_raw_context.jsonl
      vulnchain_results.jsonl
      final_report.md / final_report.json
      h1_metrics.json
      annotations_h2.template.jsonl    # template à remplir manuellement
      h2_metrics.json
      annotations_h3.template.jsonl    # template à remplir manuellement
      h3_metrics.json
      pygoat_metrics_summary.json
      figures/
        f1_comparison.png / .svg
        cwe_distribution.png / .svg
        h2_status_distribution.png / .svg
        h3_e_decomposition.png / .svg
    dvpwa/
      ... (même structure)
```

Chaque notebook est **autonome** : il importe `vulnchain.*` depuis le package installé en editable, charge son YAML ground truth dédié, écrit ses artefacts dans son dossier, n'a aucune dépendance vers l'autre notebook.

Hors périmètre :
- L'**exécution** réelle des notebooks (coût LLM + temps wall-clock) — c'est l'utilisateur qui clique « Run all » quand ses clés API et son ground truth sont prêts.
- Les annotations manuelles H2 et H3 — les notebooks produisent des **templates** JSONL à remplir, pas les vraies annotations.
- Un troisième projet (vulpy) — peut faire l'objet d'un Sprint 15 si décision d'élargissement.

## Conformité spec

- **Guide §3.1** — corpus expérimental, pinning SHA, ground truth annoté.
- **Guide §3.2** — exécution des 4 méthodes ($C_1$, $C_2$, $C_3$, VulnChain) sur chaque projet.
- **Guide §4.3** — H1 : matching `(file, line, cwe_id)`, $F_1$, McNemar pairé, bootstrap IC 95 %.
- **Guide §4.4-4.5** — H2 : statuts $\sigma$ avec IC Wilson 95 %, optionnel $\kappa$ Cohen.
- **Guide §4.6** — H3 : score d'exploitabilité $E$ avec Wilcoxon signé pairé.
- **Guide §5** — figures locales par projet (sous-ensemble des 5 blocs §5).
- **P1 (déterminisme contrôlé)** — `PYTHONHASHSEED=42`, température 0, cache LLM activé.
- **P2 (sortie structurée)** — toutes les détections sérialisées au schéma `UniformDetection` (Annexe B).

## Epics

### Epic 49 — Notebook pygoat (projet 1)
- Objectif : notebook autonome exécutant le protocole complet sur pygoat (Django, 80 fichiers, 4 259 LOC, ground truth `_needs_line_verification: false`).
- Stories :
  - [`S14.1` — Notebook nb_pygoat.ipynb](stories/S14.1-notebook-pygoat.md) — `En cours`

### Epic 50 — Notebook DVPWA (projet 2)
- Objectif : notebook autonome exécutant le protocole complet sur DVPWA (asyncio aiohttp, 21 fichiers, 10 684 LOC, contient le seul cas `AMPLIFIED` annoté du corpus).
- Stories :
  - [`S14.2` — Notebook nb_dvpwa.ipynb](stories/S14.2-notebook-dvpwa.md) — `En cours`

### Epic 51 — Graphes de propagation et de représentation du code
- Objectif : visualiser depuis les notebooks (a) le `ProjectGraph` complet en layout hiérarchique et (b) le sous-graphe de propagation coloré par statut $\sigma$. Demande explicite de l'encadreur le 2026-05-15.
- Stories :
  - [`S14.3` — Graphes de propagation et de représentation du code](stories/S14.3-propagation-and-code-graphs.md) — `En cours`

### Epic 52 — Corrections de qualité métriques post-exécution réelle
- Objectif : à partir de l'audit des résultats H1 du 2026-05-17 (C1=0 partout, VulnChain `TP=1/FN=10` sur pygoat, hallucinations `line=1`), livrer les correctifs qui restaurent un comparatif scientifiquement défendable des 4 méthodes.
- Stories :
  - [`S14.8` — PATH SAST + exclusion des dossiers labs](stories/S14.8-sast-path-and-exclude-labs.md) — `En cours`
  - [`S14.9` — Politique de matching robuste à la dérive de ligne](stories/S14.9-matching-policy-line-drift-fallback.md) — `En cours`
  - [`S14.10` — Prompt Propagateur : grounding de `original.line`](stories/S14.10-propagator-prompt-line-grounding.md) — `En cours`
  - [`S14.11` — Prompts LLM et Reporter en anglais](stories/S14.11-llm-prompts-and-reporter-in-english.md) — `En cours`

## Dépendances bloquantes

- **S14.2 dépend de S13.3** — DVPWA exige que [data/ctf_projects/_ground_truth/dvpwa.yaml](../../../data/ctf_projects/_ground_truth/dvpwa.yaml) soit nettoyé (lignes vérifiées, drapeaux `_needs_line_verification` levés) avant que le notebook puisse produire des métriques H1 défendables. Le notebook S14.2 est livrable sans S13.3 (le code tourne), mais ses sorties seront inexploitables tant que les lignes ne sont pas auditées.

## Bilan

À remplir en fin de sprint : livrés, reportés, leçons apprises.
