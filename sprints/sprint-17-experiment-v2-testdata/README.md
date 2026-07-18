# Sprint 17 — Expérimentation v2 (test_data, 2 modèles, reprise + logs complets)

- Date de début : 2026-05-23
- Objectif : refaire l'expérimentation **uniquement sur `test_data/`**, avec
  **deux modèles exécutés séparément** (`deepseek-v4-flash`, `gemini-3.5-flash`),
  des sorties **par modèle dans leur propre dossier**, une exécution **reprenable**
  après interruption, et un **logging exhaustif** (y compris les rapports par
  module de chaque agent), le tout **visible dans un notebook**.

## Contraintes utilisateur (verbatim)
- Tests uniquement sur `v2/test_data/` (5 projets : alpha, beta, gamma, delta, epsilon).
- Toutes les traces visibles dans un notebook.
- Reprise possible si l'expérimentation s'arrête (checkpoints).
- Deux modèles, clés dans `src/vulnchain/.env` (NE PAS lire/afficher le fichier).
  Chaque modèle dans son propre dossier.
- Modèles : `deepseek-v4-flash` et `gemini-3.5-flash`.
- Tout doit être loggé (rapports par module inclus) — pour l'article et la
  compréhension.
- Layout : `experimentations/v1/` = première expérimentation (déplacée) ;
  `experimentations/v2/` = cette campagne.

## Layout de sortie cible
```
experimentations/v2/
  <model_slug>/                 # deepseek-v4-flash | gemini-3.5-flash
    <project>/                  # webapp_alpha ... webapp_epsilon
      checkpoint.json           # étapes terminées (reprise)
      run_log.jsonl             # journal structuré horodaté de TOUTES les étapes
      graph.json
      module_reports/           # 1 fichier JSON par module (Local/Propagated) ← logs agents
      llm_calls/                # 1 fichier par appel LLM (prompt, réponse, tokens, coût)
      baseline_sast.jsonl
      baseline_llm_isolated.jsonl
      baseline_llm_raw_context.jsonl
      vulnchain_results.jsonl
      final_report.json
      h1_metrics.json
      figures/
    _synthesis/                 # agrégats inter-projets pour ce modèle
```

## Blocages identifiés (analyse d'impact)
- `python-dotenv` non installé → charger `src/vulnchain/.env` à la main (motif déjà
  présent dans `notebooks/protocole_experimental.ipynb`).
- Le ground truth `test_data` a un **nouveau schéma** (cwe str|list, files list,
  pas de ligne, detection_profile h1/h2/h3, chains_with/amplifies) incompatible
  avec `load_project_ground_truth` → adaptateur dédié (S17.1).
- Sans numéros de ligne, la mise en correspondance H1 se fait sur `(fichier, CWE)`.

## Epics & stories
### Epic 1 — Fondations (testables sans clé API)
- [`S17.1` — Adaptateur ground truth test_data](stories/S17.1-gt-adapter.md) — `En revue`
- [`S17.2` — Runner reprenable + logging par module](stories/S17.2-runner-resumable.md) — `En revue` (validé E2E sur webapp_alpha + deepseek)

- [`S17.4` — Évaluation à périmètre VulnChain (fichiers analysés)](stories/S17.4-scope-evaluation.md) — `En revue` (filtre périmètre + tests OK, h1_metrics recalculés sauf beta/gemini)
- [`S17.5` — Audit d'abord : analyseur sur tous les fichiers, propagateur = classification](stories/S17.5-audit-first-propagation.md) — `En revue` (VulnChain ≡ C2 sur H1 par construction ; validé gamma/alpha/epsilon deepseek)
- [`S17.6` — Audit sécurité + correction GT + élagage corpus](stories/S17.6-gt-audit-correction.md) — `En revue` (5 audits, 52 fichiers supprimés, GT corrigée : alpha 12 / epsilon 16 / gamma 57 / beta 30 / delta 108)
- [`S17.7` — Re-scope H2 sur propagation par import](stories/S17.7-h2-rescope-import-propagation.md) — `En revue` (propagation import/db_mediated/local ; H2 honnête = 20 vulns import sur 223)
- [`S17.8` — Projet en couches FastAPI pour H2 (webapp_zeta)](stories/S17.8-layered-project-h2.md) — `En revue` (Damn-Vulnerable-RESTaurant-API, 125→137 arêtes, 6 vulns dont 2 import : SSRF+RCE)
- [`S17.9` — Résolveur `from pkg import sous_module`](stories/S17.9-resolver-from-pkg-import-submodule.md) — `En revue` (arêtes sous-modules ; SSRF zeta capturée ; 39 tests verts)
- [`S17.10` — Correctif timeout client Gemini (cause des gels)](stories/S17.10-gemini-timeout-fix.md) — `En revue` (timeout transmis en ms via HttpOptions ; tests verts ; cause racine des campagnes gemini gelées)

### Epic 2 — Exécution & notebook
- [`S17.3` — Notebook paramétré par modèle, traces complètes](stories/S17.3-notebook.md) — `En revue` (notebook + 6 figures validés sur alpha/deepseek)

## Bilan
À remplir.
