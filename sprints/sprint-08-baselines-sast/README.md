# Sprint 08 — Baselines SAST (Bandit, Semgrep, ESLint security)

- Date de début : 2026-05-06
- Date de fin cible : 2026-05-13
- Date de clôture effective : 2026-05-06
- Objectif : livrer le module `vulnchain.baselines.sast` qui wrappe **Bandit**, **Semgrep** (ruleset `auto`) et **ESLint security** sur les corpus VulnChain et normalise leurs sorties en `UniformDetection` (Annexe B). À la sortie du sprint, la baseline $C_1$ du guide §3.2 (lignes 739-762) est exécutable depuis le notebook `protocole_experimental.ipynb` section N3 sans pseudo-code, et les détections SAST sont prêtes à être comparées aux sorties LLM ($C_2$, $C_3$, VulnChain) en Sprint 10 (métriques H1).

## Périmètre

À la sortie du sprint :

```python
from pathlib import Path
from vulnchain.baselines.sast import run_bandit, run_semgrep, run_eslint, run_all_sast

# Un outil isolé
detections = run_bandit(Path("projects/pyload"), project_id="pyload/pyload")

# Tous les SAST sur un projet
all_detections = run_all_sast(Path("projects/pyload"), project_id="pyload/pyload")
# → list[UniformDetection], chaque détection annotée tool ∈ {bandit, semgrep, eslint_security}
```

Et dans le notebook `protocole_experimental.ipynb`, la section N3 :

- importe ces helpers depuis `vulnchain.baselines.sast` ;
- exécute Bandit/Semgrep/ESLint (en stub `if False:` car nécessite installation des binaires + accès aux projets clonés) ;
- agrège les résultats dans `vulnchain/results/baseline_sast.jsonl` via `write_jsonl` (livré en S7.4).

Hors périmètre (reportés à des sprints dédiés) :

- **Téléchargement / installation** des binaires Bandit/Semgrep/ESLint — c'est un prérequis Colab (cellule N0 install) ou conda local.
- **Comparaison des résultats** SAST vs ground truth — c'est H1 (Sprint 10).
- **CodeQL** ou autres SAST plus lourds — guide §3.2 mentionne possibilité d'ajout futur, hors fenêtre actuelle.
- **`UniformDetection.confidence` calibrée** — Bandit/Semgrep/ESLint ne fournissent pas une vraie probabilité ; on adopte un mapping documenté `severity → confidence` qui sera affiné si l'évaluation H1 le demande.

## Conformité spec

- **Guide §3.2** (lignes 739-762) — baseline $C_1$ = 3 outils SAST classiques, exécution sur tous les projets cibles.
- **Guide §6.4** (cellules N3) — algorithme prescrit : « Lancement Bandit sur Python ; Semgrep auto sur Python+JS ; ESLint security sur JS/TS ; conversion vers `UniformDetection` ; sauvegarde dans `baseline_sast.jsonl` ».
- **Annexe B** — chaque détection est un `UniformDetection` avec `tool ∈ {BANDIT, SEMGREP, ESLINT_SECURITY}` (déjà défini en S7.1).
- **P1 (déterminisme)** — pour la même version de l'outil et du projet, la sortie SAST est déterministe par construction (pas de RNG).

## Epics

### Epic 23 — Wrapper Bandit (Python)
- Objectif : `run_bandit(project_path, project_id) → list[UniformDetection]` + parser pur testable.
- Stories :
  - [`S8.1` — Wrapper Bandit + parser JSON](stories/S8.1-bandit-wrapper.md) — `Terminé`

### Epic 24 — Wrapper Semgrep (Py + JS, ruleset `auto`)
- Objectif : `run_semgrep(project_path, project_id) → list[UniformDetection]` + parser.
- Stories :
  - [`S8.2` — Wrapper Semgrep](stories/S8.2-semgrep-wrapper.md) — `Terminé`

### Epic 25 — Wrapper ESLint security (JS / TS)
- Objectif : `run_eslint(project_path, project_id) → list[UniformDetection]` via `eslint-plugin-security`.
- Stories :
  - [`S8.3` — Wrapper ESLint security](stories/S8.3-eslint-wrapper.md) — `Terminé`

### Epic 26 — Orchestrateur SAST + intégration notebook
- Objectif : `run_all_sast(...)` qui lance les 3 outils et agrège ; cellule N3 du notebook réécrite pour utiliser ce module.
- Stories :
  - [`S8.4` — `run_all_sast` + intégration notebook N3](stories/S8.4-runner-integration.md) — `Terminé`

## Bilan

### Livré

- **Wrappers SAST individuels** (S8.1, S8.2, S8.3) — trois modules `vulnchain.baselines.sast.{bandit, semgrep, eslint}` chacun composé d'un parser pur + d'un wrapper subprocess, accessibles via `run_bandit`, `run_semgrep`, `run_eslint`. Chaque détection est un `UniformDetection` (Annexe B) typé Pydantic, avec `tool ∈ {BANDIT, SEMGREP, ESLINT_SECURITY}`.
- **Orchestrateur** (S8.4) — `run_all_sast(project_path, *, project_id, source_dataset, eslint_config_path=None, on_error="raise"|"skip")` détecte les langages présents (Python / JS-TS / les deux / aucun), invoque uniquement les outils pertinents, et agrège dans une liste stable (Bandit → Semgrep → ESLint).
- **Cellule N3 du notebook** — `protocole_experimental.ipynb` section N3 utilise désormais `run_all_sast` + `write_jsonl` (au lieu de `subprocess.run(['bandit', ...])` brut). 1 cellule de présentation + 1 cellule live (démo sur la fixture `py_simple`) + 1 cellule stub (`if False:`) pour le run réel sur les projets clonés Drive.
- **Suite de tests** — 119 nouveaux tests (28 Bandit + 43 Semgrep + 51 ESLint − doublons regroupés par fichier ; en réalité 28 + 44 + 52 + 19 runner = ~143 tests ajoutés dans 4 fichiers `tests/test_baselines_sast_*.py`). 624/624 verts à la fin du sprint, 3 skips (intégrations skipées si binaire absent du PATH).

### Décisions techniques notables

- **Parser pur séparé du wrapper subprocess** — pattern uniforme aux trois outils : la fonction `parse_xxx_output(payload, project_id, source_dataset)` est testable avec des fixtures JSON sans exiger l'outil installé en CI ; `run_xxx` n'ajoute que la couche subprocess, mockée dans les tests dédiés.
- **Mapping tool-specific → `UniformDetection`** documenté par tableau dans chaque story (S8.1/S8.2/S8.3), incluant les fallbacks (`CWE-NONE`, `Severity.MEDIUM`, `confidence=0.5` pour ESLint qui n'expose rien).
- **`_RULE_TO_CWE` figé pour ESLint** — table dans le code (14 règles d'`eslint-plugin-security`), citée dans la story. Rules non-security → `CWE-NONE` plutôt que de raise.
- **Re-relativisation des chemins ESLint** — ESLint emet des chemins absolus, contrairement à Bandit/Semgrep ; `_relativize` ramène au format relatif pour matcher les détections sur `(file_path, line_start, cwe_id)` lors de l'évaluation H1.
- **Court-circuit du dispatch dans le runner** — un projet Python-only n'invoque pas ESLint (pas d'`exit code 2` parasite), un projet JS-only n'invoque pas Bandit. Walk Python pur (pas de subprocess) avec skip de `node_modules/.git/.venv/...`.
- **Mode `on_error`** — `"raise"` strict par défaut (CI / tests), `"skip"` pour le notebook N3 où une erreur d'un outil sur un projet ne doit pas faire tomber toute la baseline.

### Hors périmètre confirmé (à traiter ultérieurement)

- **Comparaison SAST vs ground truth** — Sprint 10 (métriques H1).
- **Calibration de `confidence`** — affinage différé jusqu'à analyse H1.
- **Enrichissement MITRE `cwe_name`** — pour l'instant figé à `"Unspecified"` sur les trois wrappers.
- **CodeQL** — mentionné par §3.2 comme extension future, non couvert ici.
- **Tests d'intégration end-to-end** — les 3 tests d'intégration (un par outil) sont skipés tant que les binaires ne sont pas installés ; à activer en CI Colab dédiée si besoin.

### Métriques sprint

- **Stories livrées :** 4/4 (S8.1, S8.2, S8.3, S8.4) — 100%.
- **Tests :** 624 passants, 3 skipés (intégrations) à la clôture vs 511 à l'ouverture (+113).
- **LOC ajoutées :** ~900 (modules) + ~1500 (tests + fixtures) côté `v2/`.
- **Durée :** sprint compressé en 1 journée (cf. dates), méthodologie story-first respectée pour chaque livrable.

### Préparation Sprint 09

Le Sprint 08 livre la baseline $C_1$ exécutable. Le Sprint 09 attaquera les baselines LLM ($C_2$ — LLM isolé, $C_3$ — LLM + contexte brut) côté cellules N4 du protocole, en réutilisant l'infrastructure `vulnchain.eval` (S6.2) et le format `UniformDetection`. Les baselines seront ensuite consolidées en Sprint 10 pour le calcul des métriques H1 (gain F1 ≥ 0.15).
