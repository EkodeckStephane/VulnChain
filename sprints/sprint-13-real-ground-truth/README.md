# Sprint 13 — Vrai ground truth pour H1 (corpus déjà annoté)

- Date de début : 2026-05-12
- Date de fin cible : 2026-05-19
- Objectif : exécuter une **véritable mesure H1** sur les 4 projets CTF déjà annotés (pygoat, DVPWA, DSVW, vulpy), en remplaçant le proxy `build_synthetic_truth` (vote majoritaire ≥ 2 méthodes) de [simulate_run.py:172-186](../../../simulate_run.py) par un chargement des fichiers `data/ctf_projects/_ground_truth/*.yaml`. Sans ce sprint, le `metrics_summary.json` actuel reste une démo d'infrastructure et non une mesure scientifique.

## Contexte

L'analyse approfondie du 2026-05-12 a établi que :

- Le `F1=0.0` de VulnChain dans `simulation_run/results/metrics_summary.json` **n'est pas un bug de pipeline** — c'est l'effet attendu d'un proxy biaisé : C₂/C₃ produisent ~20 détections fortement chevauchantes (créant les 10 « truth » keys par vote majoritaire) tandis que VulnChain filtre activement via le Propagateur, donc ses 8 détections pointent vers d'autres coordonnées `(fichier, ligne, cwe)`.
- Le ground truth réel existe déjà : [data/ctf_projects/_ground_truth/](../../../data/ctf_projects/_ground_truth/) contient 4 YAML structurés (`dsvw.yaml`, `dvpwa.yaml`, `pygoat.yaml`, `vulpy.yaml`) avec champs : `file`, `cwe_id`, `expected_propagation_status` ∈ {`PROPAGATED`, `NEUTRALIZED`, `AMPLIFIED`, `null`}, `propagation_notes`. Tous les `line` sont nullables (`null`) et marqués `_needs_line_verification: true`.
- Le script de clonage [scripts/fetch_ctf_projects.py](../../../scripts/fetch_ctf_projects.py) existe avec 4 entrées `CtfProject` mais utilise des **références mouvantes** (`master`, `v1.0`) au lieu de SHA figés — non reproductible.

Ce sprint pose donc les deux briques manquantes (clone effectif + loader YAML) avant tout élargissement du corpus (Sprint 14+).

## Epics

### Epic 47 — Corpus matériel reproductible
- Objectif : avoir les 4 projets CTF clonés à des SHA figés, avec ground truth vérifié.
- Stories :
  - [`S13.1` — Clonage + pinning SHA + vérification lignes (DSVW + pygoat uniquement)](stories/S13.1-clone-ctf-projects.md) — `En revue`
  - [`S13.3` — Audit code + réécriture YAML DVPWA + vulpy](stories/S13.3-audit-dvpwa-vulpy.md) — `À faire`

### Epic 48 — Ground truth réel branché dans H1
- Objectif : module Pydantic + loader + script d'évaluation qui consomme les YAML.
- Stories :
  - [`S13.2` — Loader YAML + nouveau `evaluate_real.py`](stories/S13.2-yaml-ground-truth-loader.md) — `En revue`

## Découverte 2026-05-12

Au cours de S13.1, il a été établi que les YAML `dvpwa.yaml` et `vulpy.yaml` initialement présents pointaient vers des structures de fichiers inexistantes dans le code réel cloné (et même dans tout l'historique git de vulpy pour la sous-arborescence `bad/<categorie>/`). S13.1 a donc été scopée à DSVW + pygoat ; la story dédiée **S13.3** prend en charge l'audit et la réécriture des YAML restants. S13.2 démarre sur les 2 projets disponibles (DSVW + pygoat) et intégrera DVPWA + vulpy une fois S13.3 livrée.

## Hors périmètre

- **H₂/H₃ sur ground truth réel** — sprint 16 (annotation humaine de status et exploitability).
- **Élargissement du corpus (VAmPI, DVGA, crAPI, Juice Shop, ...)** — sprints 14–15, conditionnés à la validation de ce sprint.
- **Modification de `simulate_run.py`** — on **conserve** le script comme démo d'infrastructure. Le vrai run vit dans un nouveau script.
- **Test des baselines SAST sur les vrais projets** — couvert dans S13.2 (réutilisation des wrappers existants).

## Bilan

À remplir en fin de sprint.
