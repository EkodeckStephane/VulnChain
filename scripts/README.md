# `v2/scripts/` — Scripts orchestrateurs embarqués

Ce dossier contient les scripts CLI consommés par les **expérimentations Colab** (Story S14.1, Sprint 14).

## Contenu

| Script | Rôle | Source originale |
|---|---|---|
| `fetch_ctf_projects.py` | Clone les 4 projets CTF (DSVW, pygoat, DVPWA, vulpy) à des SHA pinned, dans `v2/data/ctf_projects/cloned/`. | `../../scripts/fetch_ctf_projects.py` |
| `verify_ground_truth_lines.py` | Vérifie heuristiquement que les lignes annotées dans les YAML ground truth pointent vers du code réel. | `../../scripts/verify_ground_truth_lines.py` |
| `evaluate_real.py` | Exécute les 4 baselines (SAST, C₂, C₃, VulnChain) sur les projets clonés, match contre les YAML ground truth réels et persiste `simulation_run/results/metrics_summary_real.json`. | `../../scripts/evaluate_real.py` (1 ligne diffère : `sys.path` pointe vers `ROOT / "src"` ici, vs `ROOT / "v2" / "src"` là-bas) |

## Pourquoi cette duplication ?

L'encadrant n'a pas de compte GitHub : la procédure de partage est donc **Google Drive partagé** (cf. [`../README_ENCADRANT.md`](../README_ENCADRANT.md)). Pour que l'auteur n'ait à uploader qu'un seul dossier (`v2/`), tous les scripts orchestrateurs consommés par les expérimentations doivent vivre sous `v2/`.

## Source de vérité

- **Source de vérité** : la racine du repo (`../../scripts/`), pour ne pas casser les tests legacy `../../tests/unit/test_fetch_ctf_projects.py`.
- **Cette copie** : à resynchroniser manuellement après chaque modification (en gardant la différence de `sys.path` dans `evaluate_real.py`).

## Usage typique depuis `v2/`

```bash
# 1. Cloner les 4 projets CTF (5–10 min, ~50 MB)
python scripts/fetch_ctf_projects.py --clone-dir data/ctf_projects/cloned/

# 2. Vérifier les lignes des YAML ground truth (lecture seule)
python scripts/verify_ground_truth_lines.py

# 3. Lancer l'évaluation H1 réelle (nécessite une clé LLM)
set -a && source .env && set +a   # ou via Colab Secrets si Colab
python scripts/evaluate_real.py --projects dsvw pygoat
```
