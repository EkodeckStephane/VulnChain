# `v2/data/` — Ressources de données embarquées

Ce dossier contient les **ressources de données nécessaires aux expérimentations Colab** (Story S14.1, Sprint 14).

## Origine

Les fichiers ici sont une **copie** depuis la racine du repo :

| Chemin dans `v2/` | Source originale | Statut |
|---|---|---|
| `ctf_projects/_ground_truth/*.yaml` | `../../data/ctf_projects/_ground_truth/` | copie |
| `ctf_projects/README.md` | `../../data/ctf_projects/README.md` | copie |

## Pourquoi cette duplication ?

L'encadrant n'a pas de compte GitHub : la procédure de partage est donc **Google Drive partagé** (cf. [`../README_ENCADRANT.md`](../README_ENCADRANT.md)). Pour que l'auteur n'ait à uploader **qu'un seul dossier** (`v2/`), toutes les ressources hors-code consommées par les expérimentations doivent vivre sous `v2/`.

## Source de vérité

Tant qu'aucune story ne promeut `v2/` en source unique :
- **Source de vérité** : les fichiers à la racine du repo (`../../data/...`).
- **Cette copie** : à resynchroniser **manuellement** après chaque modification de la racine (typiquement : Story S13.3 qui réécrira `dvpwa.yaml` et `vulpy.yaml`).

```bash
# Resynchronisation depuis la racine du repo :
cp ../data/ctf_projects/_ground_truth/*.yaml v2/data/ctf_projects/_ground_truth/
```

## Sous-dossier `ctf_projects/cloned/` (non versionné)

À l'exécution, `scripts/fetch_ctf_projects.py` clone les 4 projets CTF sous `ctf_projects/cloned/{dsvw,pygoat,dvpwa,vulpy}/`. Ce sous-dossier n'est **pas versionné** : il est volumineux et régénérable à l'identique grâce au pinning des SHA dans `fetch_ctf_projects.py`.
