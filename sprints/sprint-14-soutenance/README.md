# Sprint 14 — Soutenance et bascule sur Google Colab

- Date de début : 2026-05-13
- Date de fin cible : 2026-05-20
- Objectif : **basculer toute l'expérimentation sur Google Colab** pour la suite du projet (jusqu'à la soutenance de juin) et permettre à l'encadrant (qui dispose uniquement d'un compte Google, pas de compte GitHub) d'accéder au notebook, d'exécuter les cellules et de commenter le travail. Le dossier `v2/` doit devenir un **bundle Drive auto-suffisant** : un seul dossier à uploader, contenant code + YAML ground truth + scripts orchestrateurs.

## Contexte

L'encadrant n'a pas de compte GitHub, donc :
- Pas de collaboration via repo privé GitHub.
- Pas d'ouverture directe depuis Colab → GitHub.

La voie retenue est **Google Drive partagé** :
- L'auteur dépose `v2/` dans un dossier Drive (`vulnchain_demo/`) et le partage avec l'email Google de l'encadrant en lecteur.
- L'encadrant ouvre le notebook depuis Drive avec « Ouvrir avec Colab », monte son Drive, et exécute.
- Les clés LLM sont gérées côté encadrant via **Colab Secrets** (l'auteur communique la clé hors-bande).

Par ailleurs, l'auteur a indiqué que **toutes les expérimentations à venir (S13.3, sprints 15+) passeront par Colab**. Le dossier `v2/` doit donc embarquer toutes les ressources hors-code dont les expérimentations dépendent — aujourd'hui réparties entre `data/ctf_projects/_ground_truth/` et `scripts/` à la racine du repo.

## Epics

### Epic 49 — Bundle Drive auto-suffisant
- Objectif : `v2/` contient tout ce qu'il faut pour lancer la démo N5 et `evaluate_real.py` sur Colab.
- Stories :
  - [`S14.1` — Notebook Colab accessible aux encadrants + bundle Drive](stories/S14.1-notebook-colab-encadrant.md) — `En revue`

## Hors périmètre

- **Refonte de l'arborescence racine** — le `tests/unit/` et `src/ground_truth.py` à la racine du repo (résidus pre-v2/) restent en place pour ne pas casser les tests legacy. Une copie des YAML/scripts est faite dans `v2/`, pas un déplacement.
- **Pack A / Pack B élargissement corpus** — sprints 15 et 16.
- **Soutenance physique (slides, vidéo, démo live)** — couvert dans un sprint ultérieur dédié.

## Bilan

À remplir en fin de sprint.
