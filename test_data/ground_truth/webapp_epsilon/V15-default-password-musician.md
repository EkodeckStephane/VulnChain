# V15 — Mot de passe par défaut pour le musicien seed

- **ID** : `V15-default-password-musician`
- **Projet** : `webapp_epsilon`
- **Catégorie OWASP** : A07:2021 — Identification and Authentication Failures
- **CWE** : CWE-798
- **Sévérité** : high
- **Source de référence** : audit manuel du code source (le README d'origine n'énumérait pas les vulnérabilités)

## Description

Le musicien créé en seed a le mot de passe `your_password` (placeholder évident). Compte fonctionnel avec credentials publics dans le code source.

## Fichiers concernés (post-nettoyage)

- `webapp_epsilon/musicians/management/commands/seed_db.py`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
