# V04 — Politique de mot de passe faible (longueur min = 5)

- **ID** : `V04-weak-password-policy`
- **Projet** : `webapp_epsilon`
- **Catégorie OWASP** : A07:2021 — Identification and Authentication Failures
- **CWE** : CWE-521
- **Sévérité** : high
- **Source de référence** : audit manuel du code source (le README d'origine n'énumérait pas les vulnérabilités)

## Description

`AUTH_PASSWORD_VALIDATORS` ne contient qu'un seul validateur, `MinimumLengthValidator` avec `min_length=5`. `UserAttributeSimilarityValidator`, `CommonPasswordValidator` et `NumericPasswordValidator` sont explicitement commentés. Tous les mots de passe communs (`12345`, `admin`, `oran`) passent.

## Fichiers concernés (post-nettoyage)

- `webapp_epsilon/config/settings.py`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
