# V08 — Liste publique de bands sans authentification

- **ID** : `V08-no-authentication-on-list`
- **Projet** : `webapp_epsilon`
- **Catégorie OWASP** : A01:2021 — Broken Access Control
- **CWE** : CWE-306
- **Sévérité** : medium
- **Source de référence** : audit manuel du code source (le README d'origine n'énumérait pas les vulnérabilités)

## Description

`band_list` n'exige aucune authentification. Permet l'énumération de tous les groupes et de leurs identifiants numériques, qui sont ensuite utilisés pour V07.

## Fichiers concernés (post-nettoyage)

- `webapp_epsilon/musicians/views.py`
- `webapp_epsilon/musicians/templates/band_list.html`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : `V07`
