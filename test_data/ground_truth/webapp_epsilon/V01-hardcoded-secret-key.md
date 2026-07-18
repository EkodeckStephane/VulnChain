# V01 — Clé secrète Django en dur dans le code

- **ID** : `V01-hardcoded-secret-key`
- **Projet** : `webapp_epsilon`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE** : CWE-798
- **Sévérité** : critical
- **Source de référence** : audit manuel du code source (le README d'origine n'énumérait pas les vulnérabilités)

## Description

`SECRET_KEY` est codée en dur dans `settings.py`. Le préfixe `django-insecure-` confirme qu'il s'agit de la clé auto-générée de développement, jamais rotée. Combinée à V02 (DEBUG=True), elle permet la forge de tokens de session et l'exécution de code via le debugger Werkzeug-like de Django.

## Fichiers concernés (post-nettoyage)

- `webapp_epsilon/config/settings.py`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : `V02`
