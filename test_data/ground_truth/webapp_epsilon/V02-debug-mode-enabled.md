# V02 — Mode DEBUG activé

- **ID** : `V02-debug-mode-enabled`
- **Projet** : `webapp_epsilon`
- **Catégorie OWASP** : A05:2021 — Security Misconfiguration
- **CWE** : CWE-489 / CWE-209
- **Sévérité** : high
- **Source de référence** : audit manuel du code source (le README d'origine n'énumérait pas les vulnérabilités)

## Description

`DEBUG = True` expose les tracebacks complets, les valeurs de variables locales, les paramètres SQL, et la structure du projet à toute erreur HTTP 500. Combiné à `ALLOWED_HOSTS=['*']` (V03), tout attaquant peut provoquer une erreur et lire les détails sensibles.

## Fichiers concernés (post-nettoyage)

- `webapp_epsilon/config/settings.py`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : `V01`
