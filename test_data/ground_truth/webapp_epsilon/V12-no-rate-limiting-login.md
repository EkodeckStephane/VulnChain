# V12 — Absence de rate-limiting sur le login

- **ID** : `V12-no-rate-limiting-login`
- **Projet** : `webapp_epsilon`
- **Catégorie OWASP** : A07:2021 — Identification and Authentication Failures
- **CWE** : CWE-307
- **Sévérité** : high
- **Source de référence** : audit manuel du code source (le README d'origine n'énumérait pas les vulnérabilités)

## Description

Aucun import de `django-ratelimit`, `django-axes` ou équivalent. La vue `login_view` accepte un nombre illimité de tentatives par IP/utilisateur. Combiné à V04 (politique faible), un bruteforce de 4 millions de combinaisons (10^min_length×6) est trivial.

## Fichiers concernés (post-nettoyage)

- `webapp_epsilon/musicians/views.py`
- `webapp_epsilon/musicians/urls.py`
- `webapp_epsilon/config/settings.py`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
