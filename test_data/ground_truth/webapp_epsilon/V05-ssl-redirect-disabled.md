# V05 — SECURE_SSL_REDIRECT explicitement désactivé

- **ID** : `V05-ssl-redirect-disabled`
- **Projet** : `webapp_epsilon`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE** : CWE-319
- **Sévérité** : medium
- **Source de référence** : audit manuel du code source (le README d'origine n'énumérait pas les vulnérabilités)

## Description

`SECURE_SSL_REDIRECT = False` désactive la redirection HTTP → HTTPS. Combiné à l'absence de HSTS, de cookies `Secure` et de `SESSION_COOKIE_SECURE`, expose les credentials et tokens de session en clair sur le réseau.

## Fichiers concernés (post-nettoyage)

- `webapp_epsilon/config/settings.py`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
