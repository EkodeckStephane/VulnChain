# V06 — Cookies de session sans flags de sécurité

- **ID** : `V06-missing-secure-cookie-flags`
- **Projet** : `webapp_epsilon`
- **Catégorie OWASP** : A07:2021 — Identification and Authentication Failures
- **CWE** : CWE-614 / CWE-1004
- **Sévérité** : medium
- **Source de référence** : audit manuel du code source (le README d'origine n'énumérait pas les vulnérabilités)

## Description

Aucune configuration de `SESSION_COOKIE_SECURE`, `SESSION_COOKIE_HTTPONLY`, `SESSION_COOKIE_SAMESITE`, `CSRF_COOKIE_SECURE`. Les valeurs par défaut Django sont laxistes (notamment `SameSite=Lax`).

## Fichiers concernés (post-nettoyage)

- `webapp_epsilon/config/settings.py`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
