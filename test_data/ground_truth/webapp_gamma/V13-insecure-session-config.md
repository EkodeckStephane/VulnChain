# V13 — Configuration de session faible

- **ID** : `V13-insecure-session-config`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A07:2021 — Identification and Authentication Failures
- **CWE / CVE** : CWE-614
- **Sévérité** : high
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Cookies de session sans `secure`/`httpOnly`/`sameSite`, secret de session faible.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/server.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
