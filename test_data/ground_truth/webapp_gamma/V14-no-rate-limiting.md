# V14 — Absence de rate-limiting / protection bruteforce

- **ID** : `V14-no-rate-limiting`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A07:2021 — Identification and Authentication Failures
- **CWE / CVE** : CWE-307
- **Sévérité** : high
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Aucune limite sur le nombre de tentatives de login.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/server.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
