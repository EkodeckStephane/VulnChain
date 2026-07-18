# V01 — Injection SQL sur /login

- **ID** : `V01-sql-injection-login`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A03:2021 — Injection
- **CWE / CVE** : CWE-89
- **Sévérité** : critical
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Concaténation directe de `username` et `password` dans une requête SQL d'authentification.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/routes/auth.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
