# V02 — Injection SQL sur recherche utilisateurs

- **ID** : `V02-sql-injection-search`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A03:2021 — Injection
- **CWE / CVE** : CWE-89
- **Sévérité** : critical
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Paramètres de recherche concaténés sans échappement dans la requête SQL.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/routes/users.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
