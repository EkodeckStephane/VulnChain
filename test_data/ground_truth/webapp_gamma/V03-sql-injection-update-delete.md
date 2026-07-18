# V03 — Injection SQL sur update/delete

- **ID** : `V03-sql-injection-update-delete`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A03:2021 — Injection
- **CWE / CVE** : CWE-89
- **Sévérité** : high
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Construction SQL par concaténation pour les opérations de modification de données.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/routes/users.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
