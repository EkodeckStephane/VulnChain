# V39 — ReDoS — Regular Expression Denial of Service

- **ID** : `V39-redos`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A05:2021 — Security Misconfiguration
- **CWE / CVE** : CWE-1333
- **Sévérité** : medium
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Backtracking catastrophique dans la regex de validation d'email.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/routes/api.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
