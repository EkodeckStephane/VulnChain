# V11 — Implémentation JWT non sécurisée

- **ID** : `V11-insecure-jwt`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE / CVE** : CWE-347
- **Sévérité** : critical
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Secret faible, acceptation de l'algorithme `none`, PII en claims.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/routes/auth.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : aucune
