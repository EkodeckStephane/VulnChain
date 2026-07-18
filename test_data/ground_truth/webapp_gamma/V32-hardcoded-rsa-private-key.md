# V32 — Clé privée RSA SSH en dur

- **ID** : `V32-hardcoded-rsa-private-key`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE / CVE** : CWE-798
- **Sévérité** : critical
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Clé privée RSA au format PEM intégrée au dépôt.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/config/secrets.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
