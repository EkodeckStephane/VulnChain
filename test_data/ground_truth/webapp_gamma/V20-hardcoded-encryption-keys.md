# V20 — Clés de chiffrement en dur

- **ID** : `V20-hardcoded-encryption-keys`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE / CVE** : CWE-798
- **Sévérité** : critical
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Clé AES et IV stockés en clair dans le code.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/config/secrets.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
