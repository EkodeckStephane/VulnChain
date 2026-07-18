# V22 — Tokens de reset prévisibles

- **ID** : `V22-predictable-reset-tokens`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE / CVE** : CWE-330
- **Sévérité** : high
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Le RNG faible produit des tokens devinables, exploitable via brute force.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/routes/crypto.js`
- `webapp_gamma/routes/auth.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : `V15`, `V21`
