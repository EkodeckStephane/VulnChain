# V21 — Génération aléatoire non sécurisée

- **ID** : `V21-insecure-random`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE / CVE** : CWE-338
- **Sévérité** : medium
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

`Math.random()` utilisé pour générer des tokens de sécurité.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/routes/crypto.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
