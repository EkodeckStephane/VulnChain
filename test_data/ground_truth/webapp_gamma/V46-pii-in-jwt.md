# V46 — PII dans le payload JWT

- **ID** : `V46-pii-in-jwt`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE / CVE** : CWE-200
- **Sévérité** : high
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

SSN et numéros de cartes de crédit dans les claims JWT.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/routes/auth.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
