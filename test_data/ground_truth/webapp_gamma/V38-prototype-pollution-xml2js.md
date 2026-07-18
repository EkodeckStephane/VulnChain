# V38 — Prototype pollution via xml2js

- **ID** : `V38-prototype-pollution-xml2js`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A08:2021 — Software and Data Integrity Failures
- **CWE / CVE** : CWE-1321
- **Sévérité** : high
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Parsing XML crée des objets pollutables (CVE-2023-0842).

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/routes/api.js`
- `webapp_gamma/package.json`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
