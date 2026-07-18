# V37 — Prototype pollution via Lodash

- **ID** : `V37-prototype-pollution-lodash`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A08:2021 — Software and Data Integrity Failures
- **CWE / CVE** : CWE-1321
- **Sévérité** : high
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Merge récursif sans filtrage de prototype (CVE-2019-10744).

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/routes/users.js`
- `webapp_gamma/routes/api.js`
- `webapp_gamma/package.json`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : aucune
