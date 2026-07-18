# V29 — Secret OAuth Google en dur

- **ID** : `V29-hardcoded-google-oauth`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE / CVE** : CWE-798
- **Sévérité** : high
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Credentials OAuth `GOCSPX-*` en clair.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/config/secrets.js`
- `webapp_gamma/.env`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
