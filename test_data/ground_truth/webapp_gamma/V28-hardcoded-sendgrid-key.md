# V28 — Clé SendGrid en dur

- **ID** : `V28-hardcoded-sendgrid-key`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE / CVE** : CWE-798
- **Sévérité** : medium
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Clé d'email SendGrid `SG.*` exposée.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/config/secrets.js`
- `webapp_gamma/.env`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
