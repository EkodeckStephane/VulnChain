# V10 — Hashage de mots de passe MD5 sans sel

- **ID** : `V10-weak-password-hashing-md5`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE / CVE** : CWE-327
- **Sévérité** : high
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

MD5 non salé pour stocker les mots de passe. Rainbow tables instantanés.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/routes/auth.js`
- `webapp_gamma/routes/crypto.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
