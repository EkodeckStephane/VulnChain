# V19 — Algorithmes cryptographiques faibles

- **ID** : `V19-weak-crypto-algorithms`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE / CVE** : CWE-327
- **Sévérité** : high
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Utilisation de MD5, SHA-1, AES-ECB.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/routes/crypto.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
