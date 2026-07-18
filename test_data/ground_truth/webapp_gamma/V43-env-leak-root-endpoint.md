# V43 — Variables d'env exposées via endpoint racine

- **ID** : `V43-env-leak-root-endpoint`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A05:2021 — Security Misconfiguration
- **CWE / CVE** : CWE-200
- **Sévérité** : high
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Configuration applicative exposée via une route HTTP.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/server.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
