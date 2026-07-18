# V40 — Corps de requête sans limite de taille

- **ID** : `V40-unbounded-body`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A05:2021 — Security Misconfiguration
- **CWE / CVE** : CWE-770
- **Sévérité** : medium
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Aucune limite sur la taille des requêtes entrantes.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/server.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
