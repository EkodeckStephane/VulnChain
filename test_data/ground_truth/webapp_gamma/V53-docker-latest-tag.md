# V53 — Image Docker `node:latest` non figée

- **ID** : `V53-docker-latest-tag`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A05:2021 — Security Misconfiguration
- **CWE / CVE** : CWE-1104
- **Sévérité** : medium
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Tag `latest` non déterministe, pas de digest pinné.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/Dockerfile`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
