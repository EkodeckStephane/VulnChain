# V54 — Container exécuté en root

- **ID** : `V54-docker-run-as-root`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A05:2021 — Security Misconfiguration
- **CWE / CVE** : CWE-250
- **Sévérité** : high
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Aucune directive `USER`, processus en root.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/Dockerfile`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : aucune
