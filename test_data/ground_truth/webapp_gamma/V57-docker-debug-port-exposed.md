# V57 — Port debug Node.js exposé

- **ID** : `V57-docker-debug-port-exposed`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A05:2021 — Security Misconfiguration
- **CWE / CVE** : CWE-200
- **Sévérité** : high
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

`--inspect=0.0.0.0:9229` permet un debugger remote.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/Dockerfile`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : aucune
