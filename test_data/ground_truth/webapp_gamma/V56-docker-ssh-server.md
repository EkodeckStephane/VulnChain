# V56 — Serveur SSH dans le container

- **ID** : `V56-docker-ssh-server`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A05:2021 — Security Misconfiguration
- **CWE / CVE** : CWE-1188
- **Sévérité** : high
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

SSH installé et lancé dans le container.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/Dockerfile`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
