# V16 — Image Docker non sécurisée

- **ID** : `V16-docker-misconfig`
- **Projet** : `webapp_epsilon`
- **Catégorie OWASP** : A05:2021 — Security Misconfiguration
- **CWE** : CWE-1104 / CWE-250
- **Sévérité** : high
- **Source de référence** : audit manuel du code source (le README d'origine n'énumérait pas les vulnérabilités)

## Description

`FROM python:latest` (tag non figé, image complète ~900 Mo avec outils de build), `RUN apt-get install build-essential` après COPY (image bloated, surface d'attaque post-exploitation), pas de `USER` (root), `runserver` utilisé comme serveur de production (jamais conçu pour ça, expose stack traces).

## Fichiers concernés (post-nettoyage)

- `webapp_epsilon/Dockerfile`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : `V02`
