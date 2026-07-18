# V55 — Secrets injectés via ARG (cachés dans les layers)

- **ID** : `V55-docker-secrets-in-args`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE / CVE** : CWE-538
- **Sévérité** : critical
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

ARG avec secrets persistent dans l'historique d'image.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/Dockerfile`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
