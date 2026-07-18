# V45 — Endpoint debug exposant tous les secrets

- **ID** : `V45-debug-endpoint-secrets`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A05:2021 — Security Misconfiguration
- **CWE / CVE** : CWE-215
- **Sévérité** : critical
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Endpoint administratif leak la configuration sensible.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/routes/api.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
