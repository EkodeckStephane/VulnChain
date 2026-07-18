# V42 — Traces de stack dans les erreurs

- **ID** : `V42-stack-trace-exposure`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A05:2021 — Security Misconfiguration
- **CWE / CVE** : CWE-209
- **Sévérité** : medium
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Messages d'erreur détaillés exposent les chemins et versions.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/server.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
