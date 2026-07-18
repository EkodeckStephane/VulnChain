# V04 — Injection de commande OS

- **ID** : `V04-os-command-injection`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A03:2021 — Injection
- **CWE / CVE** : CWE-78
- **Sévérité** : critical
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Endpoints `exec`/`ping`/`nslookup`/`traceroute` construisent des commandes shell à partir d'arguments utilisateur. RCE direct.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/routes/commands.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : aucune
