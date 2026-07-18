# V36 — Désérialisation non sécurisée (RCE via node-serialize)

- **ID** : `V36-insecure-deserialization-rce`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A08:2021 — Software and Data Integrity Failures
- **CWE / CVE** : CWE-502
- **Sévérité** : critical
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

`node-serialize` (CVE-2017-5941) permet l'exécution arbitraire de code à la désérialisation.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/routes/api.js`
- `webapp_gamma/package.json`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : aucune
