# V34 — Upload non restreint

- **ID** : `V34-unrestricted-file-upload`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A04:2021 — Insecure Design
- **CWE / CVE** : CWE-434
- **Sévérité** : critical
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Aucune validation MIME, extension, ou taille.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/routes/files.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : aucune
