# V35 — Listing de répertoire arbitraire

- **ID** : `V35-directory-listing`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A01:2021 — Broken Access Control
- **CWE / CVE** : CWE-552
- **Sévérité** : medium
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Paramètre directory non validé expose la structure du système de fichiers.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/routes/files.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
