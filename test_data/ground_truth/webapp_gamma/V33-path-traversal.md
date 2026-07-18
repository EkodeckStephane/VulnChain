# V33 — Path traversal (lecture/écriture/suppression)

- **ID** : `V33-path-traversal`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A01:2021 — Broken Access Control
- **CWE / CVE** : CWE-22
- **Sévérité** : critical
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Séquences `../` permettent l'évasion du répertoire intended.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/routes/files.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : aucune
