# V16 — Insecure Direct Object Reference

- **ID** : `V16-idor`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A01:2021 — Broken Access Control
- **CWE / CVE** : CWE-639
- **Sévérité** : high
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Les IDs utilisateur dans les URLs permettent d'accéder aux enregistrements d'autres comptes.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/routes/users.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
