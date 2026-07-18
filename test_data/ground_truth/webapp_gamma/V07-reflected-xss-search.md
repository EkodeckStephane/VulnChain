# V07 — XSS réfléchie sur recherche

- **ID** : `V07-reflected-xss-search`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A03:2021 — Injection (XSS)
- **CWE / CVE** : CWE-79
- **Sévérité** : high
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Input utilisateur renvoyé dans la réponse sans encodage HTML.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/routes/users.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
