# V08 — XSS réfléchie sur commentaires

- **ID** : `V08-reflected-xss-comments`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A03:2021 — Injection (XSS)
- **CWE / CVE** : CWE-79
- **Sévérité** : medium
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Paramètres de query rendus dans la réponse sans encodage.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/routes/users.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
