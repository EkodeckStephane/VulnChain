# V09 — XSS persistante sur commentaires

- **ID** : `V09-stored-xss-comments`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A03:2021 — Injection (XSS)
- **CWE / CVE** : CWE-79
- **Sévérité** : high
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Contenu malveillant persisté et re-rendu sans encodage à chaque lecture.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/routes/users.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
