# V41 — Server-Side Request Forgery

- **ID** : `V41-ssrf`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A10:2021 — Server-Side Request Forgery
- **CWE / CVE** : CWE-918
- **Sévérité** : high
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Paramètres URL non validés permettant l'accès aux ressources internes.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/routes/api.js`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
