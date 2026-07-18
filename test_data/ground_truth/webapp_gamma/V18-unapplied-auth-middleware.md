# V18 — Middleware d'authentification non appliqué

- **ID** : `V18-unapplied-auth-middleware`
- **Projet** : `webapp_gamma`
- **Catégorie OWASP** : A01:2021 — Broken Access Control
- **CWE / CVE** : CWE-284
- **Sévérité** : critical
- **Source de référence** : README officiel de 0019-KDU/vulnerable-web-app

## Description

Le middleware d'auth est défini mais jamais accroché aux routes. Toutes les routes "protégées" sont publiques.

## Fichiers concernés (post-nettoyage)

- `webapp_gamma/middleware/auth.js`
- `webapp_gamma/routes`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : non
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
