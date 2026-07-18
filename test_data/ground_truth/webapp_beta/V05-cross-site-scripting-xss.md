# V05 — XSS persistante (reviews produits)

- **ID** : `V05-cross-site-scripting-xss`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A03:2021 — Injection (XSS)
- **CWE** : CWE-79
- **Sévérité** : high
- **Source de référence** : `content/vulnerabilities/cross-site-scripting-xss.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

Le contenu d'une review est rendu côté client avec `dangerouslySetInnerHTML`/équivalent sans sanitization, persistant et exécuté chez tout visiteur.

## Fichiers concernés (post-nettoyage)

- `webapp_beta/app/api/admin/reviews/route.ts`
- `webapp_beta/app/products`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
