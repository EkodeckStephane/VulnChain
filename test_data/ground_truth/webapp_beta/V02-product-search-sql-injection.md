# V02 — Injection SQL dans /api/products/search

- **ID** : `V02-product-search-sql-injection`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A03:2021 — Injection
- **CWE** : CWE-89
- **Sévérité** : critical
- **Source de référence** : `content/vulnerabilities/product-search-sql-injection.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

Paramètre `q` injecté dans une requête SQL brute. Surface d'attaque non authentifiée.

## Fichiers concernés (post-nettoyage)

- `webapp_beta/app/api/products/search/route.ts`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : aucune
