# V01 — Injection SQL dans /api/orders/search

- **ID** : `V01-sql-injection`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A03:2021 — Injection
- **CWE** : CWE-89
- **Sévérité** : critical
- **Source de référence** : `content/vulnerabilities/sql-injection.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

Le filtre `status` du body est interpolé dans la requête `prisma.$queryRawUnsafe`. Permet `UNION SELECT` et contournement complet de la couche d'autorisation applicative.

## Fichiers concernés (post-nettoyage)

- `webapp_beta/app/api/orders/search/route.ts`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : aucune
