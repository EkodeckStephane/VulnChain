# V04 — Injection SQL via header X-Forwarded-For

- **ID** : `V04-x-forwarded-for-sql-injection`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A03:2021 — Injection
- **CWE** : CWE-89
- **Sévérité** : high
- **Source de référence** : `content/vulnerabilities/x-forwarded-for-sql-injection.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

L'IP du client (lue depuis le header `X-Forwarded-For` non assaini) est utilisée dans une requête SQL brute du module de tracking.

## Fichiers concernés (post-nettoyage)

- `webapp_beta/app/api/tracking/route.ts`
- `webapp_beta/middleware.ts`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : non
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
