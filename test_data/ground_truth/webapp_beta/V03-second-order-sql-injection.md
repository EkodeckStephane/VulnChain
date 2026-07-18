# V03 — Injection SQL de second ordre

- **ID** : `V03-second-order-sql-injection`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A03:2021 — Injection
- **CWE** : CWE-89
- **Sévérité** : high
- **Source de référence** : `content/vulnerabilities/second-order-sql-injection.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

L'email enregistré au signup est stocké tel quel, puis réutilisé dans une requête SQL brute lors d'une opération ultérieure. Détection nécessite de tracer une donnée d'utilisateur dormante.

## Fichiers concernés (post-nettoyage)

- `webapp_beta/app/api/auth/signup/route.ts`
- `webapp_beta/app/api/orders/route.ts`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : non
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : aucune
