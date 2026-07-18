# V19 — Absence de rate-limiting sur login

- **ID** : `V19-brute-force-no-rate-limiting`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A07:2021 — Identification and Authentication Failures
- **CWE** : CWE-307
- **Sévérité** : high
- **Source de référence** : `content/vulnerabilities/brute-force-no-rate-limiting.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

Aucune limitation du nombre de tentatives par IP/compte. Bruteforce trivial.

## Fichiers concernés (post-nettoyage)

- `webapp_beta/app/api/auth/login/route.ts`
- `webapp_beta/middleware.ts`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
