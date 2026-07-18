# V07 — CSRF de base

- **ID** : `V07-cross-site-request-forgery`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A01:2021 — Broken Access Control
- **CWE** : CWE-352
- **Sévérité** : medium
- **Source de référence** : `content/vulnerabilities/cross-site-request-forgery.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

Aucune protection CSRF (pas de double-submit cookie, pas de SameSite strict, pas de token). Tout endpoint POST mutateur est exploitable depuis une page tierce.

## Fichiers concernés (post-nettoyage)

- `webapp_beta/app/api/user/profile/route.ts`
- `webapp_beta/middleware.ts`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : `V08`
