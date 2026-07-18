# V12 — BOLA sur /api/wishlists/[id]

- **ID** : `V12-broken-object-level-authorization`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A01:2021 — Broken Access Control
- **CWE** : CWE-639
- **Sévérité** : high
- **Source de référence** : `content/vulnerabilities/broken-object-level-authorization.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

Toute wishlist est accessible/modifiable par ID, indépendamment de son propriétaire.

## Fichiers concernés (post-nettoyage)

- `webapp_beta/app/api/wishlists/[id]/route.ts`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
