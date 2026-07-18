# V08 — Chaîne CSRF → takeover de profil

- **ID** : `V08-csrf-profile-takeover-chain`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A01:2021 — Broken Access Control
- **CWE** : CWE-352
- **Sévérité** : critical
- **Source de référence** : `content/vulnerabilities/csrf-profile-takeover-chain.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

Chaîne d'exploitation : CSRF (V07) → modification email victime → reset-password vers email attaquant → prise de contrôle complète.

## Fichiers concernés (post-nettoyage)

- `webapp_beta/app/api/user/profile/route.ts`
- `webapp_beta/app/api/auth/reset-password/route.ts`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : non
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
- **Chaîne avec** : `V06`, `V07`
