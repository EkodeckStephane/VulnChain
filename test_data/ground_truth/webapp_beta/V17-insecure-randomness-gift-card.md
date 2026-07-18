# V17 — Génération de codes cartes-cadeaux non sûre

- **ID** : `V17-insecure-randomness-gift-card`
- **Projet** : `webapp_beta`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE** : CWE-338
- **Sévérité** : medium
- **Source de référence** : `content/vulnerabilities/insecure-randomness-gift-card.md` (oss-oopssec-store, supprimé lors du nettoyage)

## Description

Codes cartes-cadeaux générés via `Math.random()` au lieu de `crypto.randomBytes()`. Prévisibles à partir de quelques codes observés.

## Fichiers concernés (post-nettoyage)

- `webapp_beta/lib/gift-card.ts`
- `webapp_beta/app/api/gift-cards/route.ts`

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
- **Chaîne avec** : aucune
