# V028 — Expired Coupon

- **ID** : `V028-manipulate-clock-ch`
- **Clé challenge d'origine** : `manipulateClockChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A04:2021 — Insecure Design
- **CWE** : CWE-20
- **Difficulté (juice-shop)** : 4/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Successfully redeem an expired campaign coupon code.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/coupon.ts`
- `webapp_delta/models/basket.ts`

## Indices d'origine (challenge author)

  - Try to identify past special event or holiday campaigns of the shop first.
  - Look for clues about the past campaign or holiday event somewhere in the application.
  - Solving this challenge does not require actual time traveling.

## Mitigation officielle

*(aucune URL officielle)*

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
