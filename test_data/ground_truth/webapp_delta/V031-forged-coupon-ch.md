# V031 — Forged Coupon

- **ID** : `V031-forged-coupon-ch`
- **Clé challenge d'origine** : `forgedCouponChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE** : CWE-310/CWE-327/CWE-338
- **Difficulté (juice-shop)** : 6/6
- **Sévérité estimée** : critical
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Forge a coupon code that gives you a discount of at least 80%.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/applyCoupon.ts`
- `webapp_delta/lib/insecurity.ts`

## Indices d'origine (challenge author)

  - Try either a) a knowledgeable brute force attack or b) reverse engineering or c) some research in the cloud.
  - One viable solution would be to reverse-engineer how coupon codes are generated and craft your own 80% coupon by using the same (or at least similar) implementation.
  - Another possible solution might be harvesting as many previous coupon as possible and look for patterns that might give you a leverage for a brute force attack.
  - If all else fails, you could still try to blindly brute force the coupon code field before checkout.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
