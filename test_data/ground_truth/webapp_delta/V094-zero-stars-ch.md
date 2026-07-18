# V094 — Zero Stars

- **ID** : `V094-zero-stars-ch`
- **Clé challenge d'origine** : `zeroStarsChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A04:2021 — Insecure Design
- **CWE** : CWE-20
- **Difficulté (juice-shop)** : 1/6
- **Sévérité estimée** : low
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Give a devastating zero-star feedback to the store.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/createProductReviews.ts`
- `webapp_delta/frontend/src/app/contact/`

## Indices d'origine (challenge author)

  - Before you invest time bypassing the API, you might want to play around with the UI a bit.

## Mitigation officielle

*(aucune URL officielle)*

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
