# V033 — Forged Review

- **ID** : `V033-forged-review-ch`
- **Clé challenge d'origine** : `forgedReviewChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A01:2021 — Broken Access Control
- **CWE** : CWE-285/CWE-639/CWE-862
- **Difficulté (juice-shop)** : 3/6
- **Sévérité estimée** : medium
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Post a product review as another user or edit any user's existing review.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/createProductReviews.ts`
- `webapp_delta/routes/updateProductReviews.ts`

## Indices d'origine (challenge author)

  - Observe the flow of product review posting and editing and see if you can exploit it.
  - This challenge can be solved by using developers tool of your browser or with tools like postman.
  - Analyze the form used for review submission and try to find a leverage point.
  - This challenge is pretty similar to "Post some feedback in another user’s name" challenge.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
