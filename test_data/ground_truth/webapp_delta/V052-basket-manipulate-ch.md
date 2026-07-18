# V052 — Manipulate Basket

- **ID** : `V052-basket-manipulate-ch`
- **Clé challenge d'origine** : `basketManipulateChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A01:2021 — Broken Access Control
- **CWE** : CWE-285/CWE-639/CWE-862
- **Difficulté (juice-shop)** : 3/6
- **Sévérité estimée** : medium
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Put an additional product into another user's shopping basket.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/basket.ts`
- `webapp_delta/routes/basketItems.ts`

## Indices d'origine (challenge author)

  - Have an eye on the HTTP traffic while placing products in the shopping basket.
  - Adding more instances of the same product to someone else’s basket does not qualify as a solution. The same goes for stealing from someone else’s basket.
  - This challenge requires a bit more sophisticated tampering than others of the same ilk.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
