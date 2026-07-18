# V016 — Christmas Special

- **ID** : `V016-christmas-special-ch`
- **Clé challenge d'origine** : `christmasSpecialChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A03:2021 — Injection
- **CWE** : CWE-89/CWE-78/CWE-94 (selon variante)
- **Difficulté (juice-shop)** : 4/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Order the Christmas special offer of 2014.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/search.ts`
- `webapp_delta/data/datacreator.ts`

## Indices d'origine (challenge author)

  - Find out how the application handles unavailable products and try to find a loophole.
  - Find out how the application hides deleted products from its customers.
  - Try to craft an attack string that makes deleted products visible again.
  - You need to get the deleted product into your shopping cart and trigger the Checkout.
  - Neither of the above can be achieved through the application frontend and it might even require (half-)Blind SQL Injection.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
