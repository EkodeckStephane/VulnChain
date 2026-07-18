# V058 — NoSQL Manipulation

- **ID** : `V058-no-sql-reviews-ch`
- **Clé challenge d'origine** : `noSqlReviewsChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A03:2021 — Injection
- **CWE** : CWE-89/CWE-78/CWE-94 (selon variante)
- **Difficulté (juice-shop)** : 4/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Update multiple product reviews at the same time.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/updateProductReviews.ts`
- `webapp_delta/data/mongodb.ts`

## Indices d'origine (challenge author)

  - Take a close look on how the equivalent of UPDATE-statements in MongoDB work.
  - This challenge requires another classic Injection attack.
  - It is also worth looking into how Query Operators work in MongoDB.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
