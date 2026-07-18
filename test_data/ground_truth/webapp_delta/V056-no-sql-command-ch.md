# V056 — NoSQL DoS

- **ID** : `V056-no-sql-command-ch`
- **Clé challenge d'origine** : `noSqlCommandChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A03:2021 — Injection
- **CWE** : CWE-89/CWE-78/CWE-94 (selon variante)
- **Difficulté (juice-shop)** : 4/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Let the server sleep for some time. (It has done more than enough hard work for you)

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/likeProductReviews.ts`
- `webapp_delta/data/mongodb.ts`

## Indices d'origine (challenge author)

  - This challenge is essentially a stripped-down Denial of Service (DoS) attack.
  - As stated in the Architecture overview, OWASP Juice Shop uses a MongoDB derivate as its NoSQL database.
  - The categorization into the NoSQL Injection category totally gives away the expected attack vector for this challenge. Trying any others will not solve the challenge, even if they might yield the same result.
  - In particular, flooding the application with requests will not solve this challenge. That would probably just kill your server instance.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Denial_of_Service_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
