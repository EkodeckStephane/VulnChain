# V057 — NoSQL Exfiltration

- **ID** : `V057-no-sql-orders-ch`
- **Clé challenge d'origine** : `noSqlOrdersChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A03:2021 — Injection
- **CWE** : CWE-89/CWE-78/CWE-94 (selon variante)
- **Difficulté (juice-shop)** : 5/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

All your orders are belong to us! Even the ones which don't.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/order.ts`
- `webapp_delta/data/mongodb.ts`

## Indices d'origine (challenge author)

  - Take a close look on how the $where query operator works in MongoDB.
  - This challenge requires a classic Injection attack.
  - Find an API endpoint with the intent of delivering a single order to the user and work with that.
  - Reading up on how MongoDB queries work is really helpful here.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Injection_Prevention_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
