# V021 — Database Schema

- **ID** : `V021-db-schema-ch`
- **Clé challenge d'origine** : `dbSchemaChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A03:2021 — Injection
- **CWE** : CWE-89/CWE-78/CWE-94 (selon variante)
- **Difficulté (juice-shop)** : 3/6
- **Sévérité estimée** : medium
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Exfiltrate the entire DB schema definition via SQL Injection.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/search.ts`

## Indices d'origine (challenge author)

  - Find out where this information could come from. Then craft an attack string against an endpoint that offers an unnecessary way to filter data.
  - Find out which database system is in use and where it would usually store its schema definitions.
  - Craft a UNION SELECT attack string to join the relevant data from any such identified system table into the original result.
  - You might have to tackle some query syntax issues step-by-step, basically hopping from one error to the next.
  - As with "Order the Christmas special offer of 2014" this cannot be achieved through the application frontend.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
