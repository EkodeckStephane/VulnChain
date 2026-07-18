# V085 — User Credentials

- **ID** : `V085-union-sql-injection-ch`
- **Clé challenge d'origine** : `unionSqlInjectionChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A03:2021 — Injection
- **CWE** : CWE-89/CWE-78/CWE-94 (selon variante)
- **Difficulté (juice-shop)** : 4/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Retrieve a list of all user credentials via SQL Injection.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/search.ts`
- `webapp_delta/routes/login.ts`

## Indices d'origine (challenge author)

  - Gather information on where user data is stored and how it is addressed. Then craft a corresponding UNION SELECT attack.
  - Try to find an endpoint where you can influence data being retrieved from the server.
  - Craft a UNION SELECT attack string to join data from another table into the original result.
  - You might have to tackle some query syntax issues step-by-step, basically hopping from one error to the next
  - As with "Order the Christmas special offer of 2014" and "Exfiltrate the entire DB schema definition via SQL Injection" this cannot be achieved through the application frontend.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
