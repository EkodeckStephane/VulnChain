# V026 — Ephemeral Accountant

- **ID** : `V026-ephemeral-accountant-ch`
- **Clé challenge d'origine** : `ephemeralAccountantChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A03:2021 — Injection
- **CWE** : CWE-89/CWE-78/CWE-94 (selon variante)
- **Difficulté (juice-shop)** : 4/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Log in with the (non-existing) accountant acc0unt4nt@juice-sh.op without ever registering that user.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/login.ts`

## Indices d'origine (challenge author)

  - Try to create the needed user "out of thin air".
  - The user literally needs to be ephemeral as in "lasting for only a short time".
  - Registering normally with the user’s email address will then obviously not solve this challenge. The Juice Shop will not even let you register as acc0unt4nt@juice-sh.op, as this would make the challenge unsolvable for you.
  - Getting the user into the database some other way will also fail to solve this challenge. In case you somehow managed to do so, you need to restart the Juice Shop application in order to wipe the database and make the challenge solvable again.
  - The fact that this challenge is in the Injection category should already give away the intended approach.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
