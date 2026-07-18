# V059 — Outdated Allowlist

- **ID** : `V059-redirect-crypto-currency-ch`
- **Clé challenge d'origine** : `redirectCryptoCurrencyChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A10:2021 — Server-Side Request Forgery (variante)
- **CWE** : CWE-601
- **Difficulté (juice-shop)** : 1/6
- **Sévérité estimée** : low
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Let us redirect you to one of our crypto currency addresses which are not promoted any longer.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/redirect.ts`
- `webapp_delta/lib/insecurity.ts`

## Indices d'origine (challenge author)

  - When removing references to those addresses from the code the developers have been a bit sloppy.
  - More particular, they have been sloppy in a way that even the Angular Compiler was not able to clean up after them automatically.
  - It is of course not sufficient to just visit any of the crypto currency links directly to solve the challenge.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
