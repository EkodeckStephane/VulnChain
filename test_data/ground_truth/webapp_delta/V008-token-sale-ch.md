# V008 — Blockchain Hype

- **ID** : `V008-token-sale-ch`
- **Clé challenge d'origine** : `tokenSaleChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A04:2021 — Insecure Design
- **CWE** : CWE-656
- **Difficulté (juice-shop)** : 5/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Learn about the Token Sale before its official announcement.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/frontend/src/app/app.routing.ts`

## Indices d'origine (challenge author)

  - The developers truly believe in "Security through Obscurity" over actual access restrictions.
  - Guessing or brute forcing the URL of the token sale page is very unlikely to succeed.
  - You should closely investigate the place where all paths within the application are defined.
  - Beating the employed obfuscation mechanism manually will take some time. Maybe there is an easier way to undo it?

## Mitigation officielle

*(aucune URL officielle)*

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
