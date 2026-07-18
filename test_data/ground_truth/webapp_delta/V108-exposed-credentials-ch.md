# V108 — Exposed credentials

- **ID** : `V108-exposed-credentials-ch`
- **Clé challenge d'origine** : `exposedCredentialsChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE** : CWE-200/CWE-312
- **Difficulté (juice-shop)** : 2/6
- **Sévérité estimée** : low
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

A developer was careless with hardcoding unused, but still valid credentials for a testing account on the client-side.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/frontend/src/main.ts`
- `webapp_delta/frontend/src/app/`

## Indices d'origine (challenge author)

  - Have a look at the client-side code in the dev console.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
