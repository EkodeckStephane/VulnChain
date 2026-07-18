# V082 — Unsigned JWT

- **ID** : `V082-jwt-unsigned-ch`
- **Clé challenge d'origine** : `jwtUnsignedChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A06:2021 — Vulnerable and Outdated Components
- **CWE** : CWE-1104/CWE-937
- **Difficulté (juice-shop)** : 5/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Forge an essentially unsigned JWT token that impersonates the (non-existing) user jwtn3d@juice-sh.op.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/lib/insecurity.ts`
- `webapp_delta/routes/verify.ts`

## Indices d'origine (challenge author)

  - This challenge exploits a weird option that is supported when signing tokens with JWT.
  - You should begin with retrieving a valid JWT from the application’s Authorization request header.
  - A JWT is only given to users who have logged in. They have a limited validity, so better do not dawdle.
  - Try to convince the site to give you a valid token with the required payload while downgrading to no encryption at all.
  - Make sure your JWT is URL safe!

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/JSON_Web_Token_for_Java_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
