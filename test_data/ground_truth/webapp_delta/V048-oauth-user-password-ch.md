# V048 — Login Bjoern

- **ID** : `V048-oauth-user-password-ch`
- **Clé challenge d'origine** : `oauthUserPasswordChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A07:2021 — Identification and Authentication Failures
- **CWE** : CWE-287/CWE-307/CWE-640
- **Difficulté (juice-shop)** : 4/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Log in with Bjoern's Gmail account without previously changing his password, applying SQL Injection, or hacking his Google account.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/login.ts`
- `webapp_delta/frontend/src/app/oauth/`

## Indices d'origine (challenge author)

  - The security flaw behind this challenge is 100% OWASP Juice Shop's fault and 0% Google's.
  - One way to light up this challenge in green on the score board, is to be Bjoern Kimminich. In that case, just log in with your Google account to automatically solve this challenge! Congratulations!
  - Most likely you are not Bjoern Kimminich, so instead you might want to take detailed look into how the OAuth login with Google is implemented.
  - It could bring you some insight to register with your own Google account and analyze closely what happens behind the scenes.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
