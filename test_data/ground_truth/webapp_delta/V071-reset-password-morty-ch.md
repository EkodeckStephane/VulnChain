# V071 — Reset Morty's Password

- **ID** : `V071-reset-password-morty-ch`
- **Clé challenge d'origine** : `resetPasswordMortyChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A07:2021 — Identification and Authentication Failures
- **CWE** : CWE-307
- **Difficulté (juice-shop)** : 5/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Reset Morty's password via the <a href="/#/forgot-password">Forgot Password</a> mechanism with his obfuscated answer to his security question.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/resetPassword.ts`
- `webapp_delta/models/securityAnswer.ts`

## Indices d'origine (challenge author)

  - Finding out who Morty actually is, will help to reduce the solution space.
  - You can assume that Morty answered his security question truthfully but employed some obfuscation to make it more secure.
  - Morty’s answer is less than 10 characters long and does not include any special characters.
  - Unfortunately, Forgot your password? is protected by a rate limiting mechanism that prevents brute forcing. You need to beat this somehow.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Forgot_Password_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
