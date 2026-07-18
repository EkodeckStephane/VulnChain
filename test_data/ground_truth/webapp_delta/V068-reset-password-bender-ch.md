# V068 — Reset Bender's Password

- **ID** : `V068-reset-password-bender-ch`
- **Clé challenge d'origine** : `resetPasswordBenderChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A07:2021 — Identification and Authentication Failures
- **CWE** : CWE-287/CWE-307/CWE-640
- **Difficulté (juice-shop)** : 4/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Reset Bender's password via the <a href="/#/forgot-password">Forgot Password</a> mechanism with the original answer to his security question.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/resetPassword.ts`
- `webapp_delta/models/securityAnswer.ts`

## Indices d'origine (challenge author)

  - If you have no idea who Bender is, please put down this book right now and watch the first episodes of Futurama before you come back.
  - Unexpectedly, Bender also chose to answer his chosen question truthfully.
  - Hints to the answer to Bender’s question can be found in publicly available information on the Internet.
  - If a seemingly correct answer is not accepted, you might just need to try some alternative spelling.
  - Brute forcing the answer should be next to impossible.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Choosing_and_Using_Security_Questions_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Choosing_and_Using_Security_Questions_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
