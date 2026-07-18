# V069 — Reset Bjoern's Password

- **ID** : `V069-reset-password-bjoern-ch`
- **Clé challenge d'origine** : `resetPasswordBjoernChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A07:2021 — Identification and Authentication Failures
- **CWE** : CWE-287/CWE-307/CWE-640
- **Difficulté (juice-shop)** : 5/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Reset the password of Bjoern's internal account via the <a href="/#/forgot-password">Forgot Password</a> mechanism with the original answer to his security question.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/resetPassword.ts`
- `webapp_delta/models/securityAnswer.ts`

## Indices d'origine (challenge author)

  - Nothing a little bit of Facebook stalking couldn't reveal. Might involve a historical twist.
  - Other than with his OWASP account, Bjoern was a bit less careless with his choice of security and answer to his internal account.
  - Bjoern chose to answer his chosen question truthfully but tried to make it harder for attackers by applying sort of a historical twist.
  - Again, hints to the answer to Bjoern’s question can be found by looking him up on the Internet.
  - Brute forcing the answer should be next to impossible.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Choosing_and_Using_Security_Questions_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Choosing_and_Using_Security_Questions_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
