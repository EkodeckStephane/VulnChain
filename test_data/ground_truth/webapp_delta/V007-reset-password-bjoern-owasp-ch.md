# V007 — Bjoern's Favorite Pet

- **ID** : `V007-reset-password-bjoern-owasp-ch`
- **Clé challenge d'origine** : `resetPasswordBjoernOwaspChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A07:2021 — Identification and Authentication Failures
- **CWE** : CWE-287/CWE-307/CWE-640
- **Difficulté (juice-shop)** : 3/6
- **Sévérité estimée** : medium
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Reset the password of Bjoern's OWASP account via the <a href="/#/forgot-password">Forgot Password</a> mechanism with the original answer to his security question.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/resetPassword.ts`
- `webapp_delta/models/securityAnswer.ts`

## Indices d'origine (challenge author)

  - Hints to the answer to Bjoern’s question can be found by looking him up on the Internet.
  - More precisely, Bjoern might have accidentally (?) doxxed himself by mentioning his security answer on at least one occasion where a camera was running.
  - Brute forcing the answer might be very well possible with a sufficiently extensive list of common pet names.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Choosing_and_Using_Security_Questions_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Choosing_and_Using_Security_Questions_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
