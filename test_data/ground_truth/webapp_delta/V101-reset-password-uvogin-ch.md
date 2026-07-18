# V101 — Reset Uvogin's Password

- **ID** : `V101-reset-password-uvogin-ch`
- **Clé challenge d'origine** : `resetPasswordUvoginChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A02:2021 — Cryptographic Failures
- **CWE** : CWE-200/CWE-312
- **Difficulté (juice-shop)** : 4/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Reset Uvogin's password via the <a href="/#/forgot-password">Forgot Password</a> mechanism with the original answer to his security question.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/resetPassword.ts`
- `webapp_delta/models/securityAnswer.ts`

## Indices d'origine (challenge author)

  - You might have to do some OSINT on his social media personas to find out his honest answer to the security question.
  - People often reuse aliases online. You might be able to find something by looking online for Uvogin’s name or slight variations of it based on his unique writing habits.
  - You might be able to find some existing OSINT tools to help you in this investigation.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Choosing_and_Using_Security_Questions_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Choosing_and_Using_Security_Questions_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
