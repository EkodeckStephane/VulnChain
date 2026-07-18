# V081 — Two Factor Authentication

- **ID** : `V081-two-factor-auth-unsafe-secret-storage-ch`
- **Clé challenge d'origine** : `twoFactorAuthUnsafeSecretStorageChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A07:2021 — Identification and Authentication Failures
- **CWE** : CWE-287/CWE-307/CWE-640
- **Difficulté (juice-shop)** : 5/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Solve the 2FA challenge for user "wurstbrot". (Disabling, bypassing or overwriting his 2FA settings does not count as a solution)

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/2fa.ts`
- `webapp_delta/models/user.ts`

## Indices d'origine (challenge author)

  - The 2FA implementation requires to store a secret for every user. You will need to find a way to access this secret in order to solve this challenge.
  - As always, first learn how the feature under attack is used and behaves under normal conditions.
  - Make sure you understand how 2FA with TOTP (time-based one-time password) works and which part of it is the critically sensitive one.
  - Solving the challenge "Retrieve a list of all user credentials via SQL Injection" before tackling this one will definitely help. But it will not carry you all the way.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
