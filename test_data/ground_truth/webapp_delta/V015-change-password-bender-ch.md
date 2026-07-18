# V015 — Change Bender's Password

- **ID** : `V015-change-password-bender-ch`
- **Clé challenge d'origine** : `changePasswordBenderChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A07:2021 — Identification and Authentication Failures
- **CWE** : CWE-287/CWE-307/CWE-640
- **Difficulté (juice-shop)** : 5/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Change Bender's password into slurmCl4ssic without using SQL Injection or Forgot Password.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/changePassword.ts`

## Indices d'origine (challenge author)

  - In previous releases this challenge was wrongly accused of being based on CSRF.
  - It might also have been put into the Improper Input Validation category.
  - Bender’s current password is so strong that brute force, rainbow table or guessing attacks will probably not work.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
