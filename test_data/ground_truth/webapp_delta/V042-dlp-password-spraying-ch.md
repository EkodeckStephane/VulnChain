# V042 — Leaked Access Logs

- **ID** : `V042-dlp-password-spraying-ch`
- **Clé challenge d'origine** : `dlpPasswordSprayingChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A09:2021 — Security Logging and Monitoring Failures
- **CWE** : CWE-778
- **Difficulté (juice-shop)** : 5/6
- **Sévérité estimée** : high
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Dumpster dive the Internet for a leaked password and log in to the original user account it belongs to. (Creating a new account with the same password does not qualify as a solution.)

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/login.ts`

## Indices d'origine (challenge author)

  - As the challenge name implies, your task is to find some leaked access logs which happen to have a fairly common format.
  - A very popular help platform for developers might contain breadcrumbs towards solving this challenge.
  - The actual log file was copied & paste onto a platform often used to share data quickly with externals or even just internal peers.
  - Once you found and harvested the important piece of information from the log, you could employ a technique called Password Spraying to solve this challenge.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : oui
