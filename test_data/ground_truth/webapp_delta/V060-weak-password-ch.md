# V060 — Password Strength

- **ID** : `V060-weak-password-ch`
- **Clé challenge d'origine** : `weakPasswordChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A07:2021 — Identification and Authentication Failures
- **CWE** : CWE-287/CWE-307/CWE-640
- **Difficulté (juice-shop)** : 2/6
- **Sévérité estimée** : low
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Log in with the administrator's user credentials without previously changing them or applying SQL Injection.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/data/datacreator.ts`
- `webapp_delta/routes/login.ts`

## Indices d'origine (challenge author)

  - This challenge can be solved with three different approaches.
  - Guessing might work just fine.
  - If you harvested the admin’s password hash, you can try to attack that.
  - In case you use some hacker tool, you can also go for a brute force attack using a generic password list.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
