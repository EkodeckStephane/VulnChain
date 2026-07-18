# V045 — Login Admin

- **ID** : `V045-login-admin-ch`
- **Clé challenge d'origine** : `loginAdminChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A03:2021 — Injection
- **CWE** : CWE-89/CWE-78/CWE-94 (selon variante)
- **Difficulté (juice-shop)** : 2/6
- **Sévérité estimée** : low
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Log in with the administrator's user account.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/login.ts`

## Indices d'origine (challenge author)

  - The challenge description probably gave away what form you should attack.
  - If you happen to know the email address of the admin already, you can launch a targeted attack.
  - You might be lucky with a dedicated attack pattern even if you have no clue about the admin email address.
  - If you harvested the admin’s password hash, you can of course try to attack that instead of using SQL Injection.
  - Alternatively you can solve this challenge as a combo with the Log in with the administrator’s user credentials without previously changing them or applying SQL Injection challenge.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
