# V047 — Login Bender

- **ID** : `V047-login-bender-ch`
- **Clé challenge d'origine** : `loginBenderChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A03:2021 — Injection
- **CWE** : CWE-89/CWE-78/CWE-94 (selon variante)
- **Difficulté (juice-shop)** : 3/6
- **Sévérité estimée** : medium
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Log in with Bender's user account.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/login.ts`

## Indices d'origine (challenge author)

  - The challenge description probably gave away what form you should attack.
  - You need to know (or smart-guess) Bender’s email address so you can launch a targeted attack.
  - Bender's password hash might not help you very much.
  - In case you try some other approach than SQL Injection, you will notice that Bender’s password hash is not very useful.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
