# V049 — Login Jim

- **ID** : `V049-login-jim-ch`
- **Clé challenge d'origine** : `loginJimChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A03:2021 — Injection
- **CWE** : CWE-89/CWE-78/CWE-94 (selon variante)
- **Difficulté (juice-shop)** : 3/6
- **Sévérité estimée** : medium
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Log in with Jim's user account.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/login.ts`

## Indices d'origine (challenge author)

  - The challenge description probably gave away what form you should attack.
  - You need to know (or smart-guess) Jim’s email address so you can launch a targeted attack.
  - If you harvested Jim’s password hash, you can try to attack that instead of using SQL Injection.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : oui
- **H3 (chaînage cross-cutting)** : non
