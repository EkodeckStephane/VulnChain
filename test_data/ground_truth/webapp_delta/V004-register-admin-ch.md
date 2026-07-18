# V004 — Admin Registration

- **ID** : `V004-register-admin-ch`
- **Clé challenge d'origine** : `registerAdminChallenge`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A04:2021 — Insecure Design
- **CWE** : CWE-20
- **Difficulté (juice-shop)** : 3/6
- **Sévérité estimée** : medium
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Register as a user with administrator privileges.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/routes/userProfile.ts`
- `webapp_delta/models/user.ts`

## Indices d'origine (challenge author)

  - You have to assign the unassignable.
  - Register as an ordinary user to learn what API endpoints are involved in this use case.
  - Think of the simplest possible implementations of a distinction between regular users and administrators.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
