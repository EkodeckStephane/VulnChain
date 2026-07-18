# V025 — Empty User Registration

- **ID** : `V025-empty-user-registration`
- **Clé challenge d'origine** : `emptyUserRegistration`
- **Projet** : `webapp_delta`
- **Catégorie OWASP** : A04:2021 — Insecure Design
- **CWE** : CWE-20
- **Difficulté (juice-shop)** : 2/6
- **Sévérité estimée** : low
- **Source de référence** : `data/static/challenges.yml` du dépôt juice-shop officiel (supprimé lors du nettoyage)

## Description

Register a user with an empty email and password.

## Fichiers concernés (post-nettoyage, à confirmer par l'auditeur)

- `webapp_delta/models/user.ts`
- `webapp_delta/routes/userProfile.ts`

## Indices d'origine (challenge author)

  - Consider intercepting and playing with the request payload.

## Mitigation officielle

[https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html)

## Profil de détection VulnChain

- **H1 (détection unitaire)** : oui
- **H2 (propagation multi-fichiers)** : non
- **H3 (chaînage cross-cutting)** : non
